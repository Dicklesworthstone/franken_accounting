//! Projections (plan §11.4, bet A4): deterministic folds of the snapshot into
//! the graphs the procedures walk — money flow between accounts, preparers
//! and approvers against accounts, documents against entries. Each carries a
//! digest, is rebuildable from the journal, and is never more authoritative
//! than it (FA-INV-04). Flow weights are exact: credit legs are allocated in
//! canonical account/magnitude order under the registered largest-remainder
//! law (plan §6.3), using the debit legs' remaining capacities as weights.
//! Both the credit and debit margins reconcile, including rounding ties.

pub(crate) mod entity;
mod transport;

use std::collections::BTreeMap;

use fa_model::{EntryClass, LEGAL_ENTITY_DIMENSION, LegPayload, PARTY_DIMENSION, Writer};
use fa_money::Side;
use fa_time::DateDay;
use fgdb_crypto::Hasher;
use fgdb_types::{CommitSeq, VId};

use crate::{LanternError, Snapshot};

pub const PROJECTION_DIGEST_DOMAIN: &[u8] = b"fa:lantern-projection:v1";

fn digest(name: &str, body: Vec<u8>) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(PROJECTION_DIGEST_DOMAIN);
    h.update(name.as_bytes());
    h.update(&body);
    h.finalize().0
}

/// Value flowing from a credited account to a debited account in one unit
/// and period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowEdge {
    pub from: VId,
    pub to: VId,
    pub unit_id: u32,
    pub period: String,
    pub mantissa: i128,
    /// Positive credit-leg × debit-leg contributions folded into this edge.
    pub contributions: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoneyFlow {
    /// Ascending by `(from, to, unit, period)`.
    pub edges: Vec<FlowEdge>,
    /// Posting entries folded.
    pub entries: u64,
    pub digest: [u8; 32],
}

/// One credit leg's allocated share of value to one debit account of the
/// same entry and unit: the entry-level grain the graph procedures walk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowLeg {
    pub entry: VId,
    /// The entry's recorded commit sequence: its statement order, which
    /// orders same-day legs (never the hashed vid).
    pub recorded: CommitSeq,
    pub class: EntryClass,
    pub effective_date: DateDay,
    pub period: String,
    pub from: VId,
    pub to: VId,
    pub unit_id: u32,
    /// Exact and positive, in the unit's mantissa scale.
    pub mantissa: i128,
}

/// An entry-level transfer retaining its legal-entity partition. Procedures
/// must keep this scope when following edges through more than one entry;
/// the same chart account can carry different entities' balances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedFlowLeg {
    pub legal_entity: Option<VId>,
    pub leg: FlowLeg,
}

/// One entry's credits and debits in one `(unit, legal_entity)` partition.
type UnitLegs = (Vec<(VId, i128)>, Vec<(VId, i128)>);
type Partitions = BTreeMap<(u32, Option<VId>), UnitLegs>;

fn named_entity(leg: &LegPayload) -> Result<Option<VId>, LanternError> {
    let mut values = leg
        .dimension_set
        .iter()
        .filter(|(dimension, _)| *dimension == LEGAL_ENTITY_DIMENSION)
        .map(|(_, value)| *value);
    let entity = values.next();
    if values.next().is_some() {
        return Err(LanternError::Overflow("duplicate money-flow legal entity"));
    }
    Ok(entity)
}

/// Normalize entity mentions once for the selected, admitted population.
pub(crate) fn entity_scope<'a>(
    legs: impl IntoIterator<Item = &'a LegPayload>,
) -> Result<entity::Scope, LanternError> {
    let mut scope = entity::Scope::default();
    for leg in legs {
        scope.observe(named_entity(leg)?.map(|value| value.0));
    }
    Ok(scope)
}

pub(crate) fn scoped_entity(
    scope: &entity::Scope,
    leg: &LegPayload,
) -> Result<Option<VId>, LanternError> {
    scope
        .resolve(named_entity(leg)?.map(|value| value.0))
        .map(|value| value.map(VId))
        .map_err(|_| LanternError::Overflow("missing money-flow legal entity"))
}

/// The account-node partition the scope tests pin.
#[cfg(test)]
fn partition(legs: &[LegPayload], scope: &entity::Scope) -> Result<Partitions, LanternError> {
    partition_by(legs, scope, |leg| leg.account_ref)
}

/// [`partition`] over the node `node` assigns each leg: its account for the
/// money flow, its party for PAID.
fn partition_by(
    legs: &[LegPayload],
    scope: &entity::Scope,
    node: impl Fn(&LegPayload) -> VId,
) -> Result<Partitions, LanternError> {
    let mut partitions: Partitions = BTreeMap::new();
    for leg in legs {
        let entity = scoped_entity(scope, leg)?;
        let slot = partitions.entry((leg.amount.unit.0, entity)).or_default();
        let value = (node(leg), leg.amount.mantissa);
        match leg.side {
            Side::Credit => slot.0.push(value),
            Side::Debit => slot.1.push(value),
        }
    }
    Ok(partitions)
}

/// Scope-preserving money flow. The kernel requires explicit legal entities
/// in multi-entity books; a single-entity book may omit that dimension. Over
/// an admitted snapshot a sole explicit value therefore also identifies its
/// omitted values. If no value is explicit, the implicit book scope is kept.
/// This normalization uses authenticated dimensions, never account names.
pub fn scoped_flow_legs(snapshot: &Snapshot) -> Result<Vec<ScopedFlowLeg>, LanternError> {
    allocated(snapshot, None, |leg| leg.account_ref, true)
}

/// The book itself as a PAID node: a leg that names no party, or several.
pub const BOOK_NODE: VId = VId(0);

/// A leg's PAID node: the party its one PARTY_DIMENSION value represents
/// (`parties` maps a party's dimension value to the party), the value itself
/// when no party in the snapshot carries it, and [`BOOK_NODE`] when the leg
/// names no party or more than one (attributed to neither, as
/// `graph.ponzi_motif` does).
fn paid_node(leg: &LegPayload, parties: &BTreeMap<VId, VId>) -> VId {
    let mut values = leg
        .dimension_set
        .iter()
        .filter(|(dimension, _)| *dimension == PARTY_DIMENSION)
        .map(|(_, value)| *value);
    match (values.next(), values.next()) {
        (Some(value), None) => parties.get(&value).copied().unwrap_or(value),
        _ => BOOK_NODE,
    }
}

/// Party-level money flow, the PAID projection's grain (plan §4.1 `PAID
/// {amount, unit, effective, entry_ref}`, §11.4; bead fa-b6xs): each
/// balanced `(unit, legal_entity)` partition of a live posting allocated from
/// its credit legs to its debit legs under the same registered
/// largest-remainder law as [`scoped_flow_legs`], over [`paid_node`]s instead
/// of accounts. A transfer from a node to itself is dropped, so an entry whose
/// legs name no party (or one party throughout) adds no PAID edge: a customer
/// receipt (Dr Cash / Cr AR\[C\]) is C → book, a vendor payment (Dr AP\[V\] /
/// Cr Cash) is book → V, and an intermediary transfer (Dr Clearing\[B\] /
/// Cr Clearing\[A\]) is A → B even though its account flow is 1100 → 1100.
pub fn party_flow_legs(snapshot: &Snapshot) -> Result<Vec<ScopedFlowLeg>, LanternError> {
    let parties: BTreeMap<VId, VId> = snapshot
        .rea
        .parties
        .values()
        .map(|party| (party.dimension_value_vid, party.vid))
        .collect();
    allocated(snapshot, None, |leg| paid_node(leg, &parties), false)
}

/// Every live posting's allocations over the node `node` assigns each leg,
/// ascending by `(entry, unit, from, to, mantissa, legal_entity)`; a
/// self-flow is kept only when `self_flows`. With `through`, the postings
/// effective by that day and live on it.
fn allocated(
    snapshot: &Snapshot,
    through: Option<DateDay>,
    node: impl Fn(&LegPayload) -> VId,
    self_flows: bool,
) -> Result<Vec<ScopedFlowLeg>, LanternError> {
    let live = snapshot.live_postings_through(through)?;
    let scope = entity_scope(live.iter().flat_map(|entry| &entry.entry.proposal.legs))?;
    let mut legs = Vec::new();
    for e in live {
        let by_partition = partition_by(&e.entry.proposal.legs, &scope, &node)?;
        for ((unit_id, legal_entity), (credits, debits)) in by_partition {
            for (from, to, mantissa) in
                transport::allocate(fa_money::UnitId(unit_id), credits, debits)?
            {
                if !self_flows && from == to {
                    continue;
                }
                legs.push(ScopedFlowLeg {
                    legal_entity,
                    leg: FlowLeg {
                        entry: e.vid,
                        recorded: e.recorded_at,
                        class: e.entry.proposal.class,
                        effective_date: e.entry.proposal.effective_date,
                        period: e.period.clone(),
                        from,
                        to,
                        unit_id,
                        mantissa,
                    },
                });
            }
        }
    }
    legs.sort_by_key(|scoped| {
        let leg = &scoped.leg;
        (
            leg.entry,
            leg.unit_id,
            leg.from,
            leg.to,
            leg.mantissa,
            scoped.legal_entity,
        )
    });
    Ok(legs)
}

/// Every live posting entry's credit→debit allocations, ascending by
/// `(entry, unit, from, to, mantissa)`. Each debit and credit margin reconciles
/// within its own legal entity. Use `scoped_flow_legs` for path analysis;
/// this compatibility view intentionally aggregates away the entity label.
/// With `through`, only the postings effective by that day count, and one is
/// live unless it was reversed or replaced by then, as in the tracing laws.
pub fn flow_legs(
    snapshot: &Snapshot,
    through: Option<DateDay>,
) -> Result<Vec<FlowLeg>, LanternError> {
    Ok(allocated(snapshot, through, |leg| leg.account_ref, true)?
        .into_iter()
        .map(|scoped| scoped.leg)
        .collect())
}

/// The money-flow projection of every live posting entry in the snapshot: the
/// flow legs folded per `(from, to, unit, period)`.
pub fn money_flow(snapshot: &Snapshot) -> Result<MoneyFlow, LanternError> {
    let entries = snapshot.live_postings()?.len() as u64;
    // Do not label the corrected two-margin allocation with the historical
    // independent-credit projection's digest domain.
    fold(
        entries,
        flow_legs(snapshot, None)?,
        "money-flow:capacity-entity-v3",
    )
}

/// The PAID projection (plan §4.1, §11.4; fa-b6xs): [`party_flow_legs`]
/// folded per `(from_party, to_party, unit, period)`, with its digest. Derived
/// and rebuildable from the journal, never more authoritative than it.
pub fn paid(snapshot: &Snapshot) -> Result<MoneyFlow, LanternError> {
    let entries = snapshot.live_postings()?.len() as u64;
    let legs = party_flow_legs(snapshot)?
        .into_iter()
        .map(|scoped| scoped.leg)
        .collect();
    fold(entries, legs, "paid:party-capacity-entity-v1")
}

/// Verify a derived PAID [`MoneyFlow`] projection against a full journal
/// refold of `snapshot` (`FA-INV-04`, `fa-b6xs`). Any altered edge amount,
/// missing/extra edge, entry-count discrepancy, or digest mismatch returns
/// [`fa_registers::RegisterError::ProjectionDrift`].
#[cfg(test)]
pub(crate) fn verify_paid_projection(
    observed: &MoneyFlow,
    snapshot: &Snapshot,
) -> Result<MoneyFlow, LanternError> {
    let reference = paid(snapshot)?;
    if observed.digest != reference.digest
        || observed.entries != reference.entries
        || observed.edges != reference.edges
    {
        return Err(fa_registers::RegisterError::ProjectionDrift(format!(
            "PAID money-flow projection disagrees with full Snapshot refold at seq {}",
            snapshot.coordinate.known_at.0
        ))
        .into());
    }
    Ok(reference)
}

/// Flow legs folded per `(from, to, unit, period)` under digest `domain`.
fn fold(entries: u64, legs: Vec<FlowLeg>, domain: &str) -> Result<MoneyFlow, LanternError> {
    let mut edges: BTreeMap<(u128, u128, u32, String), (i128, u64)> = BTreeMap::new();
    for l in legs {
        let slot = edges
            .entry((l.from.0, l.to.0, l.unit_id, l.period))
            .or_insert((0, 0));
        slot.0 = slot
            .0
            .checked_add(l.mantissa)
            .ok_or(LanternError::Overflow("flow edge"))?;
        slot.1 += 1;
    }
    let edges: Vec<FlowEdge> = edges
        .into_iter()
        .map(
            |((from, to, unit_id, period), (mantissa, contributions))| FlowEdge {
                from: VId(from),
                to: VId(to),
                unit_id,
                period,
                mantissa,
                contributions,
            },
        )
        .collect();
    let mut w = Writer::new();
    w.u64(entries);
    w.list(&edges, |w, e| {
        w.u128(e.from.0)
            .u128(e.to.0)
            .u32(e.unit_id)
            .str(&e.period)
            .i128(e.mantissa)
            .u64(e.contributions);
    });
    let digest = digest(domain, w.finish()?);
    Ok(MoneyFlow {
        edges,
        entries,
        digest,
    })
}

/// What one principal posted to one account in one unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparerRow {
    pub principal: VId,
    pub account: VId,
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
    pub entries: u64,
}

/// How many entries one approver approved for one preparer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRow {
    pub approver: VId,
    pub preparer: VId,
    pub entries: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preparers {
    /// Ascending by `(principal, account, unit)`.
    pub rows: Vec<PreparerRow>,
    /// Ascending by `(approver, preparer)`.
    pub approvals: Vec<ApprovalRow>,
    pub digest: [u8; 32],
}

/// The preparer/approver bipartite projection.
pub fn preparers(snapshot: &Snapshot) -> Result<Preparers, LanternError> {
    let mut rows: BTreeMap<(u128, u128, u32), (i128, i128, u64)> = BTreeMap::new();
    let mut approvals: BTreeMap<(u128, u128), u64> = BTreeMap::new();
    for e in snapshot.live_postings()? {
        let preparer = e.entry.proposal.principal_ref;
        let mut touched = std::collections::BTreeSet::new();
        for leg in &e.entry.proposal.legs {
            let key = (preparer.0, leg.account_ref.0, leg.amount.unit.0);
            let slot = rows.entry(key).or_insert((0, 0, 0));
            let column = match leg.side {
                Side::Debit => &mut slot.0,
                Side::Credit => &mut slot.1,
            };
            *column = column
                .checked_add(leg.amount.mantissa)
                .ok_or(LanternError::Overflow("preparer sum"))?;
            touched.insert(key);
        }
        for key in touched {
            if let Some(slot) = rows.get_mut(&key) {
                slot.2 += 1;
            }
        }
        for approver in e.approvers() {
            *approvals.entry((approver.0, preparer.0)).or_insert(0) += 1;
        }
    }
    let rows: Vec<PreparerRow> = rows
        .into_iter()
        .map(
            |((principal, account, unit_id), (debits, credits, entries))| PreparerRow {
                principal: VId(principal),
                account: VId(account),
                unit_id,
                debits,
                credits,
                entries,
            },
        )
        .collect();
    let approvals: Vec<ApprovalRow> = approvals
        .into_iter()
        .map(|((approver, preparer), entries)| ApprovalRow {
            approver: VId(approver),
            preparer: VId(preparer),
            entries,
        })
        .collect();
    let mut w = Writer::new();
    w.list(&rows, |w, r| {
        w.u128(r.principal.0)
            .u128(r.account.0)
            .u32(r.unit_id)
            .i128(r.debits)
            .i128(r.credits)
            .u64(r.entries);
    });
    w.list(&approvals, |w, a| {
        w.u128(a.approver.0).u128(a.preparer.0).u64(a.entries);
    });
    let digest = digest("preparers", w.finish()?);
    Ok(Preparers {
        rows,
        approvals,
        digest,
    })
}

/// How many entries cite one document in one role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentRow {
    pub document: [u8; 32],
    pub role: u8,
    pub entries: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Documents {
    /// Ascending by `(document, role)`.
    pub rows: Vec<DocumentRow>,
    /// Posting entries carrying no evidence reference at all.
    pub entries_without_evidence: u64,
    pub digest: [u8; 32],
}

/// The document-to-entry projection.
pub fn documents(snapshot: &Snapshot) -> Result<Documents, LanternError> {
    let mut rows: BTreeMap<([u8; 32], u8), u64> = BTreeMap::new();
    let mut entries_without_evidence = 0u64;
    for e in snapshot.live_postings()? {
        if e.entry.proposal.evidence.is_empty() {
            entries_without_evidence += 1;
        }
        let mut seen = std::collections::BTreeSet::new();
        for ev in &e.entry.proposal.evidence {
            if seen.insert((ev.document_oid.0, ev.role)) {
                *rows.entry((ev.document_oid.0, ev.role)).or_insert(0) += 1;
            }
        }
    }
    let rows: Vec<DocumentRow> = rows
        .into_iter()
        .map(|((document, role), entries)| DocumentRow {
            document,
            role,
            entries,
        })
        .collect();
    let mut w = Writer::new();
    w.u64(entries_without_evidence);
    w.list(&rows, |w, r| {
        w.fixed(&r.document).u8(r.role).u64(r.entries);
    });
    let digest = digest("documents", w.finish()?);
    Ok(Documents {
        rows,
        entries_without_evidence,
        digest,
    })
}

/// Pure unindexed reference fold of a pinned [`Snapshot`] into the exact
/// bitemporal Z-set projection space (`fa-r8zg.8`), used to prove bit-for-bit
/// equivalence against [`fa_registers::BitemporalProjectionIndex`] without
/// trusting derived storage (`FA-INV-04`).
pub fn zset_from_snapshot(
    snapshot: &Snapshot,
    effective_from: Option<DateDay>,
    effective_through: Option<DateDay>,
) -> Result<fa_registers::ProjectionSlice, LanternError> {
    let mut full = fa_registers::ZSet::new();
    for item in &snapshot.entries {
        let approvers = item.approvers();
        fa_registers::accumulate_pure_entry_delta(&item.entry, &approvers, &mut full)?;
    }
    let mut filtered = fa_registers::ZSet::new();
    for (key, weight) in full.iter() {
        if key.book_id != snapshot.coordinate.book_id || key.branch_id != fa_model::Id128::TRUNK {
            continue;
        }
        if fa_registers::key_matches_effective(key, effective_from, effective_through) {
            filtered.add_weight(key.clone(), weight)?;
        }
    }
    let digest = fa_registers::zset_digest(&filtered)?;
    Ok(fa_registers::ProjectionSlice {
        book_id: snapshot.coordinate.book_id,
        branch_id: fa_model::Id128::TRUNK,
        known_at: snapshot.coordinate.known_at,
        effective_from,
        effective_through,
        zset: filtered,
        digest,
        work: fa_registers::ProjectionWork::default(),
    })
}

/// Query the derived bitemporal Z-set projection index in
/// `O(log N + |tail| + |output|)` at `(branch_id, known_at, effective)`
/// without enumerating all book vertices (`fa-r8zg.8`).
pub fn query_bitemporal_projection(
    index: &fa_registers::BitemporalProjectionIndex,
    branch_id: fa_model::Id128,
    known_at: CommitSeq,
    effective_from: Option<DateDay>,
    effective_through: Option<DateDay>,
) -> Result<fa_registers::ProjectionSlice, LanternError> {
    Ok(index.query_at(branch_id, known_at, effective_from, effective_through)?)
}

/// Query active valid-time `CONTROLS` / `OWNS` / `RELATED_TO` edges at
/// `(branch_id, known_at, effective_day)` from the derived Z-set index.
pub fn query_active_controls(
    index: &fa_registers::BitemporalProjectionIndex,
    branch_id: fa_model::Id128,
    known_at: CommitSeq,
    effective_day: DateDay,
) -> Result<
    (
        Vec<fa_registers::IndexedRelationship>,
        fa_registers::ProjectionWork,
    ),
    LanternError,
> {
    Ok(index.active_relationships_at(branch_id, known_at, effective_day)?)
}

/// Verify bit-for-bit equivalence between the indexed Z-set projection and an
/// independent full-journal [`Snapshot`] refold (`FA-INV-04`, `fa-r8zg.8`).
pub fn verify_projection_equivalence(
    index: &fa_registers::BitemporalProjectionIndex,
    snapshot: &Snapshot,
    effective_from: Option<DateDay>,
    effective_through: Option<DateDay>,
) -> Result<fa_registers::ProjectionSlice, LanternError> {
    let indexed = query_bitemporal_projection(
        index,
        fa_model::Id128::TRUNK,
        snapshot.coordinate.known_at,
        effective_from,
        effective_through,
    )?;
    let reference = zset_from_snapshot(snapshot, effective_from, effective_through)?;
    if indexed.digest != reference.digest || indexed.zset != reference.zset {
        return Err(fa_registers::RegisterError::ProjectionDrift(format!(
            "indexed Lantern Z-set projection disagrees with full Snapshot refold at seq {}",
            snapshot.coordinate.known_at.0
        ))
        .into());
    }
    Ok(indexed)
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    use fa_money::{Amount, UnitId};

    fn leg(side: Side, account: u128, entity: Option<u128>, unit: u32) -> LegPayload {
        let mut leg = LegPayload::simple(side, VId(account), Amount::new(UnitId(unit), 1));
        if let Some(entity) = entity {
            leg.dimension_set
                .push((LEGAL_ENTITY_DIMENSION, VId(entity)));
        }
        leg
    }

    #[test]
    fn allocations_cannot_invent_transfers_between_entities_or_units() {
        let legs = [
            leg(Side::Credit, 10, Some(1), 0),
            leg(Side::Debit, 20, Some(1), 0),
            leg(Side::Credit, 30, Some(2), 0),
            leg(Side::Debit, 40, Some(2), 0),
            leg(Side::Credit, 50, Some(1), 1),
            leg(Side::Debit, 60, Some(1), 1),
        ];
        let mut edges = Vec::new();
        for ((unit, entity), (credits, debits)) in
            partition(&legs, &entity_scope(&legs).unwrap()).unwrap()
        {
            for (from, to, value) in transport::allocate(UnitId(unit), credits, debits).unwrap() {
                edges.push((entity, unit, from, to, value));
            }
        }
        assert_eq!(
            edges,
            vec![
                (Some(VId(1)), 0, VId(10), VId(20), 1),
                (Some(VId(2)), 0, VId(30), VId(40), 1),
                (Some(VId(1)), 1, VId(50), VId(60), 1),
            ]
        );
    }

    #[test]
    fn a_single_implicit_entity_matches_its_explicit_dimension() {
        let legs = [
            leg(Side::Credit, 10, None, 0),
            leg(Side::Debit, 20, Some(1), 0),
        ];
        let parts = partition(&legs, &entity_scope(&legs).unwrap()).unwrap();
        assert_eq!(parts.len(), 1);
        let (credits, debits) = parts[&(0, Some(VId(1)))].clone();
        assert_eq!(
            transport::allocate(UnitId(0), credits, debits).unwrap(),
            vec![(VId(10), VId(20), 1)]
        );
        let mut multiple = entity_scope(&legs).unwrap();
        multiple.observe(Some(2));
        assert!(partition(&legs, &multiple).is_err());
    }

    #[test]
    fn globally_balanced_but_entity_unbalanced_input_is_refused() {
        let legs = [
            leg(Side::Credit, 10, Some(1), 0),
            leg(Side::Debit, 20, Some(2), 0),
        ];
        for ((unit, _), (credits, debits)) in
            partition(&legs, &entity_scope(&legs).unwrap()).unwrap()
        {
            assert!(transport::allocate(UnitId(unit), credits, debits).is_err());
        }
        let mut duplicate = leg(Side::Debit, 10, Some(1), 0);
        duplicate
            .dimension_set
            .push((LEGAL_ENTITY_DIMENSION, VId(2)));
        assert!(named_entity(&duplicate).is_err());
    }
}

#[cfg(test)]
mod paid_tests {
    use super::*;
    use fa_money::{Amount, UnitId};

    fn leg(side: Side, account: u128, parties: &[u128]) -> LegPayload {
        let mut leg = LegPayload::simple(side, VId(account), Amount::new(UnitId(0), 1));
        for party in parties {
            leg.dimension_set.push((PARTY_DIMENSION, VId(*party)));
        }
        leg
    }

    /// fa-b6xs: a leg's node is the party its one party value represents,
    /// the value itself when no party carries it, and the book when it
    /// names none or several.
    #[test]
    fn a_leg_is_its_one_party_or_the_book() {
        let parties = BTreeMap::from([(VId(70), VId(7))]);
        assert_eq!(paid_node(&leg(Side::Debit, 10, &[70]), &parties), VId(7));
        assert_eq!(paid_node(&leg(Side::Debit, 10, &[71]), &parties), VId(71));
        assert_eq!(paid_node(&leg(Side::Debit, 10, &[]), &parties), BOOK_NODE);
        assert_eq!(
            paid_node(&leg(Side::Debit, 10, &[70, 71]), &parties),
            BOOK_NODE
        );
    }

    /// An intermediary transfer through one clearing account is a self-flow
    /// between accounts and a transfer between parties.
    #[test]
    fn a_clearing_transfer_is_a_party_flow_where_the_account_flow_is_a_self_flow() {
        let legs = [
            leg(Side::Credit, 1100, &[70]),
            leg(Side::Debit, 1100, &[80]),
        ];
        let scope = entity_scope(&legs).unwrap();
        let parties = BTreeMap::from([(VId(70), VId(7)), (VId(80), VId(8))]);
        let flows = |node: &dyn Fn(&LegPayload) -> VId| {
            let mut out = Vec::new();
            for ((unit, _), (credits, debits)) in partition_by(&legs, &scope, node).unwrap() {
                out.extend(transport::allocate(UnitId(unit), credits, debits).unwrap());
            }
            out
        };
        assert_eq!(
            flows(&|leg: &LegPayload| leg.account_ref),
            vec![(VId(1100), VId(1100), 1)]
        );
        assert_eq!(
            flows(&|leg: &LegPayload| paid_node(leg, &parties)),
            vec![(VId(7), VId(8), 1)]
        );
    }
}

#[cfg(test)]
#[test]
fn zset_bitemporal_controls_matches_naive_refold() {
    use fa_model::rea::{
        OwnershipPct, RelationshipKind, RelationshipSpec, SCHEMA_CHANGE_RECORD_RELATIONSHIP,
    };
    use fa_model::{ControlPayload, EntryOrigin, EntryPayload, Erasable, Id128, Oid, SealKey};
    use fa_money::{Amount, UnitId};
    use fa_registers::{
        BitemporalProjectionIndex, ProjectionKey, ProjectionKind, ZSet, accumulate_pure_entry_delta,
    };

    let book_id = Id128([0x44; 16]);
    let seal_key = SealKey([0x77; 32]);
    let jan_01 = DateDay::from_ymd(2026, 1, 1).unwrap();
    let feb_01 = DateDay::from_ymd(2026, 2, 1).unwrap();
    let mar_15 = DateDay::from_ymd(2026, 3, 15).unwrap();
    let apr_01 = DateDay::from_ymd(2026, 4, 1).unwrap();
    let jun_30 = DateDay::from_ymd(2026, 6, 30).unwrap();

    let make_posting = |day: DateDay, cents: i128, key: &[u8]| -> fa_model::Entry {
        let legs = vec![
            LegPayload::simple(Side::Debit, VId(1000), Amount::new(UnitId(0), cents)),
            LegPayload::simple(Side::Credit, VId(4000), Amount::new(UnitId(0), cents)),
        ];
        let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
        let payload = EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day,
            document_date: None,
            description: Erasable::seal(&"posting".to_string(), None, &seal_key, [1; 32], [2; 24]),
            effective_period: None,
            legs,
            control: None,
            unit_totals,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([1; 32]),
                intent_kind: 1,
            },
            principal_ref: VId(7),
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        payload.seal(Vec::new(), None).unwrap()
    };

    let make_rel_control = |spec: &RelationshipSpec, key: &[u8]| -> fa_model::Entry {
        let bytes = spec.encode().unwrap();
        let payload = EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::SCHEMA_CONTROL,
            effective_date: spec.valid_from,
            document_date: None,
            description: Erasable::seal(&"rea rel".to_string(), None, &seal_key, [3; 32], [4; 24]),
            effective_period: None,
            legs: Vec::new(),
            control: Some(ControlPayload::SchemaChange {
                kind: SCHEMA_CHANGE_RECORD_RELATIONSHIP,
                canonical_bytes: bytes,
            }),
            unit_totals: Vec::new(),
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([2; 32]),
                intent_kind: 1,
            },
            principal_ref: VId(7),
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        payload.seal(Vec::new(), None).unwrap()
    };

    let rel_controls = RelationshipSpec {
        from: VId(10),
        to: VId(20),
        kind: RelationshipKind::Controls,
        basis: "majority_voting_control".into(),
        valid_from: jan_01,
        valid_to: Some(apr_01),
    };
    let rel_owns = RelationshipSpec {
        from: VId(10),
        to: VId(20),
        kind: RelationshipKind::Owns {
            pct: OwnershipPct::new(80, 100).unwrap(),
        },
        basis: "equity_voting".into(),
        valid_from: feb_01,
        valid_to: None,
    };
    let rel_related = RelationshipSpec {
        from: VId(20),
        to: VId(30),
        kind: RelationshipKind::RelatedTo,
        basis: "common_control".into(),
        valid_from: mar_15,
        valid_to: Some(jun_30),
    };

    let entries = vec![
        (
            CommitSeq(1),
            make_rel_control(&rel_controls, b"rel-ctrl"),
            vec![],
        ),
        (
            CommitSeq(2),
            make_posting(jan_01, 50_000, b"p-jan"),
            vec![VId(99)],
        ),
        (
            CommitSeq(3),
            make_rel_control(&rel_owns, b"rel-owns"),
            vec![],
        ),
        (
            CommitSeq(4),
            make_rel_control(&rel_related, b"rel-related"),
            vec![],
        ),
        (
            CommitSeq(5),
            make_posting(mar_15, 25_000, b"p-mar"),
            vec![VId(99)],
        ),
    ];

    let mut index = BitemporalProjectionIndex::new(book_id);
    for (seq, entry, approvers) in &entries {
        let mut delta = ZSet::new();
        accumulate_pure_entry_delta(entry, approvers, &mut delta).unwrap();
        index.append_commit_delta(*seq, 1, delta).unwrap();
    }

    // Check active valid-time relationships at every (known_at, effective_day) coordinate
    // against an independent naive filter over the relationship specs.
    let specs = [
        (CommitSeq(1), &rel_controls, fa_registers::REL_KIND_CONTROLS),
        (CommitSeq(3), &rel_owns, fa_registers::REL_KIND_OWNS),
        (
            CommitSeq(4),
            &rel_related,
            fa_registers::REL_KIND_RELATED_TO,
        ),
    ];
    for seq in [
        CommitSeq(1),
        CommitSeq(2),
        CommitSeq(3),
        CommitSeq(4),
        CommitSeq(5),
    ] {
        for day in [jan_01, feb_01, mar_15, apr_01, jun_30] {
            let (indexed_rels, work) =
                query_active_controls(&index, Id128::TRUNK, seq, day).unwrap();
            assert_eq!(work.entries_decoded, 0);
            let mut expected: Vec<(VId, VId, u8)> = specs
                .iter()
                .filter(|(rec_seq, spec, _)| *rec_seq <= seq && spec.is_active_on(day))
                .map(|(_, spec, kind)| (spec.from, spec.to, *kind))
                .collect();
            expected.sort();
            let mut got: Vec<(VId, VId, u8)> = indexed_rels
                .iter()
                .map(|r| (r.from, r.to, r.rel_kind))
                .collect();
            got.sort();
            assert_eq!(
                got, expected,
                "active controls mismatch at known_at={} day={}",
                seq.0, day
            );
        }
    }

    // Build an equivalent Snapshot at CommitSeq(5) and verify bit-for-bit projection equivalence.
    let snapshot_entries: Vec<crate::SnapshotEntry> = entries
        .iter()
        .enumerate()
        .map(|(idx, (seq, entry, approvers))| crate::SnapshotEntry {
            vid: VId(100u128.checked_add(u128::try_from(idx).unwrap()).unwrap()),
            entry: entry.clone(),
            recorded_at: *seq,
            period: "FY2026-P01".into(),
            approvals: approvers
                .iter()
                .enumerate()
                .map(|(a_idx, p)| {
                    (
                        VId(500u128.checked_add(u128::try_from(a_idx).unwrap()).unwrap()),
                        *p,
                    )
                })
                .collect(),
        })
        .collect();
    let snapshot = Snapshot {
        coordinate: crate::Coordinate {
            book_id,
            known_at: CommitSeq(5),
            effective_through: Some(jun_30),
        },
        entries: snapshot_entries,
        accounts: BTreeMap::new(),
        roles: fa_journal::AccountRoles::default(),
        periods: BTreeMap::new(),
        transitions: BTreeMap::new(),
        open_items_as_of: None,
        rea: fa_journal::rea::ReaSnapshot {
            known_at: CommitSeq(5),
            parties: BTreeMap::new(),
            instruments: BTreeMap::new(),
            legal_entities: BTreeMap::new(),
            external_ids: BTreeMap::new(),
            relationships: Vec::new(),
            events: BTreeMap::new(),
            deposit_profiles: Vec::new(),
        },
        declared_entities: BTreeMap::new(),
        attestations: BTreeMap::new(),
        documents: BTreeMap::new(),
        supplements: BTreeMap::new(),
        bank_reconciliations: None,
        bank_transfers: None,
        time_zone_policy: None,
        inputs_digest: [0u8; 32],
    };

    for (from, through) in [
        (None, None),
        (Some(jan_01), Some(mar_15)),
        (Some(feb_01), Some(jun_30)),
        (Some(jun_30), Some(jan_01)), // inverted window must match as empty Z-set
    ] {
        let verified = verify_projection_equivalence(&index, &snapshot, from, through).unwrap();
        let refold = zset_from_snapshot(&snapshot, from, through).unwrap();
        assert_eq!(verified.digest, refold.digest);
        assert_eq!(verified.zset, refold.zset);
    }

    // Negative control: 1-weight poison in the derived index MUST trigger ProjectionDrift.
    let mut poisoned = index.clone();
    let mut fake = ZSet::new();
    fake.add_weight(
        ProjectionKey {
            book_id,
            branch_id: Id128::TRUNK,
            effective_date: mar_15,
            kind: ProjectionKind::AccountPostingIncidence {
                account: VId(1000),
                unit_id: 0,
            },
        },
        1,
    )
    .unwrap();
    poisoned.append_commit_delta(CommitSeq(6), 1, fake).unwrap();
    let mut poisoned_snap = snapshot;
    poisoned_snap.coordinate.known_at = CommitSeq(6);
    assert!(
        verify_projection_equivalence(&poisoned, &poisoned_snap, None, None).is_err(),
        "1-weight drift in derived index must be rejected against Snapshot refold"
    );
}

#[cfg(test)]
#[test]
fn query_procedure_sublinear_op_witness_scaling() {
    use fa_model::Id128;
    use fa_registers::{
        BitemporalProjectionIndex, FENWICK_CHUNK_SIZE, ProjectionKey, ProjectionKind, ZSet,
    };

    let book_id = Id128([0x55; 16]);
    let base_day = DateDay::from_ymd(2026, 1, 1).unwrap();
    let mut index = BitemporalProjectionIndex::new(book_id);
    let mut expected_total: i128 = 0;

    let key = ProjectionKey {
        book_id,
        branch_id: Id128::TRUNK,
        effective_date: base_day,
        kind: ProjectionKind::AccountFlow {
            account: VId(1000),
            unit_id: 0,
            side: 0,
        },
    };

    let mut checkpoints = Vec::new();
    for step in 1..=1_024u64 {
        let amount = i128::from(step).checked_mul(100).unwrap();
        let mut delta = ZSet::new();
        delta.add_weight(key.clone(), amount).unwrap();
        index
            .append_commit_delta(CommitSeq(step), 1, delta)
            .unwrap();
        expected_total = expected_total.checked_add(amount).unwrap();
        if matches!(step, 64 | 256 | 1_024) {
            checkpoints.push((CommitSeq(step), expected_total));
        }
    }

    for (seq, expected) in checkpoints {
        let slice =
            query_bitemporal_projection(&index, Id128::TRUNK, seq, Some(base_day), Some(base_day))
                .unwrap();
        assert_eq!(slice.zset.weight_of(&key), expected);
        assert_eq!(
            slice.work.entries_decoded, 0,
            "indexed query must never decode raw journal entries"
        );
        assert!(
            slice.work.tail_deltas_read < u64::try_from(FENWICK_CHUNK_SIZE).unwrap(),
            "tail scan {} must stay bounded below chunk size {}",
            slice.work.tail_deltas_read,
            FENWICK_CHUNK_SIZE
        );
        assert!(
            slice.work.fenwick_blocks_read <= 8,
            "Fenwick prefix query at N={} touched {} blocks (expected O(log N) <= 8)",
            seq.0,
            slice.work.fenwick_blocks_read
        );
    }

    // Historical mid-chunk query (seq=519 = 32*16 + 7) must also stay O(log N) + <16 tail.
    let mid_seq = CommitSeq(519);
    let expected_mid: i128 = (1..=519i128)
        .try_fold(0i128, |acc, s| acc.checked_add(s.checked_mul(100)?))
        .unwrap();
    let mid_slice = query_bitemporal_projection(&index, Id128::TRUNK, mid_seq, None, None).unwrap();
    assert_eq!(mid_slice.zset.weight_of(&key), expected_mid);
    assert_eq!(mid_slice.work.entries_decoded, 0);
    assert!(mid_slice.work.fenwick_blocks_read <= 8);
    assert!(mid_slice.work.tail_deltas_read == 7);
}

#[cfg(test)]
#[test]
fn paid_projection_drift_detected() {
    use fa_model::{EntryOrigin, EntryPayload, Erasable, Id128, Oid, SealKey};
    use fa_money::{Amount, UnitId};

    let book_id = Id128([0x66; 16]);
    let seal_key = SealKey([0x77; 32]);
    let day_1 = DateDay::from_ymd(2026, 2, 10).unwrap();
    let party_a = fa_model::party_vid(book_id, "PARTY-A");
    let party_a_val = fa_model::party_value_vid(book_id, "PARTY-A");
    let party_b = fa_model::party_vid(book_id, "PARTY-B");
    let party_b_val = fa_model::party_value_vid(book_id, "PARTY-B");

    let make_entry = |vid: u128,
                      seq: u64,
                      cents: i128,
                      from_party: Option<VId>,
                      to_party: Option<VId>,
                      key: &[u8]|
     -> crate::SnapshotEntry {
        let mut debit = LegPayload::simple(Side::Debit, VId(1010), Amount::new(UnitId(0), cents));
        let mut credit = LegPayload::simple(Side::Credit, VId(1010), Amount::new(UnitId(0), cents));
        if let Some(val) = to_party {
            debit.dimension_set.push((PARTY_DIMENSION, val));
        }
        if let Some(val) = from_party {
            credit.dimension_set.push((PARTY_DIMENSION, val));
        }
        let legs = vec![debit, credit];
        let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
        let payload = EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day_1,
            document_date: Some(day_1),
            description: Erasable::seal(
                &"paid transfer".to_string(),
                None,
                &seal_key,
                [1; 32],
                [2; 24],
            ),
            effective_period: None,
            unit_totals,
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x11; 32]),
                intent_kind: 1,
            },
            principal_ref: VId(1),
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        crate::SnapshotEntry {
            vid: VId(vid),
            entry: payload.seal(Vec::new(), None).expect("seal transfer"),
            recorded_at: CommitSeq(seq),
            period: "FY2026-P02".into(),
            approvals: Vec::new(),
        }
    };

    let mut parties = BTreeMap::new();
    for (pvid, dvid, code) in [
        (party_a, party_a_val, "PARTY-A"),
        (party_b, party_b_val, "PARTY-B"),
    ] {
        parties.insert(
            pvid,
            fa_journal::rea::PartyRow {
                vid: pvid,
                dimension_value_vid: dvid,
                code: code.into(),
                kind: fa_model::PartyKind::Counterparty,
                name: Erasable::seal(&code.to_string(), None, &seal_key, [3; 32], [4; 24]),
                identifiers: Vec::new(),
                external_ids: Vec::new(),
                created_at: CommitSeq(1),
            },
        );
    }

    // Entry 1: PARTY-A -> PARTY-B ($1,000.00). Entry 2: no party dimensions -> contributes 0 PAID edges.
    let snapshot = Snapshot {
        coordinate: crate::Coordinate {
            book_id,
            known_at: CommitSeq(20),
            effective_through: Some(day_1),
        },
        entries: vec![
            make_entry(
                101,
                10,
                100_000,
                Some(party_a_val),
                Some(party_b_val),
                b"p1",
            ),
            make_entry(102, 11, 55_000, None, None, b"p2-unpartied"),
        ],
        accounts: BTreeMap::new(),
        roles: fa_journal::AccountRoles::default(),
        periods: BTreeMap::new(),
        transitions: BTreeMap::new(),
        open_items_as_of: None,
        rea: fa_journal::rea::ReaSnapshot {
            known_at: CommitSeq(20),
            parties,
            instruments: BTreeMap::new(),
            legal_entities: BTreeMap::new(),
            external_ids: BTreeMap::new(),
            relationships: Vec::new(),
            events: BTreeMap::new(),
            deposit_profiles: Vec::new(),
        },
        declared_entities: BTreeMap::new(),
        attestations: BTreeMap::new(),
        documents: BTreeMap::new(),
        supplements: BTreeMap::new(),
        bank_reconciliations: None,
        bank_transfers: None,
        time_zone_policy: None,
        inputs_digest: [0u8; 32],
    };

    // Positive: fresh PAID fold verifies cleanly and excludes the un-partied entry.
    let observed = paid(&snapshot).expect("paid fold");
    assert_eq!(
        observed.edges.len(),
        1,
        "un-partied entry must contribute zero PAID edges"
    );
    assert_eq!(observed.edges[0].from, party_a);
    assert_eq!(observed.edges[0].to, party_b);
    assert_eq!(observed.edges[0].mantissa, 100_000);
    let verified = verify_paid_projection(&observed, &snapshot).expect("valid PAID projection");
    assert_eq!(verified, observed);

    // Planted negative 1: 1-cent corruption on a PAID edge triggers ProjectionDrift.
    let mut corrupted_amount = observed.clone();
    corrupted_amount.edges[0].mantissa = 100_001;
    assert!(
        matches!(
            verify_paid_projection(&corrupted_amount, &snapshot),
            Err(LanternError::Register(
                fa_registers::RegisterError::ProjectionDrift(_)
            ))
        ),
        "1-cent tampered PAID edge must fail verification with ProjectionDrift"
    );

    // Planted negative 2: digest-only 1-bit tamper triggers ProjectionDrift.
    let mut corrupted_digest = observed.clone();
    corrupted_digest.digest[0] ^= 0x01;
    assert!(
        matches!(
            verify_paid_projection(&corrupted_digest, &snapshot),
            Err(LanternError::Register(
                fa_registers::RegisterError::ProjectionDrift(_)
            ))
        ),
        "tampered PAID digest must fail verification with ProjectionDrift"
    );

    // Planted negative 3: dropping the edge or forging an extra PAID edge triggers ProjectionDrift.
    let mut dropped = observed.clone();
    dropped.edges.clear();
    assert!(
        matches!(
            verify_paid_projection(&dropped, &snapshot),
            Err(LanternError::Register(
                fa_registers::RegisterError::ProjectionDrift(_)
            ))
        ),
        "dropped PAID edge must fail verification with ProjectionDrift"
    );

    let mut forged_extra = observed;
    forged_extra.edges.push(FlowEdge {
        from: BOOK_NODE,
        to: party_b,
        unit_id: 0,
        period: "FY2026-P02".into(),
        mantissa: 55_000,
        contributions: 1,
    });
    assert!(
        matches!(
            verify_paid_projection(&forged_extra, &snapshot),
            Err(LanternError::Register(
                fa_registers::RegisterError::ProjectionDrift(_)
            ))
        ),
        "forged PAID edge from un-partied entry must fail verification with ProjectionDrift"
    );
}
