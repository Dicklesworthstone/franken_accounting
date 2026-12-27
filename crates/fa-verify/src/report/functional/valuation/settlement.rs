//! Source-bound RemainingCarryingValue replay, independent of journal code.
//!
//! A recorded application consumes its target's remaining native and base
//! amounts. Exact reversals negate the recorded effect, including a reversal
//! of a reversal; they never reprice an old application against a new pool.

mod allocated;
mod terms;

use super::{
    BookParameters, LeafEnvelope, Leg, ParsedEntry, Rate, Reader, ReportError, failed, law_oid,
    metadata, registry,
};
use std::collections::{BTreeMap, BTreeSet};

type Target = (usize, u16);
type Components = BTreeMap<usize, Vec<(std::ops::Range<usize>, Target)>>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct AllocationRoute {
    pub(super) entry: u128,
    pub(super) digest: [u8; 32],
    pub(super) valuation: u128,
    pub(super) unrealized: u128,
}

pub(super) struct AllocationUpdate {
    pub(super) target: Target,
    pub(super) valuation: i128,
    pub(super) route: AllocationRoute,
    pub(super) date: i32,
}

#[derive(Clone)]
struct ReleaseCoverage {
    source: u128,
    route: AllocationRoute,
    valuation_ordinal: Option<usize>,
}

/// Checked carrying components, retained only at publications that change a
/// target. Revaluation and allocated settlement consume these snapshots
/// instead of trusting amounts or source digests asserted by their own bases.
#[derive(Clone, Copy)]
pub(super) struct Remaining {
    pub(super) native: i128,
    pub(super) historical: i128,
    pub(super) valuation: i128,
    pub(super) allocated: Option<AllocationRoute>,
    pub(super) source_digest: [u8; 32],
    pub(super) latest_effective: i32,
}

#[derive(Clone, Copy)]
struct CarryingTransferValuationCoverage {
    src_account: u128,
    src_valuation: u128,
    dst_account: u128,
    dst_valuation: u128,
}

#[derive(Default)]
pub(super) struct CheckedCarrying {
    pub(super) changes: BTreeMap<Target, Vec<(u64, Remaining)>>,
    pub(super) reversals: BTreeMap<usize, usize>,
    allocations: BTreeSet<usize>,
    releases: BTreeMap<usize, Vec<ReleaseCoverage>>,
    carrying_transfers: BTreeMap<usize, CarryingTransferValuationCoverage>,
    /// Checked exact undos of item revaluations, by their revaluation.
    item_undos: BTreeMap<usize, usize>,
}

impl CheckedCarrying {
    pub(super) fn covers_valuation(
        &self,
        index: usize,
        source: u128,
        valuation: u128,
        unrealized: u128,
        legs: &[Vec<Leg>],
    ) -> Result<(), ReportError> {
        if let Some(ct) = self.carrying_transfers.get(&index) {
            let entry_legs = &legs[index];
            if entry_legs.len() != 4 {
                return Err(invalid(
                    "carrying-transfer valuation coverage requires 4-leg entry",
                ));
            }
            let mut matched = false;
            for (ord, leg) in entry_legs.iter().enumerate() {
                if leg.account != valuation {
                    continue;
                }
                if (ord == 2 && ct.src_valuation == valuation && ct.src_account == source)
                    || (ord == 3 && ct.dst_valuation == valuation && ct.dst_account == source)
                {
                    matched = true;
                } else {
                    return Err(invalid(
                        "carrying-transfer leg on valuation account disagrees with source route",
                    ));
                }
            }
            if !matched {
                return Err(invalid(
                    "carrying-transfer valuation coverage does not cover this valuation account",
                ));
            }
            return Ok(());
        }
        // An exact undo mirrors its revaluation's checked route pairs, so it
        // covers the accounts that revaluation covered (fa-pen1).
        if let Some(&revaluation) = self.item_undos.get(&index) {
            return if self.allocations.contains(&revaluation) {
                Ok(())
            } else {
                Err(invalid(
                    "an item revaluation's undo has no checked revaluation",
                ))
            };
        }
        let releases = self.releases.get(&index).ok_or_else(|| {
            invalid("dedicated valuation history contains an unrelated or unchecked adjustment")
        })?;
        check_release_coverage(releases, index, source, valuation, unrealized, legs)
    }

    fn record(&mut self, target: Target, sequence: u64, state: &Carrying) {
        self.changes.entry(target).or_default().push((
            sequence,
            Remaining {
                native: state.native,
                historical: state.base,
                valuation: state.valuation,
                allocated: state.allocated,
                source_digest: state.source_hash.finalize(),
                latest_effective: state.latest_effective,
            },
        ));
    }

    pub(super) fn remaining(&self, target: Target, at: u64) -> Option<Remaining> {
        let changes = self.changes.get(&target)?;
        let end = changes.partition_point(|(sequence, _)| *sequence <= at);
        end.checked_sub(1).map(|last| changes[last].1)
    }

    /// Effective-date selection is needed for the complete closing
    /// population; the full-prefix check separately rejects a later undo.
    pub(super) fn is_live(
        &self,
        source: usize,
        at: u64,
        day: i32,
        envelopes: &[LeafEnvelope],
    ) -> Result<bool, ReportError> {
        let mut live = true;
        let mut parent = source;
        while let Some(&child) = self.reversals.get(&parent) {
            if envelopes[child].commit_seq > at {
                break;
            }
            if effective(&envelopes[child])? <= day {
                if effective(&envelopes[parent])? > day {
                    return Err(invalid(
                        "a selected reversal's parent is outside the effective population",
                    ));
                }
                live = !live;
            }
            parent = child;
        }
        Ok(live)
    }
}

fn check_release_coverage(
    releases: &[ReleaseCoverage],
    index: usize,
    source: u128,
    valuation: u128,
    unrealized: u128,
    legs: &[Vec<Leg>],
) -> Result<(), ReportError> {
    let mut covered = BTreeSet::new();
    for release in releases
        .iter()
        .filter(|release| release.route.valuation == valuation)
    {
        if release.source != source || release.route.unrealized != unrealized {
            return Err(invalid(
                "a valuation release belongs to another source or route",
            ));
        }
        covered.extend(release.valuation_ordinal);
    }
    if legs[index]
        .iter()
        .enumerate()
        .any(|(ordinal, leg)| leg.account == valuation && !covered.contains(&ordinal))
    {
        return Err(invalid(
            "dedicated valuation account contains an uncovered settlement leg",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Effect {
    target: Target,
    native: i128,
    base: i128,
    valuation: i128,
}
struct Carrying {
    original_native: i128,
    original_base: i128,
    original_valuation: i128,
    native: i128,
    base: i128,
    valuation: i128,
    allocated: Option<AllocationRoute>,
    /// An item revaluation has valued the item, even one since undone. A
    /// reversal of its source is then dated on or after its latest effect,
    /// as the kernel requires of every item a revaluation allocated.
    revalued: bool,
    source_hash: crate::blake3::Hasher,
    latest_effective: i32,
    /// The entry that last changed the item, `None` while it stands as
    /// recorded; an item revaluation is undone only while it is this entry.
    latest_effect: Option<usize>,
}
/// An item's valuation before an item revaluation changed it, which that
/// revaluation's exact Reversal restores (fa-pen1).
#[derive(Clone, Copy)]
struct PriorValuation {
    valuation: i128,
    allocated: Option<AllocationRoute>,
    latest_effective: i32,
    latest_effect: Option<usize>,
}
struct History<'a> {
    spec: &'a BookParameters,
    registry: &'a registry::FunctionalRegistry,
    rates: &'a BTreeMap<[u8; 32], Rate>,
    envelopes: &'a [LeafEnvelope],
    records: &'a [(usize, &'a [u8])],
    legs: &'a [Vec<Leg>],
    parsed: &'a BTreeMap<usize, ParsedEntry>,
    migration_activations: &'a BTreeMap<u64, u64>,
    releases: BTreeMap<usize, Vec<allocated::Release>>,
    terms: BTreeMap<usize, terms::Components>,
}

pub(super) fn source_hasher(
    identity: u128,
    digest: [u8; 32],
    ordinal: u16,
) -> crate::blake3::Hasher {
    let mut hash = crate::blake3::Hasher::new();
    hash.update(b"fa:allocated-carrying-source:v1");
    hash.update(&identity.to_le_bytes());
    hash.update(&digest);
    hash.update(&ordinal.to_le_bytes());
    hash
}

fn bind_effect(
    state: &mut Carrying,
    index: usize,
    envelopes: &[LeafEnvelope],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
) {
    state
        .source_hash
        .update(&envelopes[index].commit_seq.to_le_bytes());
    state
        .source_hash
        .update(&infos[&index].identity.to_le_bytes());
    state.source_hash.update(&envelopes[index].record_digest);
}

fn invalid(detail: &str) -> ReportError {
    failed("functional_carrying", detail)
}
fn sub(a: i128, b: i128) -> Result<i128, ReportError> {
    a.checked_sub(b)
        .ok_or_else(|| invalid("remaining carrying amount overflow"))
}
fn negate(value: i128) -> Result<i128, ReportError> {
    value
        .checked_neg()
        .ok_or_else(|| invalid("recorded carrying undo overflow"))
}
fn effective(envelope: &LeafEnvelope) -> Result<i32, ReportError> {
    envelope
        .effective_day
        .ok_or_else(|| invalid("a carrying source or application has no effective date"))
}
/// The three independently checked source-bound carrying laws.
fn carries(entry: &ParsedEntry) -> bool {
    entry
        .base
        .as_ref()
        .is_some_and(|claim| [law_oid(4), law_oid(10), law_oid(11)].contains(&claim.law))
}
/// A foreign-currency leg's application outside a carrying law, or any
/// application a reversal authors. Checked whether or not the prefix holds a
/// carrying entry, so such an application never passes vacuously.
///
/// Goods or shares sold out of a lot are applied to the purchase as well. A
/// quantity has no amount in the book's currency to relieve: its cost is the
/// companion leg in that currency. Foreign money without its value has none
/// either, and it is still an application outside the carrying laws.
fn unsupported_application(
    spec: &BookParameters,
    registry: &registry::FunctionalRegistry,
    envelope: &LeafEnvelope,
    entry: &ParsedEntry,
    legs: &[Leg],
) -> bool {
    entry
        .details
        .iter()
        .zip(legs)
        .zip(&entry.amounts)
        .any(|((detail, leg), amount)| {
            let money = amount.is_some()
                || registry
                    .units
                    .get(&leg.unit)
                    .is_some_and(|unit| unit.currency);
            !detail.settlements.is_empty()
                && (envelope.class == 4 || money && leg.unit != spec.base && !carries(entry))
        })
}
fn unsupported_application_error() -> ReportError {
    failed(
        "supported_report",
        "foreign applications require source-bound SettlementCarryingBasis and reversals cannot author fresh applications",
    )
}

struct RouteEpoch {
    effective: i32,
    entry: u128,
    digest: [u8; 32],
    rows: BTreeMap<u128, (u128, u128)>,
}

/// Decode all declared route epochs, including future-effective maps. The
/// native carrying law refuses aggregate adjustments without an item-level
/// allocation even when the route was declared after the original invoice.
fn add_routes(
    raw: &[u8],
    book_id: &[u8; 16],
    entry: u128,
    base: u32,
    routes: &mut BTreeMap<u128, (u128, u128)>,
    epochs: &mut Vec<RouteEpoch>,
) -> Result<(), ReportError> {
    let mut r = Reader::new(raw);
    if r.fixed::<13>("fx_routes.magic")? != *b"FA-FX-ROUTES\0" || r.u16("fx_routes.version")? != 1 {
        return Err(invalid("unsupported FX revaluation route declaration"));
    }
    let effective_from = r.i32("fx_routes.effective_from")?;
    if r.u32("fx_routes.base")? != base {
        return Err(invalid("FX route base differs from the functional unit"));
    }
    let count = r.count(4096, 48, "fx_routes.routes")?;
    if count == 0 {
        return Err(invalid("FX revaluation route map is empty"));
    }
    let mut previous = None;
    let mut epoch = BTreeMap::new();
    for _ in 0..count {
        let source = r.u128("fx_routes.source")?;
        let valuation = r.u128("fx_routes.valuation")?;
        let unrealized = r.u128("fx_routes.unrealized")?;
        if previous.is_some_and(|last| last >= source)
            || source == valuation
            || source == unrealized
            || valuation == unrealized
        {
            return Err(invalid(
                "FX routes must be ordered and use distinct accounts",
            ));
        }
        previous = Some(source);
        epoch.insert(source, (valuation, unrealized));
    }
    r.finish("FX revaluation routes")?;
    if routes
        .iter()
        .any(|(source, route)| epoch.get(source) != Some(route))
    {
        return Err(invalid(
            "an established FX source/valuation route cannot be removed or reassigned",
        ));
    }
    let digest = super::framed_hash(b"fa:fx-revaluation-routes:v1", &[book_id, raw]);
    epochs.push(RouteEpoch {
        effective: effective_from,
        entry,
        digest,
        rows: epoch.clone(),
    });
    *routes = epoch;
    Ok(())
}

fn active_route_for(
    epochs: &[RouteEpoch],
    day: i32,
    source_account: u128,
) -> Option<AllocationRoute> {
    let selected = epochs
        .iter()
        .filter(|ep| ep.effective <= day)
        .max_by_key(|ep| ep.effective)?;
    let &(valuation, unrealized) = selected.rows.get(&source_account)?;
    Some(AllocationRoute {
        entry: selected.entry,
        digest: selected.digest,
        valuation,
        unrealized,
    })
}

impl History<'_> {
    fn initial(
        &self,
        target: Target,
        infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    ) -> Result<Carrying, ReportError> {
        let (source, ordinal) = target;
        let native = self.legs[source][usize::from(ordinal)].mantissa;
        let base = self.parsed[&source].value(usize::from(ordinal))?;
        Ok(Carrying {
            original_native: native,
            original_base: base,
            original_valuation: 0,
            native,
            base,
            valuation: 0,
            allocated: None,
            revalued: false,
            source_hash: source_hasher(
                infos[&source].identity,
                self.envelopes[source].record_digest,
                ordinal,
            ),
            latest_effective: effective(&self.envelopes[source])?,
            latest_effect: None,
        })
    }

    fn target(
        &self,
        entry: usize,
        ordinal: usize,
        identities: &BTreeMap<u128, usize>,
        infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    ) -> Result<Target, ReportError> {
        let leg = &self.legs[entry][ordinal];
        let [reference] = self.parsed[&entry].details[ordinal].settlements.as_slice() else {
            return Err(invalid("each FX applying leg must name exactly one target"));
        };
        let target = *identities
            .get(&reference.target)
            .ok_or_else(|| invalid("carrying target identity is absent from the prefix"))?;
        let source_envelope = &self.envelopes[target];
        let envelope = &self.envelopes[entry];
        let same_publication = source_envelope.commit_seq == envelope.commit_seq;
        let fresh_source = if same_publication {
            let (length, record) = self.records[target];
            let shape = metadata::entry_source_shape(&record[..length], source_envelope)?;
            source_envelope.class == 1
                && source_envelope.branch_id == [0; 16]
                && infos[&target].origin == 0
                && shape.lifecycle_free
                && shape.descriptive_only
                && self.parsed[&target]
                    .details
                    .iter()
                    .all(|detail| detail.settlements.is_empty())
                && self.parsed[&entry]
                    .base
                    .as_ref()
                    .is_some_and(|claim| claim.law == law_oid(4))
        } else {
            false
        };
        if reference.digest != source_envelope.record_digest
            || source_envelope.book_id != envelope.book_id
            || source_envelope.branch_id != envelope.branch_id
            || source_envelope.commit_seq > envelope.commit_seq
            || same_publication && !fresh_source
            || source_envelope.class == 12
                && self
                    .migration_activations
                    .get(&(target as u64))
                    .is_none_or(|activated| *activated >= envelope.commit_seq)
            || !matches!(source_envelope.class, 1 | 3 | 5..=15)
            || reference.unit != leg.unit
            || reference.amount <= 0
            || reference.amount > leg.mantissa
            || reference.amount != leg.mantissa
                && self.parsed[&entry]
                    .base
                    .as_ref()
                    .is_none_or(|claim| claim.law != law_oid(11))
        {
            return Err(invalid(
                "application must name an exact earlier target or one fresh quoted Original in an unambiguous atomic publication",
            ));
        }
        let source = self.legs[target]
            .get(usize::from(reference.ordinal))
            .ok_or_else(|| invalid("carrying target leg ordinal is absent"))?;
        let details = &self.parsed[&target].details[usize::from(reference.ordinal)];
        let original = &self.parsed[&target];
        if source.unit == self.spec.base
            || source.unit != leg.unit
            || source.account != leg.account
            || source.debit == leg.debit
            || source.mantissa <= 0
            || details.base_amount.is_none()
            || !details.settlements.is_empty()
            || details.dimensions != self.parsed[&entry].details[ordinal].dimensions
            || original.base.as_ref().is_none_or(|claim| {
                !(claim.law == law_oid(1)
                    || claim.law == law_oid(3)
                    || (claim.law == law_oid(12)
                        && source_envelope.class == 6
                        && reference.ordinal == 1))
            })
        {
            return Err(invalid(
                "carrying relief requires the opposite side of one original SpotClose/PeriodAverage/CarryingTransfer foreign item with identical dimensions and no outgoing applications",
            ));
        }
        Ok((target, reference.ordinal))
    }

    /// The envelope ordinal is VID order, not execution order. A fresh,
    /// nonapplying Original and its unique carrying consumer instead form an
    /// acyclic accounting dependency. No other sibling may change that source
    /// or its dedicated valuation account. Native admission separately proves
    /// that the source was staged before its consumer.
    fn fresh_publication_targets(
        &self,
        group: &[usize],
        components: &Components,
        routes: &BTreeMap<u128, (u128, u128)>,
    ) -> Result<BTreeSet<Target>, ReportError> {
        let sequence = self.envelopes[group[0]].commit_seq;
        let fresh: BTreeSet<_> = group
            .iter()
            .flat_map(|index| components.get(index).into_iter().flatten())
            .filter_map(|(_, target)| {
                (self.envelopes[target.0].commit_seq == sequence).then_some(*target)
            })
            .collect();
        if fresh.is_empty() {
            return Ok(fresh);
        }
        let mut targets = BTreeSet::new();
        for index in group {
            for (_, target) in components.get(index).into_iter().flatten() {
                if !targets.insert(*target) {
                    return Err(invalid(
                        "a fresh-source publication requires one carrying effect per target leg",
                    ));
                }
            }
        }
        let sources: BTreeSet<_> = targets
            .iter()
            .map(|(source, ordinal)| self.legs[*source][usize::from(*ordinal)].account)
            .collect();
        let valuations: BTreeSet<_> = routes
            .iter()
            .filter(|(source, _)| sources.contains(*source))
            .map(|(_, (valuation, _))| *valuation)
            .collect();
        for &index in group {
            let envelope = &self.envelopes[index];
            let entry = &self.parsed[&index];
            // Native draft promotion co-publishes its lifecycle record.
            if envelope.class == 25 && self.legs[index].is_empty() {
                continue;
            }
            let (length, record) = self.records[index];
            let shape = metadata::entry_source_shape(&record[..length], envelope)?;
            if carries(entry) {
                let allocated = entry
                    .base
                    .as_ref()
                    .is_some_and(|claim| claim.law == law_oid(10));
                if !matches!(envelope.class, 1 | 7)
                    || !shape.lifecycle_free
                    || shape.aggregate_basis && !allocated
                    || !allocated
                        && self.legs[index]
                            .iter()
                            .any(|leg| valuations.contains(&leg.account))
                {
                    return Err(invalid(
                        "fresh-source carrying siblings cannot undo, revalue or poison a source's valuation account",
                    ));
                }
                // Allocated companions retain the complete route coverage
                // check below; the fresh target itself cannot be allocated.
            } else if envelope.class != 1
                || !shape.lifecycle_free
                || shape.aggregate_basis
                || entry
                    .details
                    .iter()
                    .any(|detail| !detail.settlements.is_empty())
                || self.legs[index].iter().enumerate().any(|(ordinal, leg)| {
                    valuations.contains(&leg.account)
                        || sources.contains(&leg.account)
                            && !u16::try_from(ordinal)
                                .ok()
                                .is_some_and(|ordinal| fresh.contains(&(index, ordinal)))
                })
            {
                return Err(invalid(
                    "fresh-source companions must be nonapplying Originals isolated from carried source and valuation accounts",
                ));
            }
        }
        Ok(fresh)
    }

    fn ranges(&self, index: usize) -> Result<Vec<std::ops::Range<usize>>, ReportError> {
        if self.parsed[&index]
            .base
            .as_ref()
            .is_some_and(|claim| claim.law == law_oid(11))
        {
            let ranges: Vec<_> = self.parsed[&index]
                .details
                .iter()
                .zip(&self.legs[index])
                .enumerate()
                .filter(|(_, (detail, leg))| {
                    leg.unit != self.spec.base && !detail.settlements.is_empty()
                })
                .map(|(ordinal, _)| ordinal..ordinal + 1)
                .collect();
            if ranges.is_empty() {
                return Err(invalid(
                    "SettlementSpotCarrying requires a foreign application",
                ));
            }
            return Ok(ranges);
        }
        let mut starts = Vec::new();
        for (ordinal, detail) in self.parsed[&index].details.iter().enumerate() {
            if !detail.settlements.is_empty() {
                starts.push(ordinal);
            }
        }
        if starts.first() != Some(&0) {
            return Err(failed(
                "supported_report",
                "SettlementCarryingBasis requires complete ordered source-bound components beginning with an explicit application",
            ));
        }
        starts.push(self.legs[index].len());
        Ok(starts.windows(2).map(|pair| pair[0]..pair[1]).collect())
    }

    fn component(
        &self,
        index: usize,
        range: std::ops::Range<usize>,
        target: Target,
        carrying: &Carrying,
    ) -> Result<Effect, ReportError> {
        let entry = &self.parsed[&index];
        let claim = entry.base.as_ref().expect("settlement claim checked");
        if claim.law == law_oid(11) {
            return self.spot_component(index, range.start, target, carrying);
        }
        let [rate_oid] = claim.rates.as_slice() else {
            return Err(invalid(
                "settlement requires exactly one authenticated Settlement Rate",
            ));
        };
        let rate = &self.rates[rate_oid];
        let date = effective(&self.envelopes[index])?;
        if claim.residual.is_some()
            || rate.purpose != 4
            || rate.date > date
            || date < carrying.latest_effective
        {
            return Err(invalid(
                "settlement requires no residual, an eligible Settlement Rate, and a date no earlier than the target or any recorded application/undo",
            ));
        }
        let entities = &entry.entities[range.clone()];
        let settled = &self.legs[index][range.start];
        if settled.unit != rate.quote
            || settled.mantissa > carrying.native
            || carrying.native <= 0
            || entities.iter().any(|entity| entity != &entities[0])
        {
            return Err(invalid(
                "settlement exceeds its open native item or mixes currencies/entities",
            ));
        }
        let relief = if settled.mantissa == carrying.native {
            carrying.base
        } else {
            super::super::arithmetic::convert(
                carrying.base,
                0,
                0,
                settled.mantissa as u128,
                carrying.native as u128,
            )?
        };
        let differences = self
            .terms
            .get(&index)
            .and_then(|components| components.get(&range.start))
            .map_or(&[][..], Vec::as_slice);
        terms::component(self, index, range, target, relief, differences)
    }

    fn spot_component(
        &self,
        index: usize,
        ordinal: usize,
        target: Target,
        carrying: &Carrying,
    ) -> Result<Effect, ReportError> {
        let entry = &self.parsed[&index];
        let claim = entry.base.as_ref().expect("spot claim checked");
        let leg = &self.legs[index][ordinal];
        let [reference] = entry.details[ordinal].settlements.as_slice() else {
            return Err(invalid("spot application needs one target"));
        };
        let date = effective(&self.envelopes[index])?;
        let mut quotes = claim
            .rates
            .iter()
            .map(|oid| &self.rates[oid])
            .filter(|rate| rate.quote == leg.unit);
        let Some(rate) = quotes.next() else {
            return Err(invalid("spot application has no retained quote"));
        };
        if quotes.next().is_some()
            || rate.purpose != 4
            || rate.date != date
            || rate.base != self.spec.base
            || claim.residual.is_some()
            || date < carrying.latest_effective
            || reference.amount > carrying.native
            || carrying.native <= 0
        {
            return Err(invalid(
                "spot application quote, chronology or remaining native amount differs",
            ));
        }
        let expected = if reference.amount == carrying.native {
            carrying.base
        } else {
            super::super::arithmetic::convert(
                carrying.base,
                0,
                0,
                reference.amount as u128,
                carrying.native as u128,
            )?
        };
        let recorded = super::super::arithmetic::convert(
            reference.amount,
            self.registry.units[&leg.unit].scale,
            self.registry.units[&self.spec.base].scale,
            rate.numerator,
            rate.denominator,
        )?;
        if recorded != expected {
            return Err(invalid(
                "spot quote relief differs from RemainingCarryingValue; explicit FX effects are required",
            ));
        }
        Ok(Effect {
            target,
            native: reference.amount,
            base: recorded,
            valuation: 0,
        })
    }
}

fn set_live(
    root: usize,
    is_live: bool,
    live: &mut BTreeSet<usize>,
    postings: &mut BTreeMap<u128, BTreeSet<(u64, usize)>>,
    envelopes: &[LeafEnvelope],
    legs: &[Vec<Leg>],
) {
    let key = (envelopes[root].commit_seq, root);
    if is_live {
        live.insert(root);
        for leg in &legs[root] {
            postings.entry(leg.account).or_default().insert(key);
        }
    } else {
        live.remove(&root);
        for leg in &legs[root] {
            if let Some(entries) = postings.get_mut(&leg.account) {
                entries.remove(&key);
            }
        }
    }
}

/// How many entries of its own publication each entry reverses, one after the
/// other. A batch stages a target before its reversal, while the leaves of one
/// publication stand in identity order (fa-7jga).
fn publication_depths(
    order: &[usize],
    parents: &BTreeMap<usize, usize>,
    envelopes: &[LeafEnvelope],
) -> Result<BTreeMap<usize, usize>, ReportError> {
    let mut depths: BTreeMap<usize, usize> = BTreeMap::new();
    for &index in order {
        let mut chain = Vec::new();
        let mut current = index;
        while !depths.contains_key(&current) {
            if chain.len() == order.len() {
                return Err(invalid("a chain of carrying reversals has no first entry"));
            }
            chain.push(current);
            match parents.get(&current) {
                Some(&parent) if envelopes[parent].commit_seq == envelopes[current].commit_seq => {
                    current = parent;
                }
                _ => break,
            }
        }
        let first = depths.get(&current).map_or(0, |depth| depth + 1);
        depths.extend(chain.into_iter().rev().zip(first..));
    }
    Ok(depths)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify(
    spec: &BookParameters,
    registry: &registry::FunctionalRegistry,
    rates: &BTreeMap<[u8; 32], Rate>,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &[u8])],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    legs: &[Vec<Leg>],
    parsed: &BTreeMap<usize, ParsedEntry>,
    parents: &BTreeMap<usize, usize>,
    migration_activations: &BTreeMap<u64, u64>,
    revaluations: &super::revaluation::Prepared<'_>,
    carrying_transfers: &BTreeMap<usize, &[u8]>,
) -> Result<(), ReportError> {
    let mut checked = CheckedCarrying::default();
    let history = History {
        spec,
        registry,
        rates,
        envelopes,
        records,
        legs,
        parsed,
        migration_activations,
        releases: allocated::read_history(spec, registry, envelopes, infos, parsed, parents)?,
        terms: terms::read_history(infos)?,
    };
    if carrying_transfers.is_empty()
        && !parsed.values().any(|entry| {
            carries(entry)
                || entry
                    .base
                    .as_ref()
                    .is_some_and(|claim| claim.law == law_oid(9) || claim.law == law_oid(12))
        })
    {
        if parsed.iter().any(|(&index, entry)| {
            unsupported_application(spec, registry, &envelopes[index], entry, &legs[index])
        }) {
            return Err(unsupported_application_error());
        }
        // Preserve the legacy direct/native reversal scope. Aggregate
        // revaluation still runs both complete source proofs, in publication
        // order, without imposing carrying-only reversal admission rules.
        let mut order: Vec<_> = parsed.keys().copied().collect();
        order.sort_by_key(|index| (envelopes[*index].commit_seq, infos[index].identity));
        for index in order {
            if !revaluations.verify_entry(index, &checked)?.is_empty() {
                return Err(invalid(
                    "item allocation requires the chronological carrying replay",
                ));
            }
        }
        return Ok(());
    }
    let mut identities = BTreeMap::new();
    for (&index, info) in infos {
        for identity in info.identities() {
            if identities
                .insert(identity, index)
                .is_some_and(|other| other != index)
            {
                return Err(invalid(
                    "carrying history has an ambiguous derived entry identity",
                ));
            }
        }
    }
    let mut order: Vec<_> = parsed.keys().copied().collect();
    // Two effects on one item still need publications of their own (below).
    let depths = publication_depths(&order, parents, envelopes)?;
    order.sort_by_key(|index| {
        (
            envelopes[*index].commit_seq,
            depths[index],
            infos[index].identity,
        )
    });
    let mut roots = BTreeMap::new();
    let mut children = BTreeSet::new();
    for &index in &order {
        if let Some(&parent) = parents.get(&index) {
            if envelopes[parent].commit_seq > envelopes[index].commit_seq
                || !children.insert(parent)
            {
                return Err(invalid(
                    "carrying reversals require a unique target that was not recorded later",
                ));
            }
            checked.reversals.insert(parent, index);
            roots.insert(index, roots[&parent]);
        } else {
            roots.insert(index, index);
        }
        if unsupported_application(
            spec,
            registry,
            &envelopes[index],
            &parsed[&index],
            &legs[index],
        ) {
            return Err(unsupported_application_error());
        }
    }
    let mut targets: BTreeMap<Target, Carrying> = BTreeMap::new();
    let mut components = Components::new();
    let mut decoded_transfers: BTreeMap<
        usize,
        (Target, crate::report::OfflineCarryingTransferBasis, &[u8]),
    > = BTreeMap::new();
    for &index in &order {
        if envelopes[index].class != 4
            && let Some(&raw) = carrying_transfers.get(&index)
        {
            if envelopes[index].class != 6 {
                return Err(invalid(
                    "CarryingTransfer belongs only to Reclassification or its exact Reversal",
                ));
            }
            let basis = crate::report::OfflineCarryingTransferBasis::decode(raw)?;
            let source_idx = *identities.get(&basis.source_vid).ok_or_else(|| {
                invalid("CarryingTransfer source entry identity is absent from the prefix")
            })?;
            if envelopes[source_idx].record_digest != basis.source_digest {
                return Err(invalid(
                    "CarryingTransfer source_digest disagrees with the retained source entry",
                ));
            }
            let source_ord = usize::from(basis.source_ordinal);
            let src_leg = legs[source_idx]
                .get(source_ord)
                .ok_or_else(|| invalid("CarryingTransfer source_ordinal out of bounds"))?;
            if src_leg.unit == spec.base {
                return Err(invalid(
                    "CarryingTransfer applies only to foreign-currency source legs",
                ));
            }
            if !infos[&index]
                .supersession
                .contains(&(basis.source_vid, basis.source_digest, 3))
            {
                return Err(invalid(
                    "CarryingTransfer requires a Reclassifies supersession edge to its source entry",
                ));
            }
            let target = (source_idx, basis.source_ordinal);
            if let std::collections::btree_map::Entry::Vacant(slot) = targets.entry(target) {
                slot.insert(history.initial(target, infos)?);
            }
            decoded_transfers.insert(index, (target, basis, raw));
        }
        if envelopes[index].class == 4 || !carries(&parsed[&index]) {
            continue;
        }
        if !matches!(envelopes[index].class, 1 | 3 | 7) {
            return Err(invalid(
                "entry class cannot originate SettlementCarryingBasis",
            ));
        }
        let law = parsed[&index].base.as_ref().expect("carrying claim").law;
        if law == law_oid(11) && !matches!(envelopes[index].class, 1 | 3) {
            return Err(invalid(
                "entry class cannot originate SettlementSpotCarrying",
            ));
        }
        if law == law_oid(10) && !matches!(envelopes[index].class, 1 | 7) {
            return Err(invalid(
                "entry class cannot originate SettlementAllocatedCarrying",
            ));
        }
        let ranges = history.ranges(index)?;
        if let Some(declarations) = history.terms.get(&index) {
            terms::check_ranges(declarations, &ranges)?;
        }
        if law == law_oid(10) {
            allocated::check_ranges(&history.releases[&index], &ranges)?;
        }
        let mut seen = BTreeSet::new();
        for range in ranges {
            let target = history.target(index, range.start, &identities, infos)?;
            if !seen.insert(target) {
                return Err(invalid(
                    "settlement components must name distinct target legs",
                ));
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = targets.entry(target) {
                slot.insert(history.initial(target, infos)?);
            }
            components.entry(index).or_default().push((range, target));
        }
    }
    let mut effects: BTreeMap<usize, Vec<Effect>> = BTreeMap::new();
    // Each item revaluation's closing date and the valuations it replaced.
    let mut revalued: BTreeMap<usize, (i32, Vec<(Target, PriorValuation)>)> = BTreeMap::new();
    let mut live = BTreeSet::new();
    let mut postings = BTreeMap::<u128, BTreeSet<(u64, usize)>>::new();
    let mut routes = BTreeMap::<u128, (u128, u128)>::new();
    let mut route_epochs = Vec::<RouteEpoch>::new();
    let mut cursor = 0;
    while cursor < order.len() {
        let seq = envelopes[order[cursor]].commit_seq;
        let end =
            cursor + order[cursor..].partition_point(|index| envelopes[*index].commit_seq == seq);
        let group = &order[cursor..end];
        let fresh = history.fresh_publication_targets(group, &components, &routes)?;
        let mut impacts: BTreeMap<Target, Vec<(usize, Effect)>> = BTreeMap::new();
        let mut allocations = Vec::new();
        let mut item_undos = Vec::new();
        let mut release_coverage = BTreeMap::new();
        let mut ct_coverage = BTreeMap::new();
        let mut ct_dest_inits: Vec<(Target, Carrying)> = Vec::new();
        // Existing sources observe the complete pre-publication prefix.
        // A proved fresh dependency starts from its independently checked
        // Original native/base amounts. Revaluation still forbids siblings.
        for &index in group {
            for update in revaluations.verify_entry(index, &checked)? {
                allocations.push((index, update));
            }
            let current = if let Some(&parent) = parents.get(&index) {
                if revalued.contains_key(&parent) {
                    if group.len() != 1 {
                        return Err(invalid(
                            "an item revaluation's reversal is published on its own",
                        ));
                    }
                    item_undos.push((index, parent));
                } else if envelopes[parent].class == 4
                    && parsed[&parent]
                        .base
                        .as_ref()
                        .is_some_and(|claim| claim.law == law_oid(9))
                {
                    return Err(invalid("an item revaluation's undo is not reversed again"));
                }
                // Reversing a source cannot leave valuation behind, even if
                // this is the final record and no later report reprices it.
                for (_, state) in targets.range((parent, 0)..=(parent, u16::MAX)) {
                    if (state.allocated.is_some() || state.revalued)
                        && (state.valuation != state.original_valuation
                            || effective(&envelopes[index])? < state.latest_effective)
                    {
                        return Err(invalid(
                            "source undo strands an allocated valuation or predates its carrying history",
                        ));
                    }
                }
                if let Some(coverage) = checked.releases.get(&parent) {
                    let inherited = effects.get(&parent).ok_or_else(|| {
                        invalid("allocated reversal has no authenticated effects")
                    })?;
                    let reapplication = envelopes[parent].class == 4;
                    if inherited.len() != coverage.len() || reapplication && group.len() != 1 {
                        return Err(invalid(
                            "allocated reapplication requires complete inherited effects and a standalone publication",
                        ));
                    }
                    for (effect, release) in inherited.iter().zip(coverage) {
                        let state = &targets[&effect.target];
                        if effective(&envelopes[index])? < state.latest_effective {
                            return Err(invalid(
                                "allocated-settlement reversal precedes a later item allocation or application",
                            ));
                        }
                        if reapplication {
                            let route = state.allocated.ok_or_else(|| {
                                invalid("allocated reapplication has no current item allocation")
                            })?;
                            if !live.contains(&effect.target.0)
                                || route.valuation != release.route.valuation
                                || route.unrealized != release.route.unrealized
                            {
                                return Err(invalid(
                                    "allocated reapplication requires a live source and its retained route destinations",
                                ));
                            }
                        }
                    }
                    // Reversal chains inherit the independently reproduced
                    // signed relief. A later allocation changes capacity,
                    // not the original historical or valuation components.
                    release_coverage.insert(index, coverage.clone());
                }
                if let Some(&cov) = checked.carrying_transfers.get(&parent) {
                    ct_coverage.insert(index, cov);
                }
                effects
                    .get(&parent)
                    .into_iter()
                    .flatten()
                    .map(|effect| {
                        Ok(Effect {
                            target: effect.target,
                            native: negate(effect.native)?,
                            base: negate(effect.base)?,
                            valuation: negate(effect.valuation)?,
                        })
                    })
                    .collect::<Result<Vec<_>, ReportError>>()?
            } else if let Some((target, basis, _raw)) = decoded_transfers.get(&index) {
                if !live.contains(&target.0) {
                    return Err(invalid(
                        "CarryingTransfer target is not live at its precommit prefix",
                    ));
                }
                if envelopes[target.0].commit_seq > basis.known_at || basis.known_at >= seq {
                    return Err(invalid(
                        "CarryingTransfer basis known_at must lie between source commit and transfer commit",
                    ));
                }
                let entry_parsed = &parsed[&index];
                let claim = entry_parsed
                    .base
                    .as_ref()
                    .ok_or_else(|| invalid("CarryingTransfer lacks BaseTotals"))?;
                if claim.unit != spec.base || !claim.rates.is_empty() || claim.residual.is_some() {
                    return Err(invalid(
                        "CarryingTransfer must use book base unit without Rate documents or residuals",
                    ));
                }
                let state = &targets[target];
                let entry_day = effective(&envelopes[index])?;
                if entry_day < state.latest_effective {
                    return Err(invalid(
                        "CarryingTransfer effective date precedes source carrying history",
                    ));
                }
                let src_leg = &legs[target.0][usize::from(target.1)];
                let src_account = src_leg.account;
                let source_seq = envelopes[target.0].commit_seq;
                if routes.get(&src_account).is_some_and(|(valuation, _)| {
                    postings.get(valuation).is_some_and(|entries| {
                        entries
                            .range((source_seq, 0)..(seq, 0))
                            .any(|(_, adjustment)| {
                                !checked.allocations.contains(adjustment)
                                    && !checked.releases.contains_key(adjustment)
                                    && !checked.carrying_transfers.contains_key(adjustment)
                            })
                    })
                }) {
                    return Err(failed(
                        "supported_report",
                        "aggregate valuation adjustments have no registered per-item carrying allocation",
                    ));
                }
                let rem_base = state
                    .base
                    .checked_add(state.valuation)
                    .ok_or_else(|| invalid("CarryingTransfer remaining carrying base overflow"))?;
                if basis.source_remaining_native != state.native
                    || basis.source_remaining_base != rem_base
                {
                    return Err(invalid(
                        "CarryingTransfer basis remaining native/base diverges from recomputed source state",
                    ));
                }
                if basis.basis_digest != state.source_hash.finalize() {
                    return Err(invalid("CarryingTransfer basis_digest mismatch"));
                }
                let expected_hist = crate::report::half_even_carrying_relief(
                    state.base,
                    basis.moved_native,
                    state.native,
                )
                .ok_or_else(|| invalid("CarryingTransfer historical split overflow"))?;
                let expected_total = if state.valuation == 0 {
                    expected_hist
                } else {
                    crate::report::half_even_carrying_relief(
                        rem_base,
                        basis.moved_native,
                        state.native,
                    )
                    .ok_or_else(|| invalid("CarryingTransfer total relief overflow"))?
                };
                let expected_val = sub(expected_total, expected_hist)?;
                if basis.moved_historical_base != expected_hist
                    || basis.moved_valuation_base != expected_val
                    || basis.moved_base != expected_total
                {
                    return Err(invalid(
                        "CarryingTransfer historical/valuation split does not match RemainingCarryingValue (HalfEven)",
                    ));
                }
                let entry_legs = &legs[index];
                let expected_leg_count = if expected_val == 0 { 2 } else { 4 };
                if entry_legs.len() != expected_leg_count {
                    return Err(invalid(
                        "CarryingTransfer leg count disagrees with moved_valuation_base",
                    ));
                }
                let rel_leg = &entry_legs[0];
                let dst_leg = &entry_legs[1];
                let src_dims = &parsed[&target.0].details[usize::from(target.1)].dimensions;
                if rel_leg.unit != src_leg.unit
                    || dst_leg.unit != src_leg.unit
                    || rel_leg.mantissa != basis.moved_native
                    || dst_leg.mantissa != basis.moved_native
                    || rel_leg.account != src_leg.account
                    || rel_leg.debit != !src_leg.debit
                    || dst_leg.debit != src_leg.debit
                    || &entry_parsed.details[0].dimensions != src_dims
                    || (dst_leg.account == src_leg.account
                        && &entry_parsed.details[1].dimensions == src_dims)
                    || entry_parsed.details[0].base_amount != Some((spec.base, expected_hist))
                    || entry_parsed.details[1].base_amount != Some((spec.base, expected_hist))
                    || entry_parsed.values(0..2)? != [expected_hist; 2]
                {
                    return Err(invalid(
                        "CarryingTransfer foreign legs[0..2] disagree with source relief, destination, or historical base",
                    ));
                }
                let mut expected_gross = expected_hist;
                let mut dst_alloc_route = None;
                if expected_val != 0 {
                    let src_route = active_route_for(&route_epochs, entry_day, src_leg.account)
                        .ok_or_else(|| {
                            invalid("CarryingTransfer source lacks active FX revaluation route")
                        })?;
                    let dst_route = active_route_for(&route_epochs, entry_day, dst_leg.account)
                        .ok_or_else(|| {
                            invalid(
                                "CarryingTransfer destination lacks active FX revaluation route",
                            )
                        })?;
                    let val_mag = expected_val
                        .checked_abs()
                        .ok_or_else(|| invalid("CarryingTransfer valuation magnitude overflow"))?;
                    let est_debit = if expected_val > 0 {
                        src_leg.debit
                    } else {
                        !src_leg.debit
                    };
                    let val_rel = &entry_legs[2];
                    let val_dst = &entry_legs[3];
                    if basis.source_valuation_account != Some(src_route.valuation)
                        || basis.destination_valuation_account != Some(dst_route.valuation)
                        || val_rel.account != src_route.valuation
                        || val_rel.debit != !est_debit
                        || val_rel.unit != spec.base
                        || val_rel.mantissa != val_mag
                        || entry_parsed.details[2].base_amount != Some((spec.base, val_mag))
                        || &entry_parsed.details[2].dimensions != src_dims
                        || val_dst.account != dst_route.valuation
                        || val_dst.debit != est_debit
                        || val_dst.unit != spec.base
                        || val_dst.mantissa != val_mag
                        || entry_parsed.details[3].base_amount != Some((spec.base, val_mag))
                        || entry_parsed.details[3].dimensions != entry_parsed.details[1].dimensions
                    {
                        return Err(invalid(
                            "CarryingTransfer valuation legs[2..4] disagree with active routes or moved_valuation_base",
                        ));
                    }
                    expected_gross = expected_gross
                        .checked_add(val_mag)
                        .ok_or_else(|| invalid("CarryingTransfer BaseTotals overflow"))?;
                    ct_coverage.insert(
                        index,
                        CarryingTransferValuationCoverage {
                            src_account: src_leg.account,
                            src_valuation: src_route.valuation,
                            dst_account: dst_leg.account,
                            dst_valuation: dst_route.valuation,
                        },
                    );
                    dst_alloc_route = Some(dst_route);
                }
                if claim.debits != expected_gross || claim.credits != expected_gross {
                    return Err(invalid(
                        "CarryingTransfer BaseTotals do not match historical + |valuation|",
                    ));
                }
                let dest_state = Carrying {
                    original_native: basis.moved_native,
                    original_base: expected_hist,
                    original_valuation: expected_val,
                    native: basis.moved_native,
                    base: expected_hist,
                    valuation: expected_val,
                    allocated: dst_alloc_route,
                    revalued: false,
                    source_hash: source_hasher(
                        infos[&index].identity,
                        envelopes[index].record_digest,
                        1,
                    ),
                    latest_effective: entry_day,
                    latest_effect: None,
                };
                ct_dest_inits.push(((index, 1), dest_state));
                vec![Effect {
                    target: *target,
                    native: basis.moved_native,
                    base: expected_hist,
                    valuation: expected_val,
                }]
            } else {
                let mut current = Vec::new();
                for (range, target) in components.get(&index).into_iter().flatten() {
                    if !live.contains(&target.0) && !fresh.contains(target) {
                        return Err(invalid(
                            "settlement target is reversed at its precommit prefix",
                        ));
                    }
                    let state = &targets[target];
                    let account = legs[target.0][usize::from(target.1)].account;
                    let source_seq = envelopes[target.0].commit_seq;
                    if routes.get(&account).is_some_and(|(valuation, _)| {
                        postings.get(valuation).is_some_and(|entries| {
                            entries
                                .range((source_seq, 0)..(seq, 0))
                                .any(|(_, adjustment)| {
                                    !checked.allocations.contains(adjustment)
                                        && !checked.releases.contains_key(adjustment)
                                        && !checked.carrying_transfers.contains_key(adjustment)
                                })
                        })
                    }) {
                        return Err(failed(
                            "supported_report",
                            "aggregate valuation adjustments have no registered per-item carrying allocation",
                        ));
                    }
                    let is_allocated = parsed[&index]
                        .base
                        .as_ref()
                        .is_some_and(|claim| claim.law == law_oid(10));
                    if state.allocated.is_some() && !is_allocated {
                        return Err(failed(
                            "supported_report",
                            "this target requires its registered allocated carrying relief",
                        ));
                    }
                    current.push(if is_allocated {
                        let before = seq
                            .checked_sub(1)
                            .ok_or_else(|| invalid("allocated application has sequence zero"))?;
                        let source_digest = checked
                            .remaining(*target, before)
                            .ok_or_else(|| {
                                invalid("allocated application has no checked carrying snapshot")
                            })?
                            .source_digest;
                        allocated::component(
                            &history,
                            index,
                            range.clone(),
                            *target,
                            state,
                            source_digest,
                        )?
                    } else {
                        history.component(index, range.clone(), *target, state)?
                    });
                }
                if let Some(releases) = history.releases.get(&index) {
                    let ranges = components.get(&index).expect("allocated component ranges");
                    let coverage = allocated::coverage(index, releases, ranges, legs);
                    // Dedicated valuation leaves of every retained route are
                    // reserved, including routes for other sources and epochs
                    // whose effective date lies after this payment.
                    for (&source, &(valuation, unrealized)) in &routes {
                        check_release_coverage(
                            &coverage, index, source, valuation, unrealized, legs,
                        )?;
                    }
                    release_coverage.insert(index, coverage);
                }
                current
            };
            for &effect in &current {
                impacts
                    .entry(effect.target)
                    .or_default()
                    .push((index, effect));
            }
            if !current.is_empty() {
                effects.insert(index, current);
            }
        }
        let mut affected_sources: BTreeSet<_> = impacts.keys().map(|target| target.0).collect();
        for (target, changes) in impacts {
            if changes.len() > 1
                && !changes.iter().all(|(index, effect)| {
                    envelopes[*index].class == 4 && effect.native < 0 && effect.base <= 0
                })
            {
                return Err(invalid(
                    "multiple carrying effects on one target share a publication without an execution order",
                ));
            }
            let state = targets.get_mut(&target).expect("authenticated target");
            for (index, effect) in changes {
                state.native = sub(state.native, effect.native)?;
                state.base = sub(state.base, effect.base)?;
                state.valuation = sub(state.valuation, effect.valuation)?;
                state.latest_effective = state.latest_effective.max(effective(&envelopes[index])?);
                state.latest_effect = Some(index);
                bind_effect(state, index, envelopes, infos);
            }
            check_state(state)?;
            checked.record(target, seq, state);
        }
        for (index, update) in allocations {
            let state = match targets.entry(update.target) {
                std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(history.initial(update.target, infos)?)
                }
            };
            let (_, priors) = revalued
                .entry(index)
                .or_insert_with(|| (update.date, Vec::new()));
            priors.push((
                update.target,
                PriorValuation {
                    valuation: state.valuation,
                    allocated: state.allocated,
                    latest_effective: state.latest_effective,
                    latest_effect: state.latest_effect,
                },
            ));
            state.valuation = update.valuation;
            state.allocated = Some(update.route);
            state.revalued = true;
            state.latest_effective = update.date;
            state.latest_effect = Some(index);
            bind_effect(state, index, envelopes, infos);
            check_state(state)?;
            checked.record(update.target, seq, state);
            checked.allocations.insert(index);
            affected_sources.insert(update.target.0);
        }
        // The exact undo of an item revaluation returns each item it valued
        // to the valuation, route and chronology it had before, and only
        // while that revaluation is still the item's latest effect.
        for (index, parent) in item_undos {
            let (date, priors) = &revalued[&parent];
            if effective(&envelopes[index])? < *date {
                return Err(invalid(
                    "an item revaluation's reversal precedes its closing date",
                ));
            }
            for (target, prior) in priors {
                let state = targets.get_mut(target).expect("allocated target");
                if state.latest_effect != Some(parent) {
                    return Err(invalid(
                        "an item revaluation's reversal follows a later effect on the item",
                    ));
                }
                state.valuation = prior.valuation;
                state.allocated = prior.allocated;
                // The floor is still the revaluation's own date. An undo on
                // it returns the prior floor; one dated later leaves the
                // valuation standing until its date, which becomes the floor,
                // as the kernel requires.
                let undone_on = effective(&envelopes[index])?;
                state.latest_effective = if undone_on > state.latest_effective {
                    undone_on
                } else {
                    prior.latest_effective
                };
                state.latest_effect = prior.latest_effect;
                bind_effect(state, index, envelopes, infos);
                check_state(state)?;
                checked.record(*target, seq, state);
                checked.item_undos.insert(index, parent);
                affected_sources.insert(target.0);
            }
        }
        for (dest_target, dest_state) in ct_dest_inits {
            checked.record(dest_target, seq, &dest_state);
            targets.insert(dest_target, dest_state);
        }
        checked.releases.extend(release_coverage);
        checked.carrying_transfers.extend(ct_coverage);
        for &index in group {
            let root = roots[&index];
            affected_sources.insert(root);
            let is_live = if parents.contains_key(&index) {
                !live.contains(&root)
            } else {
                true
            };
            set_live(root, is_live, &mut live, &mut postings, envelopes, legs);
            if let Some((14, raw)) = infos[&index].schema {
                add_routes(
                    raw,
                    &spec.book,
                    infos[&index].identity,
                    spec.base,
                    &mut routes,
                    &mut route_epochs,
                )?;
            }
        }
        for source in affected_sources {
            if !live.contains(&source)
                && targets
                    .range((source, 0)..=(source, u16::MAX))
                    .any(|(_, state)| {
                        state.native != state.original_native
                            || state.base != state.original_base
                            || state.valuation != state.original_valuation
                    })
            {
                return Err(invalid(
                    "a committed frontier strands carrying relief or valuation on a reversed source",
                ));
            }
        }
        cursor = end;
    }
    Ok(())
}

fn check_state(state: &Carrying) -> Result<(), ReportError> {
    let total = state
        .base
        .checked_add(state.valuation)
        .ok_or_else(|| invalid("remaining allocated carrying total overflow"))?;
    if state.native < 0
        || state.native > state.original_native
        || state.base < 0
        || state.base > state.original_base
        || total < 0
        || state.native == 0 && (state.base != 0 || state.valuation != 0)
    {
        return Err(invalid(
            "an application or exact undo exceeds its original capacity or strands carrying value",
        ));
    }
    Ok(())
}
