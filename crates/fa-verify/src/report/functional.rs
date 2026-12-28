//! Independently repriced functional-currency trial balances and statements.
//!
//! Complete signed history supplies entries, chart, fiscal periods and Rate
//! intake receipts. Book parameters are certificate/receipt-bound inputs, not
//! a proof of genesis. This profile verifies SpotClose, PeriodAverage and
//! source-bound SettlementCarryingBasis, aggregate PeriodEndRevaluation and
//! complete open-item PeriodEndItemRevaluation. SettlementAllocatedCarrying
//! independently releases each item's historical and total value. Reversals retain
//! their original valuations; item revaluation is corrected cumulatively.
//! Migration contributions use independently authenticated run bodies and
//! lifecycle controls; activation changes visibility and the watermark without
//! changing a chunk's birth. Source-bound native/carrying year-end closes are
//! independently reconstructed. Allocated settlements independently release
//! historical and total carrying values through the retained valuation route.
//! Translation remains unsupported until its separate source proofs can be replayed.
//! Dimension reports project only after this complete validation. Their
//! authenticated descendant identities bind the fold, and original leg
//! ordinals survive projection even when its displayed cells are one-sided.
//! Quantities have no amount here. Foreign money recorded without its value
//! is left out only together with its exact reversal.

pub(super) mod arithmetic;
mod calendar;
mod unvalued;
mod valuation;

use super::{
    Certificate, ReportError, Selection, VerifiedDimensionSelection, dimension, failed, metadata,
    open_items, registry, statement, text,
};
use crate::blake3::hash_parts;
use crate::codec::{Reader, Writer};
use crate::envelope::{LeafEnvelope, Leg};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) use arithmetic::convert_magnitude;
pub(super) use unvalued::Unvalued;
pub(super) use valuation::{AssumedInput, MAX_RATE_BYTES, MAX_RATES, verify_assumed};
pub(crate) use valuation::{RateTerms, law_oid, rate_terms};
pub(super) const MAX_BOOK_BYTES: usize = 1024 * 1024;
pub(super) const OUTPUT_FORMAT: &[u8] = b"fa:functional-trial-balance:v1";
pub(super) const DIMENSION_OUTPUT_FORMAT: &[u8] = b"fa:functional-dimension-trial-balance:v1";
pub(super) const STATEMENT_OUTPUT_FORMAT: &[u8] = b"fa:functional-statement:v1";
pub(super) const BOOK_PARAMETERS_SOURCE: &str =
    "certificate-bound-report-parameters; genesis-registration-not-proved";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFunctionalStatement {
    pub base_unit: u32,
    /// Every line uses independently checked retained base amounts. The
    /// complete historical chart supplies mappings, including zero balances.
    pub statement: statement::VerifiedStatement,
    /// The checkpoint does not authenticate the separate Book root vertex.
    pub book_parameters_source: &'static str,
}

/// Read the canonical inner statement after the complete functional output
/// has been independently reproduced. No producer-selected amount is trusted.
pub(super) fn statement_bytes(bytes: &[u8]) -> Result<&[u8], ReportError> {
    let mut r = Reader::new(bytes);
    if r.fixed::<{ STATEMENT_OUTPUT_FORMAT.len() }>("functional statement format")?
        != STATEMENT_OUTPUT_FORMAT
        || r.bytes(64, "functional statement valuation")? != b"retained-base-amounts"
    {
        return Err(failed(
            "statement_diff_selection",
            "invalid functional source wrapper",
        ));
    }
    let inner = r.bytes(super::MAX_REPORT_BUNDLE_BYTES, "functional statement")?;
    r.finish("functional statement output")?;
    Ok(inner)
}

/// A Rate document: its content id and its bytes.
type RateDocument<'a> = ([u8; 32], &'a [u8]);

/// The later source has already checked that the supplied Rate closure is
/// exact. Project the earlier source's set from its authenticated proposals,
/// never from its reported amounts, selected dates or producer-supplied list.
/// Replay will still check exactness, custody and first-use visibility at that
/// earlier frontier, so a later import cannot repair missing earlier evidence.
pub(super) fn historical_rates<'a>(
    documents: &[RateDocument<'a>],
    records: &[(usize, &[u8])],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
) -> Result<Vec<RateDocument<'a>>, ReportError> {
    let required = valuation::referenced_rates(records, infos)?;
    let selected: Vec<_> = documents
        .iter()
        .filter(|(oid, _)| required.contains(oid))
        .copied()
        .collect();
    if selected.len() != required.len() {
        return Err(failed(
            "functional_rates",
            "earlier statement has an incomplete original Rate closure",
        ));
    }
    Ok(selected)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFunctionalCell {
    pub account: u128,
    pub unit_id: u32,
    pub entity: Option<String>,
    pub debits: i128,
    pub credits: i128,
    pub entry_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFunctionalTrialBalance {
    pub base_unit: u32,
    pub effective_through: Option<i32>,
    pub activity: bool,
    pub periods: Vec<String>,
    pub cells: Vec<VerifiedFunctionalCell>,
    pub pending: Vec<VerifiedFunctionalCell>,
    pub watermark: Option<u64>,
    pub entries: u64,
    pub fold_digest: [u8; 32],
    pub accounts: BTreeMap<u128, super::VerifiedReportAccount>,
    /// The checkpoint does not authenticate the separate Book root vertex.
    pub book_parameters_source: &'static str,
}

fn add(a: i128, b: i128) -> Result<i128, ReportError> {
    a.checked_add(b)
        .ok_or_else(|| failed("functional_arithmetic", "functional amount overflow"))
}
fn framed_hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut w = Writer::default();
    for part in parts {
        w.bytes(part);
    }
    hash_parts(domain, &[&w.buf])
}

pub(super) struct BookParameters {
    pub(super) book: [u8; 16],
    pub(super) base: u32,
    pub(super) calendar: String,
    fiscal_calendar: calendar::Calendar,
    canonical: Vec<u8>,
    pub(super) entities: BTreeMap<u128, String>,
    pub(super) entity_names: BTreeMap<String, String>,
}
impl BookParameters {
    pub(super) fn read(bytes: &[u8], expected_book: &[u8; 16]) -> Result<Self, ReportError> {
        Self::read_with_time_policy(bytes, expected_book, false)
    }

    pub(super) fn read_with_time_policy(
        bytes: &[u8],
        expected_book: &[u8; 16],
        instant: bool,
    ) -> Result<Self, ReportError> {
        if bytes.len() > MAX_BOOK_BYTES {
            return Err(failed("bounded_input", "Book parameters exceed 1 MiB"));
        }
        let mut r = Reader::new(bytes);
        if r.u16("book.version")? != 2 {
            return Err(failed(
                "supported_report",
                "functional reports require version-2 Book parameters and complete period controls",
            ));
        }
        let book = r.fixed("book.id")?;
        if book != *expected_book {
            return Err(failed(
                "functional_book",
                "Book parameters belong to another book",
            ));
        }
        text(&mut r, 256, "book.name")?;
        let base = r.u32("book.base_unit")?;
        let calendar = text(&mut r, 64, "book.calendar")?.to_string();
        if calendar.is_empty() {
            return Err(failed("functional_book", "Book calendar is empty"));
        }
        let fiscal_calendar = calendar::Calendar::read(&mut r)?;
        if r.remaining() > 0 {
            let zone = r.u8("book.time_zone")?;
            let valid = match zone {
                0 => r.remaining() > 0,
                1 => true,
                2 => matches!(r.i32("book.time_zone.offset_minutes")?, -1439..=-1 | 1..=1439),
                _ => false,
            };
            if !valid {
                return Err(failed(
                    "functional_book",
                    "noncanonical time-zone parameter",
                ));
            }
        }
        let mut entities = BTreeMap::new();
        let mut entity_names = BTreeMap::new();
        if r.remaining() > 0 {
            let count = r.count(256, 12, "book.entities")?;
            for _ in 0..count {
                let code = text(&mut r, 32, "entity.code")?;
                let name = text(&mut r, 256, "entity.name")?;
                let functional_unit = r.u32("entity.functional_unit")?;
                let digest = framed_hash(
                    b"fa:vid:dimension-value:v1",
                    &[&book, b"legal_entity", code.as_bytes()],
                );
                let identity = u128::from_le_bytes(digest[..16].try_into().expect("sixteen bytes"));
                entity_names.insert(code.to_string(), name.to_string());
                if code.is_empty()
                    || functional_unit != base
                    || entities.insert(identity, code.into()).is_some()
                {
                    return Err(failed(
                        "functional_book",
                        "entities must be unique and share the declared base currency",
                    ));
                }
            }
            if count == 0 && r.remaining() == 0 {
                return Err(failed("functional_book", "noncanonical empty entity list"));
            }
        }
        if r.remaining() > 0 {
            r.i32("book.opening_date")?;
            if instant {
                return Err(failed(
                    "time_genesis_policy",
                    "instant reports cannot authenticate an opening-date admission policy",
                ));
            }
        }
        r.finish("functional Book parameters")?;
        Ok(Self {
            book,
            base,
            calendar,
            fiscal_calendar,
            canonical: bytes.to_vec(),
            entities,
            entity_names,
        })
    }

    fn entity(&self, dimensions: &[(u32, u128)]) -> Result<Option<String>, ReportError> {
        if dimensions
            .iter()
            .any(|(kind, _)| super::dimension::dimension_closing_treatment(*kind).is_none())
        {
            return Err(failed(
                "supported_report",
                "unregistered functional leg dimension",
            ));
        }
        if let Some((_, value)) = dimensions.iter().find(|(kind, _)| *kind == 1) {
            return self.entities.get(value).cloned().map(Some).ok_or_else(|| {
                failed("functional_entity", "leg names an undeclared legal entity")
            });
        }
        match self.entities.len() {
            0 => Ok(None),
            1 => Ok(self.entities.values().next().cloned()),
            _ => Err(failed(
                "functional_entity",
                "multi-entity leg lacks its legal entity",
            )),
        }
    }
}

type CellKey = (u128, u32, Option<String>);

/// Keep every period's original contribution chain and reservation witnesses.
/// Combining the displayed cells alone would lose which period supplied them.
#[derive(Default)]
struct TrialBalanceFold {
    cells: BTreeMap<CellKey, VerifiedFunctionalCell>,
    pending: BTreeMap<CellKey, VerifiedFunctionalCell>,
    watermark: Option<u64>,
    entries: u64,
    posted_chain: [u8; 32],
    pending_holds: BTreeMap<(u64, u128), [u8; 32]>,
}

impl TrialBalanceFold {
    fn activity_digest(&self, period: &str, base: u32) -> [u8; 32] {
        let mut w = Writer::default();
        w.bytes(period.as_bytes()).u32(base);
        option_seq(&mut w, self.watermark);
        w.fixed(&self.posted_chain).count(self.pending_holds.len());
        for ((seq, identity), digest) in &self.pending_holds {
            w.u64(*seq).u128(*identity).fixed(digest);
        }
        cells_bytes(&mut w, self.cells.values(), Some(period));
        cells_bytes(&mut w, self.pending.values(), Some(period));
        hash_parts(b"fa:register-functional-fold:v1", &[&w.buf])
    }

    fn merge(&mut self, other: Self) -> Result<(), ReportError> {
        self.watermark = self.watermark.max(other.watermark);
        self.entries = self
            .entries
            .checked_add(other.entries)
            .ok_or_else(|| failed("functional_arithmetic", "posted entry count overflow"))?;
        for (target, source) in [
            (&mut self.cells, other.cells),
            (&mut self.pending, other.pending),
        ] {
            for (key, cell) in source {
                if let Some(existing) = target.get_mut(&key) {
                    existing.debits = add(existing.debits, cell.debits)?;
                    existing.credits = add(existing.credits, cell.credits)?;
                    existing.entry_count = existing
                        .entry_count
                        .checked_add(cell.entry_count)
                        .ok_or_else(|| failed("functional_arithmetic", "entry count overflow"))?;
                } else {
                    target.insert(key, cell);
                }
            }
        }
        Ok(())
    }
}

fn add_cells(
    cells: &mut BTreeMap<CellKey, VerifiedFunctionalCell>,
    legs: &[Leg],
    entry: &valuation::CheckedEntry,
    base: u32,
    selected: Option<&[bool]>,
) -> Result<(), ReportError> {
    let mut touched = BTreeSet::new();
    for (ordinal, ((leg, amount), entity)) in legs
        .iter()
        .zip(&entry.amounts)
        .zip(&entry.entities)
        .enumerate()
    {
        if selected.is_some_and(|mask| !mask[ordinal]) {
            continue;
        }
        let Some(amount) = amount else {
            continue;
        };
        let key = (leg.account, base, entity.clone());
        let cell = cells
            .entry(key.clone())
            .or_insert_with(|| VerifiedFunctionalCell {
                account: leg.account,
                unit_id: base,
                entity: entity.clone(),
                debits: 0,
                credits: 0,
                entry_count: 0,
            });
        if leg.debit {
            cell.debits = add(cell.debits, *amount)?;
        } else {
            cell.credits = add(cell.credits, *amount)?;
        }
        touched.insert(key);
    }
    for key in touched {
        let cell = cells
            .get_mut(&key)
            .ok_or_else(|| failed("functional_arithmetic", "missing functional cell"))?;
        cell.entry_count = cell
            .entry_count
            .checked_add(1)
            .ok_or_else(|| failed("functional_arithmetic", "entry count overflow"))?;
    }
    Ok(())
}
fn option_entity(w: &mut Writer, entity: Option<&str>) {
    w.u8(u8::from(entity.is_some()));
    if let Some(entity) = entity {
        w.bytes(entity.as_bytes());
    }
}
fn option_seq(w: &mut Writer, sequence: Option<u64>) {
    w.u8(u8::from(sequence.is_some()));
    if let Some(sequence) = sequence {
        w.u64(sequence);
    }
}
fn cells_bytes<'a>(
    w: &mut Writer,
    cells: impl ExactSizeIterator<Item = &'a VerifiedFunctionalCell>,
    period: Option<&str>,
) {
    w.count(cells.len());
    for cell in cells {
        w.u128(cell.account).u32(cell.unit_id);
        if let Some(period) = period {
            w.bytes(period.as_bytes());
        }
        option_entity(w, cell.entity.as_deref());
        w.i128(cell.debits).i128(cell.credits).u64(cell.entry_count);
    }
}
fn contribution(
    mut previous: [u8; 32],
    seq: u64,
    identity: u128,
    base: u32,
    legs: &[Leg],
    entry: &valuation::CheckedEntry,
    selected: Option<&[bool]>,
) -> [u8; 32] {
    for (ordinal, ((leg, amount), entity)) in legs
        .iter()
        .zip(&entry.amounts)
        .zip(&entry.entities)
        .enumerate()
    {
        if selected.is_some_and(|mask| !mask[ordinal]) {
            continue;
        }
        let Some(amount) = amount else {
            continue;
        };
        let mut w = Writer::default();
        w.fixed(&previous)
            .u64(seq)
            .u128(identity)
            .u16(ordinal as u16)
            .u128(leg.account)
            .u32(base);
        option_entity(&mut w, entity.as_deref());
        w.u8(u8::from(!leg.debit)).i128(*amount);
        previous = hash_parts(b"fa:register-functional-leg-contribution:v1", &[&w.buf]);
    }
    previous
}

struct Sources {
    spec: BookParameters,
    checked: BTreeMap<usize, valuation::CheckedEntry>,
    unvalued: Unvalued,
}

/// Validate the entire retained valuation prefix before any report selection.
/// An unsupported or forged entry outside a displayed column cannot escape
/// the functional accounting predicate by choosing a narrower report.
/// Foreign money without its value is no forgery: only a total that covers
/// it is refused, by [`Unvalued::admit`].
#[allow(clippy::too_many_arguments)]
fn sources(
    cert: &Certificate<'_>,
    registry: &registry::FunctionalRegistry,
    book_bytes: &[u8],
    documents: &[([u8; 32], &[u8])],
    schema: &metadata::Schema,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &[u8])],
    legs: &[Vec<Leg>],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    migration_activations: &BTreeMap<u64, u64>,
) -> Result<Sources, ReportError> {
    // The outer verifier reconstructs the retained TimeEvidence brackets from
    // the complete observation frontier before replay. Valuation still reads
    // only the monetary prefix at cert.known_at, not that later frontier.
    let instant_supported = matches!(
        cert.selection,
        Selection::Periods(_)
            | Selection::AsOf(_)
            | Selection::Activity(_)
            | Selection::Statement(_)
            | Selection::Consolidation(_)
            | Selection::DeclaredConsolidation(_)
            | Selection::ConsolidationRange(_)
    );
    if cert.branch != [0; 16] || (cert.time_selection.is_some() && !instant_supported) {
        return Err(failed(
            "supported_report",
            "functional valuation requires trunk and a supported time selector",
        ));
    }
    let spec = if cert.time_selection.is_some() {
        BookParameters::read_with_time_policy(book_bytes, &cert.book, true)?
    } else {
        BookParameters::read(book_bytes, &cert.book)?
    };
    if !schema.calendar_matches(&spec.calendar)
        || !registry
            .units
            .get(&spec.base)
            .is_some_and(|unit| unit.currency)
    {
        return Err(failed(
            "functional_book",
            "declared calendar disagrees with signed period controls or base is not a registered currency",
        ));
    }
    // Finalize activates an already published chunk. Apply the native
    // contribution-age rule before selecting stock, activity or statements.
    for (&index, &activated_at) in migration_activations {
        let envelope = envelopes
            .get(index as usize)
            .ok_or_else(|| failed("migration_visibility", "activated chunk is absent"))?;
        if envelope.class != 12
            || activated_at <= envelope.commit_seq
            || activated_at > cert.known_at
        {
            return Err(failed(
                "migration_visibility",
                "visible migration chunk requires a later authenticated Finalize",
            ));
        }
    }
    let (checked, unvalued) = valuation::verify_history(
        cert.known_at,
        &spec,
        registry,
        documents,
        schema,
        envelopes,
        records,
        legs,
        infos,
        migration_activations,
    )?;
    Ok(Sources {
        spec,
        checked,
        unvalued,
    })
}

/// Each entry's amounts in the book's currency by leg, and the entries whose
/// foreign money has none: a total over those has to be admitted first.
pub(super) struct ConsolidationAmounts {
    pub(super) by_entry: BTreeMap<usize, Vec<Option<i128>>>,
    pub(super) unvalued: Unvalued,
}

/// Validate every retained valuation before consolidation selects its stock
/// and activity populations. Only independently reproduced amounts cross this
/// boundary; ownership, entity attribution and elimination arithmetic are
/// reconstructed separately by the consolidation verifier.
#[allow(clippy::too_many_arguments)]
pub(super) fn consolidation_amounts(
    cert: &Certificate<'_>,
    registry: &registry::FunctionalRegistry,
    book_bytes: &[u8],
    documents: &[([u8; 32], &[u8])],
    schema: &metadata::Schema,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &[u8])],
    legs: &[Vec<Leg>],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    migration_activations: &BTreeMap<u64, u64>,
) -> Result<ConsolidationAmounts, ReportError> {
    let Sources {
        checked, unvalued, ..
    } = sources(
        cert,
        registry,
        book_bytes,
        documents,
        schema,
        envelopes,
        records,
        legs,
        infos,
        migration_activations,
    )?;
    Ok(ConsolidationAmounts {
        by_entry: checked
            .into_iter()
            .map(|(index, entry)| (index, entry.amounts))
            .collect(),
        unvalued,
    })
}

/// A statement's source in the book's currency: each entry's amounts at its
/// own position, and the entries whose foreign money has none.
pub(super) struct ValuedLegs {
    pub(super) base_unit: u32,
    pub(super) legs: Vec<Vec<Leg>>,
    pub(super) unvalued: Unvalued,
}

/// Reproduce every retained valuation before a statement selects its columns.
/// Preserve entry positions and lineage while replacing native amounts only
/// with independently checked functional amounts. A quantity leg has none and
/// is left out. Both fixed and company definitions use this boundary,
/// including the same complete Rate closure.
#[allow(clippy::too_many_arguments)]
pub(super) fn statement_legs(
    cert: &Certificate<'_>,
    registry: &registry::FunctionalRegistry,
    book_bytes: &[u8],
    documents: &[([u8; 32], &[u8])],
    schema: &metadata::Schema,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &[u8])],
    legs: &[Vec<Leg>],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    migration_activations: &BTreeMap<u64, u64>,
) -> Result<ValuedLegs, ReportError> {
    let Sources {
        spec,
        checked,
        unvalued,
    } = sources(
        cert,
        registry,
        book_bytes,
        documents,
        schema,
        envelopes,
        records,
        legs,
        infos,
        migration_activations,
    )?;
    // Preserve the authenticated entry selection and lineage while supplying
    // the statement fold only the independently reproduced functional amounts.
    // The original native legs remain intact for all source validation.
    let mut valued_legs = vec![Vec::new(); legs.len()];
    for (index, entry) in checked {
        let native = legs.get(index).ok_or_else(|| {
            failed(
                "functional_arithmetic",
                "verified valuation has no native entry",
            )
        })?;
        if native.len() != entry.amounts.len() {
            return Err(failed(
                "functional_arithmetic",
                "independently checked amounts must cover every original native leg",
            ));
        }
        valued_legs[index] = native
            .iter()
            .zip(entry.amounts)
            .filter_map(|(leg, amount)| {
                Some(Leg {
                    debit: leg.debit,
                    account: leg.account,
                    unit: spec.base,
                    mantissa: amount?,
                })
            })
            .collect();
    }
    Ok(ValuedLegs {
        base_unit: spec.base,
        legs: valued_legs,
        unvalued,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn replay_statement(
    cert: &Certificate<'_>,
    selection: &statement::Selection,
    registry: &registry::FunctionalRegistry,
    book_bytes: &[u8],
    documents: &[([u8; 32], &[u8])],
    schema: &metadata::Schema,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &[u8])],
    legs: &[Vec<Leg>],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    resolved: &BTreeSet<usize>,
    visible_migrations: &BTreeSet<u64>,
    migration_activations: &BTreeMap<u64, u64>,
) -> Result<(VerifiedFunctionalStatement, Vec<u8>), ReportError> {
    let valued = statement_legs(
        cert,
        registry,
        book_bytes,
        documents,
        schema,
        envelopes,
        records,
        legs,
        infos,
        migration_activations,
    )?;
    let (statement, inner) = statement::replay(
        selection,
        &cert.book,
        &cert.branch,
        cert.known_at,
        &[valued.base_unit],
        schema,
        envelopes,
        infos,
        &valued.legs,
        Some(&valued.unvalued),
        visible_migrations,
        resolved,
    )?;
    let mut output = Writer::default();
    output
        .fixed(STATEMENT_OUTPUT_FORMAT)
        .bytes(b"retained-base-amounts")
        .bytes(&inner);
    if output.buf.len() > super::MAX_REPORT_BUNDLE_BYTES {
        return Err(failed(
            "bounded_input",
            "reconstructed functional statement exceeds 64 MiB",
        ));
    }
    Ok((
        VerifiedFunctionalStatement {
            base_unit: valued.base_unit,
            statement,
            book_parameters_source: BOOK_PARAMETERS_SOURCE,
        },
        output.buf,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn replay(
    cert: &Certificate<'_>,
    registry: &registry::FunctionalRegistry,
    book_bytes: &[u8],
    documents: &[([u8; 32], &[u8])],
    schema: &metadata::Schema,
    dimension: Option<&VerifiedDimensionSelection>,
    dimension_history: &dimension::History,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &[u8])],
    legs: &[Vec<Leg>],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    releases: &BTreeMap<usize, u64>,
    visible_migrations: &BTreeSet<u64>,
    migration_activations: &BTreeMap<u64, u64>,
    migration_activation_sources: &BTreeMap<u64, usize>,
) -> Result<(VerifiedFunctionalTrialBalance, Vec<u8>), ReportError> {
    if matches!(&cert.selection, Selection::Periods(codes) | Selection::Activity(codes) if codes.is_empty())
    {
        return Err(failed(
            "report_selector",
            "functional trial balances require a nonempty period selection",
        ));
    }
    let Sources {
        spec,
        checked,
        unvalued,
    } = sources(
        cert,
        registry,
        book_bytes,
        documents,
        schema,
        envelopes,
        records,
        legs,
        infos,
        migration_activations,
    )?;
    let (periods, through, activity) = schema.selection(&cert.selection)?;
    let dimension_filter = dimension
        .map(|selection| dimension::LegFilter::new(&cert.book, selection, dimension_history))
        .transpose()?;
    let mut indices: Vec<_> = infos.keys().copied().collect();
    indices.sort_by_key(|index| (envelopes[*index].commit_seq, infos[index].identity));
    let mut identities = BTreeSet::new();
    let mut by_digest = BTreeMap::new();
    for &index in &indices {
        if !identities.insert(infos[&index].identity) {
            return Err(failed(
                "entry_identity",
                "duplicate functional source identity",
            ));
        }
        by_digest.insert(envelopes[index].record_digest, index);
    }
    let mut release_sources = BTreeMap::new();
    for (&index, info) in infos {
        if envelopes[index].class != 3 {
            continue;
        }
        let (_, digest) = info
            .resolution
            .ok_or_else(|| failed("pending_resolution", "resolution lacks a target"))?;
        let target = *by_digest
            .get(&digest)
            .ok_or_else(|| failed("pending_resolution", "resolution target is absent"))?;
        release_sources.insert(target, index);
    }
    let mut stock = TrialBalanceFold::default();
    let mut activity_folds: BTreeMap<_, _> = if activity {
        periods
            .iter()
            .map(|period| (period.clone(), TrialBalanceFold::default()))
            .collect()
    } else {
        BTreeMap::new()
    };
    let mut source = Writer::default();
    let mut covered = Vec::new();
    for index in indices {
        if legs[index].is_empty() {
            continue;
        }
        let envelope = &envelopes[index];
        if envelope.class == 12 && !visible_migrations.contains(&(index as u64)) {
            continue;
        }
        let info = &infos[&index];
        let effective = envelope
            .effective_day
            .ok_or_else(|| failed("report_selector", "functional entry has no date"))?;
        let fold = if let Some(day) = through {
            if effective > day {
                continue;
            }
            &mut stock
        } else {
            let period = schema.entry_period(info, effective)?;
            let Some(fold) = activity_folds.get_mut(&period) else {
                continue;
            };
            fold
        };
        let selected_legs = dimension_filter
            .as_ref()
            .map(|filter| dimension::selected_legs(&records[index].1[..records[index].0], filter))
            .transpose()?;
        if let Some(mask) = &selected_legs {
            if mask.len() != legs[index].len() {
                return Err(failed(
                    "dimension_tags",
                    "dimension and functional leg counts disagree",
                ));
            }
            if !mask.iter().any(|selected| *selected) {
                continue;
            }
        }
        // A released hold adds nothing to the report, valued or not.
        if envelope.class != 2 || !releases.contains_key(&index) {
            covered.push(index);
        }
        let seq = envelope.commit_seq;
        let entry = &checked[&index];
        let contribution_seq = migration_activations
            .get(&(index as u64))
            .copied()
            .unwrap_or(seq);
        fold.watermark = Some(
            fold.watermark
                .map_or(contribution_seq, |at| at.max(contribution_seq)),
        );
        source
            .u64(seq)
            .u128(info.identity)
            .fixed(&envelope.record_digest)
            .u64(contribution_seq);
        if envelope.class == 12 {
            let activation = migration_activation_sources
                .get(&(index as u64))
                .copied()
                .ok_or_else(|| failed("migration_visibility", "missing Finalize source"))?;
            let control = envelopes
                .get(activation)
                .ok_or_else(|| failed("migration_visibility", "Finalize source is absent"))?;
            let control_info = infos
                .get(&activation)
                .ok_or_else(|| failed("migration_visibility", "Finalize metadata is absent"))?;
            if contribution_seq <= seq
                || control.commit_seq != contribution_seq
                || control.class != 22
            {
                return Err(failed("migration_visibility", "invalid activation witness"));
            }
            source
                .u8(1)
                .u64(contribution_seq)
                .u128(control_info.identity)
                .fixed(&control.record_digest);
        } else {
            source.u8(0);
        }
        if envelope.class == 2 {
            if let Some(&release) = releases.get(&index) {
                let witness = *release_sources
                    .get(&index)
                    .ok_or_else(|| failed("pending_resolution", "missing release source"))?;
                if envelopes[witness].commit_seq != release {
                    return Err(failed(
                        "pending_resolution",
                        "release source sequence disagrees",
                    ));
                }
                source
                    .u8(1)
                    .u64(release)
                    .u128(infos[&witness].identity)
                    .fixed(&envelopes[witness].record_digest);
                fold.watermark = Some(fold.watermark.map_or(release, |at| at.max(release)));
            } else {
                source.u8(0);
                add_cells(
                    &mut fold.pending,
                    &legs[index],
                    entry,
                    spec.base,
                    selected_legs.as_deref(),
                )?;
                fold.pending_holds.insert(
                    (seq, info.identity),
                    contribution(
                        [0; 32],
                        seq,
                        info.identity,
                        spec.base,
                        &legs[index],
                        entry,
                        selected_legs.as_deref(),
                    ),
                );
            }
        } else {
            source.u8(0);
            add_cells(
                &mut fold.cells,
                &legs[index],
                entry,
                spec.base,
                selected_legs.as_deref(),
            )?;
            fold.posted_chain = contribution(
                fold.posted_chain,
                seq,
                info.identity,
                spec.base,
                &legs[index],
                entry,
                selected_legs.as_deref(),
            );
            fold.entries = fold
                .entries
                .checked_add(1)
                .ok_or_else(|| failed("functional_arithmetic", "posted entry count overflow"))?;
        }
    }
    unvalued.admit(covered)?;
    let (fold, fold_digest) = if let Some(through) = through {
        let mut w = Writer::default();
        w.bytes(book_bytes)
            .i32(through)
            .u32(spec.base)
            .u64(stock.entries);
        option_seq(&mut w, stock.watermark);
        w.fixed(&hash_parts(
            b"fa:register-functional-stock-sources:v1",
            &[&source.buf],
        ));
        cells_bytes(&mut w, stock.cells.values(), None);
        cells_bytes(&mut w, stock.pending.values(), None);
        let digest = hash_parts(b"fa:register-functional-stock:v1", &[&w.buf]);
        let digest = dimension_filter
            .as_ref()
            .map_or(digest, |filter| filter.functional_digest(&digest));
        (stock, digest)
    } else {
        let mut combined = TrialBalanceFold::default();
        let mut w = Writer::default();
        w.u32(spec.base).count(activity_folds.len());
        let mut single_digest = [0; 32];
        for (period, fold) in activity_folds {
            let digest = fold.activity_digest(&period, spec.base);
            let digest = dimension_filter
                .as_ref()
                .map_or(digest, |filter| filter.functional_digest(&digest));
            w.bytes(period.as_bytes()).fixed(&digest);
            single_digest = digest;
            combined.merge(fold)?;
        }
        let digest = if periods.len() == 1 {
            single_digest
        } else {
            hash_parts(b"fa:functional-trial-balance-activity:v1", &[&w.buf])
        };
        (combined, digest)
    };
    let cells: Vec<_> = fold.cells.into_values().collect();
    let pending: Vec<_> = fold.pending.into_values().collect();
    let mut accounts = BTreeMap::new();
    for cell in cells.iter().chain(&pending) {
        if let std::collections::btree_map::Entry::Vacant(account) = accounts.entry(cell.account) {
            account.insert(open_items::account(cell.account, schema)?);
        }
    }
    let result = VerifiedFunctionalTrialBalance {
        base_unit: spec.base,
        effective_through: through,
        activity,
        periods,
        cells,
        pending,
        watermark: fold.watermark,
        entries: fold.entries,
        fold_digest,
        accounts,
        book_parameters_source: BOOK_PARAMETERS_SOURCE,
    };
    let inner = output(&result, &cert.selection, cert.known_at)?;
    let output = if let Some(selection) = dimension {
        let mut w = Writer::default();
        w.fixed(DIMENSION_OUTPUT_FORMAT)
            .bytes(selection.dimension.as_bytes())
            .bytes(selection.value.as_bytes())
            .count(selection.values.len());
        for value in &selection.values {
            w.bytes(value.as_bytes());
        }
        w.bytes(&inner);
        w.buf
    } else {
        inner
    };
    Ok((result, output))
}

fn selection(w: &mut Writer, selected: &Selection) -> Result<(), ReportError> {
    match selected {
        Selection::Periods(codes) | Selection::Activity(codes) => {
            w.u8(u8::from(matches!(selected, Selection::Activity(_))) * 2)
                .count(codes.len());
            for code in codes {
                w.bytes(code.as_bytes());
            }
        }
        Selection::AsOf(day) => {
            w.u8(1).i32(*day);
        }
        _ => {
            return Err(failed(
                "supported_report",
                "functional output requires a trial-balance selector",
            ));
        }
    }
    Ok(())
}
fn output(
    report: &VerifiedFunctionalTrialBalance,
    selected: &Selection,
    known_at: u64,
) -> Result<Vec<u8>, ReportError> {
    let mut w = Writer::default();
    w.fixed(OUTPUT_FORMAT).bytes(b"retained-base-amounts");
    selection(&mut w, selected)?;
    w.u8(u8::from(report.effective_through.is_some()));
    if let Some(day) = report.effective_through {
        w.i32(day);
    }
    w.u32(report.base_unit).u64(known_at);
    option_seq(&mut w, report.watermark);
    w.u64(report.entries).fixed(&report.fold_digest);
    cells_bytes(&mut w, report.cells.iter(), None);
    cells_bytes(&mut w, report.pending.iter(), None);
    w.count(report.accounts.len());
    for (&identity, account) in &report.accounts {
        w.u128(identity)
            .u128(account.account)
            .bytes(account.code.as_bytes())
            .bytes(account.name.as_bytes())
            .u8(account.account_type)
            .u8(account.normal_balance)
            .u8(u8::from(account.is_leaf));
        match account.unit_policy {
            super::OpenItemUnitPolicy::Single(unit) => {
                w.u8(0).u32(unit);
            }
            super::OpenItemUnitPolicy::AnyCurrency => {
                w.u8(1);
            }
            super::OpenItemUnitPolicy::AnyUnit => {
                w.u8(2);
            }
        }
        w.u8(u8::from(account.limit.is_some()));
        if let Some(limit) = &account.limit {
            for value in [limit.lower, limit.upper] {
                w.u8(u8::from(value.is_some()));
                if let Some(value) = value {
                    w.i128(value);
                }
            }
            w.u8(u8::from(limit.period_scoped));
        }
        w.u64(account.created_at);
    }
    Ok(w.buf)
}

#[cfg(test)]
pub(super) mod tests;
