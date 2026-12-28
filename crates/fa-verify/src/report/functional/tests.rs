//! Independent amount vectors and hostile complete-bundle fixtures.

mod closing;
pub(crate) mod consolidation;
mod custom_statement;
mod dimension;
mod migration;
mod multi_period;
mod revaluation;
mod settlement;
mod statements;
mod temporal;

use super::super::{
    FUNCTIONAL_CERTIFICATE_FORMAT, FUNCTIONAL_DIMENSION_CERTIFICATE_FORMAT, REPORT_BUNDLE_FORMAT,
    certificate, verify_report_with_inputs,
};
use super::*;
use crate::checkpoint::SignedCheckpoint;
use crate::envelope::{
    CUSTODY_DIGEST_DOMAIN, ENTRY_DIGEST_DOMAIN, KIND_ENTRY, KIND_IMPORT_RECEIPT,
    PROPOSAL_DIGEST_DOMAIN, check_record, envelope_of_entry, envelope_of_record,
};
use crate::proof::{Checkpoint, PREFIX_FORMAT};
use crate::tree::{leaf_hash, root_of};

const BOOK: [u8; 16] = [3; 16];
const PRINCIPAL: u128 = 7;
#[derive(Clone)]
struct Record {
    bytes: Vec<u8>,
    len: usize,
    envelope: LeafEnvelope,
}
#[derive(Clone)]
struct RateFixture {
    oid: [u8; 32],
    commitment: [u8; 32],
    document: Vec<u8>,
}
type ValuationClaim<'a> = (u16, &'a RateFixture, Option<(u16, i128)>);
#[derive(Clone)]
struct TestLeg {
    code: &'static str,
    debit: bool,
    unit: u32,
    native: i128,
    base: Option<i128>,
    entity: Option<&'static str>,
}
fn id(code: &str) -> u128 {
    crate::ads::account_vid(&BOOK, code)
}
fn erasable(w: &mut Writer) {
    w.fixed(&[0; 32]).u8(0).fixed(&[0; 24]).bytes(&[]);
}
fn finish(mut w: Writer, seq: u64) -> Record {
    let len = w.buf.len();
    let proposal = hash_parts(PROPOSAL_DIGEST_DOMAIN, &[&w.buf]);
    let digest = hash_parts(ENTRY_DIGEST_DOMAIN, &[&proposal, &[]]);
    w.fixed(&proposal).fixed(&digest);
    let envelope = envelope_of_entry(&w.buf, len, seq, 0).unwrap();
    Record {
        bytes: w.buf,
        len,
        envelope,
    }
}
fn prefix_minor(minor: u16, class: u16, day: i32) -> Writer {
    let mut w = Writer::default();
    w.u16(1)
        .u16(minor)
        .fixed(&BOOK)
        .fixed(&[0; 16])
        .u16(class)
        .i32(day)
        .u8(0);
    erasable(&mut w);
    w.u8(0);
    w
}
fn prefix(class: u16, day: i32) -> Writer {
    prefix_minor(0, class, day)
}
fn schema_record(seq: u64, kind: u16, body: &[u8]) -> Record {
    let mut w = prefix(17, 0);
    w.count(0)
        .u8(1)
        .u8(1)
        .u16(kind)
        .bytes(body)
        .count(0)
        .u8(0)
        // Every control entry has its own key: two of one kind are two entries.
        .bytes(format!("schema-{seq}").as_bytes())
        .u8(3)
        .u16(if kind == 13 { 13 } else { 1 })
        .fixed(&[0; 32])
        .u128(PRINCIPAL)
        .u8(0)
        .count(0)
        .count(0)
        .u8(0)
        .count(0)
        .count(0);
    finish(w, seq)
}
fn schema() -> Vec<Record> {
    let mut chart = Writer::default();
    chart.count(2);
    for (code, name, typ, normal) in [("1000", "Cash", 1, 0), ("3000", "Equity", 3, 1)] {
        chart
            .bytes(code.as_bytes())
            .bytes(name.as_bytes())
            .u8(typ)
            .u8(normal)
            .u8(1)
            .fixed(&(-1i64).to_le_bytes())
            .u8(0);
    }
    let mut periods = Writer::default();
    periods
        .fixed(b"fa:period-creation:v1")
        .bytes(b"cy")
        .i32(2026)
        .count(2);
    for (code, start, end, ordinal) in [("P1", 0, 31, 1), ("P2", 31, 59, 2)] {
        periods
            .bytes(code.as_bytes())
            .i32(2026)
            .u16(ordinal)
            .u8(0)
            .i32(start)
            .i32(end)
            .u8(0);
    }
    vec![
        schema_record(1, 1, &chart.buf),
        schema_record(2, 13, &periods.buf),
    ]
}
fn book(entities: &[&str]) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16(2)
        .fixed(&BOOK)
        .bytes(b"Functional fixture")
        .u32(0)
        .bytes(b"cy")
        .u8(0)
        .u8(0)
        .u8(1);
    if !entities.is_empty() {
        w.u8(0).count(entities.len());
        for entity in entities {
            w.bytes(entity.as_bytes()).bytes(entity.as_bytes()).u32(0);
        }
    }
    w.buf
}

#[test]
fn book_parameters_accept_canonical_fixed_offsets() {
    let base = book(&[]);
    for minutes in [-1439i32, -300, 330, 1439] {
        let mut encoded = base.clone();
        encoded.push(2);
        encoded.extend_from_slice(&minutes.to_le_bytes());
        assert!(BookParameters::read(&encoded, &BOOK).is_ok());
        assert!(BookParameters::read(&encoded[..encoded.len() - 1], &BOOK).is_err());
    }
    for minutes in [-1440i32, 0, 1440] {
        let mut encoded = base.clone();
        encoded.push(2);
        encoded.extend_from_slice(&minutes.to_le_bytes());
        assert!(BookParameters::read(&encoded, &BOOK).is_err());
    }
    let with_entities = book(&["PARENT"]);
    let mut encoded = base.clone();
    encoded.push(2);
    encoded.extend_from_slice(&(-300i32).to_le_bytes());
    encoded.extend_from_slice(&with_entities[base.len() + 1..]);
    let decoded = BookParameters::read(&encoded, &BOOK).unwrap();
    assert_eq!(
        decoded.entity_names.get("PARENT").map(String::as_str),
        Some("PARENT")
    );
}

fn rate_fixture(num: u128, den: u128, purpose: u8, date: i32) -> RateFixture {
    let mut rate = Writer::default();
    rate.fixed(b"FA-FX-RATE\0")
        .u16(1)
        .u32(0)
        .u32(1)
        .u128(num)
        .u128(den)
        .u16(3)
        .i32(date)
        .u64(123)
        .u8(purpose)
        .bytes(b"fixture source");
    let commitment = crate::document::doc_commit(11, &rate.buf);
    let oid = framed_hash(b"fa:oid:document:v1", &[&BOOK, &commitment]);
    let mut document = Writer::default();
    document
        .u16(1)
        .fixed(&BOOK)
        .u8(11)
        .bytes(b"application/vnd.fa.fx-rate")
        .u64(rate.buf.len() as u64)
        .fixed(&commitment)
        .u8(2)
        .u128(PRINCIPAL)
        .u8(0)
        .bytes(&rate.buf);
    RateFixture {
        oid,
        commitment,
        document: document.buf,
    }
}
fn intake(rate: &RateFixture, seq: u64) -> Record {
    let mut w = Writer::default();
    w.u16(1)
        .fixed(&BOOK)
        .fixed(&rate.oid)
        .u32(0)
        .fixed(&[0; 32])
        .u8(1)
        .u8(1)
        .u128(PRINCIPAL)
        .u128(PRINCIPAL)
        .fixed(&rate.commitment)
        .u8(0)
        .count(0);
    let len = w.buf.len();
    let digest = framed_hash(CUSTODY_DIGEST_DOMAIN, &[&w.buf]);
    w.fixed(&digest);
    let envelope = envelope_of_record(KIND_IMPORT_RECEIPT, &w.buf, len, seq, 0).unwrap();
    Record {
        bytes: w.buf,
        len,
        envelope,
    }
}
fn handle(record: &Record) -> (u128, [u8; 32]) {
    let info = metadata::entry_info(&record.bytes[..record.len], &record.envelope).unwrap();
    (info.identity, record.envelope.record_digest)
}
#[allow(clippy::too_many_arguments)]
fn entry_with_pairs(
    seq: u64,
    class: u16,
    day: i32,
    key: &[u8],
    legs: &[TestLeg],
    claim: Option<ValuationClaim<'_>>,
    reverses: Option<&Record>,
    intercompany_pairs: &[u8],
) -> Record {
    let mut w = prefix_minor(12, class, day);
    w.count(legs.len());
    let mut native: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
    let mut base = (0, 0);
    for leg in legs {
        w.u8(u8::from(!leg.debit))
            .u128(id(leg.code))
            .u32(leg.unit)
            .i128(leg.native)
            .u8(u8::from(leg.base.is_some()));
        if let Some(amount) = leg.base {
            w.u32(0).i128(amount);
            if leg.debit {
                base.0 += amount;
            } else {
                base.1 += amount;
            }
        }
        w.count(usize::from(leg.entity.is_some()));
        if let Some(entity) = leg.entity {
            let digest = framed_hash(
                b"fa:vid:dimension-value:v1",
                &[&BOOK, b"legal_entity", entity.as_bytes()],
            );
            w.u32(1)
                .u128(u128::from_le_bytes(digest[..16].try_into().unwrap()));
        }
        w.u8(0).count(0);
        let sum = native.entry(leg.unit).or_default();
        if leg.debit {
            sum.0 += leg.native;
        } else {
            sum.1 += leg.native;
        }
    }
    w.u8(0).count(native.len());
    for (unit, (debits, credits)) in native {
        w.u32(unit).i128(debits).i128(credits);
    }
    w.u8(u8::from(claim.is_some()));
    if let Some((law, rate, residual)) = claim {
        w.u32(0)
            .i128(base.0)
            .i128(base.1)
            .fixed(&valuation::law_oid(law))
            .count(1)
            .fixed(&rate.oid)
            .u8(u8::from(residual.is_some()));
        if let Some((ordinal, amount)) = residual {
            w.u16(ordinal).u32(0).i128(amount);
        }
    }
    w.bytes(key);
    if let Some(target) = reverses {
        let (identity, _) = handle(target);
        w.u8(1).u16(1).u128(identity);
    } else {
        w.u8(0).fixed(&[0; 32]).u16(1);
    }
    w.u128(PRINCIPAL).u8(0).count(usize::from(claim.is_some()));
    if let Some((_, rate, _)) = claim {
        w.fixed(&rate.oid).fixed(&rate.commitment).u8(3);
    }
    w.count(usize::from(reverses.is_some()));
    if let Some(target) = reverses {
        let (identity, digest) = handle(target);
        w.u128(identity).fixed(&digest).u8(1).u16(0);
    }
    w.u8(0);
    // external_ids, tags, extensions (tag 44 = intercompany_pairs)
    w.count(0)
        .count(0)
        .count(1)
        .u16(44)
        .bytes(intercompany_pairs);
    finish(w, seq)
}

#[allow(clippy::too_many_arguments)]
fn entry(
    seq: u64,
    class: u16,
    day: i32,
    key: &[u8],
    legs: &[TestLeg],
    claim: Option<ValuationClaim<'_>>,
    reverses: Option<&Record>,
    resolves: Option<&Record>,
) -> Record {
    entry_with_migration(seq, class, day, key, legs, claim, reverses, resolves, None)
}

#[allow(clippy::too_many_arguments)]
fn entry_with_migration(
    seq: u64,
    class: u16,
    day: i32,
    key: &[u8],
    legs: &[TestLeg],
    claim: Option<ValuationClaim<'_>>,
    reverses: Option<&Record>,
    resolves: Option<&Record>,
    migration: Option<u128>,
) -> Record {
    let mut w = prefix(class, day);
    w.count(legs.len());
    let mut native: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
    let mut base = (0, 0);
    for leg in legs {
        w.u8(u8::from(!leg.debit))
            .u128(id(leg.code))
            .u32(leg.unit)
            .i128(leg.native)
            .u8(u8::from(leg.base.is_some()));
        if let Some(amount) = leg.base {
            w.u32(0).i128(amount);
            if leg.debit {
                base.0 += amount;
            } else {
                base.1 += amount;
            }
        }
        w.count(usize::from(leg.entity.is_some()));
        if let Some(entity) = leg.entity {
            let digest = framed_hash(
                b"fa:vid:dimension-value:v1",
                &[&BOOK, b"legal_entity", entity.as_bytes()],
            );
            w.u32(1)
                .u128(u128::from_le_bytes(digest[..16].try_into().unwrap()));
        }
        w.u8(0).count(0);
        let sum = native.entry(leg.unit).or_default();
        if leg.debit {
            sum.0 += leg.native;
        } else {
            sum.1 += leg.native;
        }
    }
    w.u8(0).count(native.len());
    for (unit, (debits, credits)) in native {
        w.u32(unit).i128(debits).i128(credits);
    }
    w.u8(u8::from(claim.is_some()));
    if let Some((law, rate, residual)) = claim {
        w.u32(0)
            .i128(base.0)
            .i128(base.1)
            .fixed(&valuation::law_oid(law))
            .count(1)
            .fixed(&rate.oid)
            .u8(u8::from(residual.is_some()));
        if let Some((ordinal, amount)) = residual {
            w.u16(ordinal).u32(0).i128(amount);
        }
    }
    w.bytes(key);
    if let Some(run) = migration {
        w.u8(2).u128(run).bytes(b"legacy");
        erasable(&mut w);
        w.u8(0).u8(0).u8(0).fixed(&[0; 32]);
    } else {
        w.u8(0).fixed(&[0; 32]).u16(1);
    }
    w.u128(PRINCIPAL).u8(0).count(usize::from(claim.is_some()));
    if let Some((_, rate, _)) = claim {
        w.fixed(&rate.oid).fixed(&rate.commitment).u8(3);
    }
    w.count(usize::from(reverses.is_some()));
    if let Some(target) = reverses {
        let (identity, digest) = handle(target);
        w.u128(identity).fixed(&digest).u8(1).u16(0);
    }
    if class == 2 || resolves.is_some() {
        w.u8(1).u8(0).u8(u8::from(resolves.is_some()));
        if let Some(target) = resolves {
            let (identity, digest) = handle(target);
            w.u128(identity).fixed(&digest).u8(1).u8(1);
        } else {
            w.u8(0);
        }
    } else {
        w.u8(0);
    }
    w.count(0).count(0);
    finish(w, seq)
}
fn residual_legs() -> Vec<TestLeg> {
    [
        ("1000", true, 8, 3),
        ("3000", false, 4, 2),
        ("3000", false, 4, 1),
    ]
    .into_iter()
    .map(|(code, debit, native, base)| TestLeg {
        code,
        debit,
        unit: 1,
        native,
        base: Some(base),
        entity: None,
    })
    .collect()
}
fn pair(native: i128, base: i128) -> Vec<TestLeg> {
    [("1000", true), ("3000", false)]
        .into_iter()
        .map(|(code, debit)| TestLeg {
            code,
            debit,
            unit: 1,
            native,
            base: Some(base),
            entity: None,
        })
        .collect()
}
/// Euros without their value in dollars, as a book from before the ledger
/// asked for a rate holds them.
fn without_value(debit: &'static str, credit: &'static str, native: i128) -> Vec<TestLeg> {
    [(debit, true), (credit, false)]
        .into_iter()
        .map(|(code, debit)| TestLeg {
            code,
            debit,
            unit: 1,
            native,
            base: None,
            entity: None,
        })
        .collect()
}
/// The same legs in the same order, each on its other side.
fn taken_back(legs: &[TestLeg]) -> Vec<TestLeg> {
    legs.iter()
        .cloned()
        .map(|mut leg| {
            leg.debit = !leg.debit;
            leg
        })
        .collect()
}
fn unhex(s: &str) -> Vec<u8> {
    let bytes: Vec<_> = s
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let (pairs, remainder) = bytes.as_chunks::<2>();
    assert!(
        remainder.is_empty(),
        "hex fixture must contain complete byte pairs"
    );
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn registries() -> Vec<(String, Vec<u8>)> {
    let mut result = Vec::new();
    for source in [
        include_str!("../tests/registries.hex"),
        include_str!("registries.hex"),
    ] {
        let bytes = unhex(source);
        let mut r = Reader::new(&bytes);
        let count = r.count(6, 8, "registries").unwrap();
        for _ in 0..count {
            result.push((
                text(&mut r, 64, "registry.name").unwrap().into(),
                r.bytes(1024 * 1024, "registry.bytes").unwrap().to_vec(),
            ));
        }
        r.finish("registries").unwrap();
    }
    result
}
fn closure(docs: &[(String, Vec<u8>)]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for (name, document) in docs {
        bytes.extend_from_slice(name.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[document]));
    }
    hash_parts(b"fa:report-registry-closure:v2", &[&bytes])
}
fn definitions() -> registry::FunctionalRegistry {
    let docs = registries();
    let inputs: Vec<_> = docs
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    registry::verify_functional(&inputs, &closure(&docs)).unwrap()
}
fn spot_definitions() -> registry::FunctionalRegistry {
    let mut docs = registries();
    docs[4].1 = registry::spot_law_fixture(&docs[4].1);
    let inputs: Vec<_> = docs
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    let definitions = registry::verify_functional(&inputs, &closure(&docs)).unwrap();
    assert!(definitions.spot_carrying);
    definitions
}
fn replay_fixture(
    records: &[Record],
    selected: Selection,
    known_at: u64,
    spec: &[u8],
    rates: &[RateFixture],
) -> Result<(VerifiedFunctionalTrialBalance, Vec<u8>), ReportError> {
    replay_migration_fixture(records, selected, known_at, spec, rates, &[])
}

fn replay_migration_fixture(
    records: &[Record],
    selected: Selection,
    known_at: u64,
    spec: &[u8],
    rates: &[RateFixture],
    bodies: &[(u64, &[u8])],
) -> Result<(VerifiedFunctionalTrialBalance, Vec<u8>), ReportError> {
    replay_registry_fixture(
        records,
        selected,
        known_at,
        spec,
        rates,
        bodies,
        &definitions(),
    )
}
fn replay_registry_fixture(
    records: &[Record],
    selected: Selection,
    known_at: u64,
    spec: &[u8],
    rates: &[RateFixture],
    bodies: &[(u64, &[u8])],
    definitions: &registry::FunctionalRegistry,
) -> Result<(VerifiedFunctionalTrialBalance, Vec<u8>), ReportError> {
    replay_registry_dimension_fixture(
        records,
        selected,
        known_at,
        spec,
        rates,
        bodies,
        definitions,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn replay_registry_dimension_fixture(
    records: &[Record],
    selected: Selection,
    known_at: u64,
    spec: &[u8],
    rates: &[RateFixture],
    bodies: &[(u64, &[u8])],
    definitions: &registry::FunctionalRegistry,
    dimension: Option<super::super::dimension::Selection>,
) -> Result<(VerifiedFunctionalTrialBalance, Vec<u8>), ReportError> {
    let envelopes: Vec<_> = records
        .iter()
        .map(|record| record.envelope.clone())
        .collect();
    let raw: Vec<_> = records
        .iter()
        .map(|record| (record.len, record.bytes.as_slice()))
        .collect();
    let legs = envelopes
        .iter()
        .zip(&raw)
        .map(|(envelope, (len, bytes))| check_record(envelope, bytes, *len).unwrap())
        .collect::<Vec<_>>();
    let mut infos = BTreeMap::new();
    let mut schema = metadata::Schema::default();
    let mut dimension_history = super::super::dimension::History::default();
    for (index, record) in records.iter().enumerate() {
        if record.envelope.kind != KIND_ENTRY || record.envelope.commit_seq > known_at {
            continue;
        }
        let info = metadata::entry_info(&record.bytes[..record.len], &record.envelope)?;
        if let Some((kind, bytes)) = info.schema {
            schema.apply(kind, bytes, &BOOK, record.envelope.commit_seq)?;
            if dimension.is_some() {
                dimension_history.apply(kind, bytes, &BOOK)?;
            }
        }
        infos.insert(index, info);
    }
    let by_digest: BTreeMap<_, _> = infos
        .keys()
        .map(|index| (envelopes[*index].record_digest, *index))
        .collect();
    let releases: BTreeMap<_, _> = infos
        .iter()
        .filter_map(|(index, info)| {
            info.resolution
                .map(|(_, digest)| (by_digest[&digest], envelopes[*index].commit_seq))
        })
        .collect();
    let cert = Certificate {
        book: BOOK,
        branch: [0; 16],
        known_at,
        time_selection: None,
        selection: selected,
        dimension,
        functional: true,
        source_storage: false,
        registry_digest: [0; 32],
        journal_root: [0; 32],
        leaves: 0,
        output: &[],
        output_digest: [0; 32],
        downgraded: None,
        digest: [0; 32],
    };
    let mut documents: Vec<_> = rates
        .iter()
        .map(|rate| (rate.oid, rate.document.as_slice()))
        .collect();
    documents.sort_by_key(|(oid, _)| *oid);
    let visibility = crate::migration_balance::report_visibility_with_sources(
        &envelopes, &raw, bodies, known_at,
    )
    .map_err(|error| failed("migration_visibility", error.to_string()))?;
    let dimension = cert
        .dimension
        .as_ref()
        .map(|selection| dimension_history.selection(&BOOK, selection, Some(spec)))
        .transpose()?;
    replay(
        &cert,
        definitions,
        spec,
        &documents,
        &schema,
        dimension.as_ref(),
        &dimension_history,
        &envelopes,
        &raw,
        &legs,
        &infos,
        &releases,
        &visibility.visible,
        &visibility.activations,
        &visibility.activation_sources,
    )
}
fn basic() -> (Vec<Record>, RateFixture) {
    let rate = rate_fixture(1, 3, 1, 10);
    let mut records = schema();
    records.push(intake(&rate, 3));
    records.push(entry(
        4,
        1,
        10,
        b"valued",
        &residual_legs(),
        Some((1, &rate, Some((1, 1)))),
        None,
        None,
    ));
    records.push(entry(
        5,
        2,
        10,
        b"hold",
        &pair(3, 1),
        Some((1, &rate, None)),
        None,
        None,
    ));
    (records, rate)
}
#[test]
fn direct_conversion_residual_and_pending_cells_replay_in_all_three_selectors() {
    let (records, rate) = basic();
    for selected in [
        Selection::AsOf(20),
        Selection::Periods(vec!["P1".into()]),
        Selection::Activity(vec!["P1".into()]),
    ] {
        let (result, _) = replay_fixture(
            &records,
            selected,
            5,
            &book(&[]),
            std::slice::from_ref(&rate),
        )
        .unwrap();
        let cash = result
            .cells
            .iter()
            .find(|cell| cell.account == id("1000"))
            .unwrap();
        let equity = result
            .cells
            .iter()
            .find(|cell| cell.account == id("3000"))
            .unwrap();
        assert_eq!((cash.debits, cash.credits, cash.entry_count), (3, 0, 1));
        assert_eq!(
            (equity.debits, equity.credits, equity.entry_count),
            (0, 3, 1)
        );
        assert_eq!(
            result.pending.iter().map(|cell| cell.debits).sum::<i128>(),
            1
        );
        assert_eq!(
            result.pending.iter().map(|cell| cell.credits).sum::<i128>(),
            1
        );
        assert_eq!((result.entries, result.watermark), (1, Some(5)));
        assert_eq!(result.accounts.len(), 2);
    }
}
/// fa-r8zg.32: hours and shares have no value in the book's currency. They
/// stay out of every money total, and only the shapes the journal can post are
/// accepted: one-sided hours on a Statistical account, balanced shares.
#[test]
fn quantities_stay_out_of_money_totals_and_only_postable_shapes_are_accepted() {
    const EUR: u32 = 1;
    const SHARE: u32 = 10;
    const HOUR: u32 = 11;
    const STATISTICAL: u8 = 7;
    let leg = |code, debit, unit, native| TestLeg {
        code,
        debit,
        unit,
        native,
        base: None,
        entity: None,
    };
    let (mut records, rate) = basic();
    let mut hours_account = Writer::default();
    hours_account
        .count(1)
        .bytes(b"9010")
        .bytes(b"Hours worked")
        .u8(STATISTICAL)
        .u8(0)
        .u8(1)
        .fixed(&(-1i64).to_le_bytes())
        .u8(0);
    records.push(schema_record(6, 1, &hours_account.buf));
    let replayed = |records: &[Record], known_at| {
        replay_fixture(
            records,
            Selection::AsOf(20),
            known_at,
            &book(&[]),
            std::slice::from_ref(&rate),
        )
    };
    let (money, _) = replayed(&records, 6).unwrap();
    let quantity = |class, key: &[u8], legs: &[TestLeg]| {
        let mut all = records.clone();
        all.push(entry(7, class, 10, key, legs, None, None, None));
        replayed(&all, 7)
    };
    for (key, legs) in [
        (&b"hours"[..], vec![leg("9010", true, HOUR, 8_000)]),
        (
            b"shares",
            vec![leg("1000", true, SHARE, 50), leg("3000", false, SHARE, 50)],
        ),
        (
            b"fee-and-hours",
            vec![
                leg("9010", true, HOUR, 8_000),
                leg("1000", true, 0, 500),
                leg("3000", false, 0, 500),
            ],
        ),
    ] {
        let (result, _) = quantity(1, key, &legs).unwrap();
        let dollars: i128 = legs
            .iter()
            .filter(|leg| leg.unit == 0 && leg.debit)
            .map(|leg| leg.native)
            .sum();
        for (code, sign) in [("1000", 1), ("3000", -1)] {
            let net = |report: &VerifiedFunctionalTrialBalance| {
                let cell = report
                    .cells
                    .iter()
                    .find(|cell| cell.account == id(code))
                    .unwrap();
                cell.debits - cell.credits
            };
            assert_eq!(net(&result), net(&money) + sign * dollars, "{key:?} {code}");
        }
        assert!(result.cells.iter().all(|cell| cell.account != id("9010")));
    }
    for (name, class, legs, predicate) in [
        (
            "one-sided hours on an asset account",
            1,
            vec![leg("1000", true, HOUR, 8_000)],
            "functional_footing",
        ),
        (
            "one-sided hours in a class that may not post them",
            8,
            vec![leg("9010", true, HOUR, 8_000)],
            "functional_footing",
        ),
        (
            "one-sided shares, also on a Statistical account",
            1,
            vec![leg("9010", true, SHARE, 50)],
            "functional_footing",
        ),
        (
            "unbalanced shares",
            1,
            vec![leg("1000", true, SHARE, 50), leg("3000", false, SHARE, 49)],
            "functional_footing",
        ),
        (
            "foreign money without a rate",
            1,
            vec![leg("1000", true, EUR, 50), leg("3000", false, EUR, 50)],
            "functional_valuation",
        ),
    ] {
        let error = quantity(class, name.as_bytes(), &legs).unwrap_err();
        assert_eq!(error.predicate, predicate, "{name}: {error}");
    }
}
/// fa-grdf: shares bought with euros are one entry. An outsider values the
/// euros from the cited rate, keeps the shares out of every money total, and
/// refuses a share leg that carries a value.
#[test]
fn an_entry_with_money_and_shares_verifies_offline() {
    const EUR: u32 = 1;
    const SHARE: u32 = 10;
    let leg = |code, debit, unit, native, base| TestLeg {
        code,
        debit,
        unit,
        native,
        base,
        entity: None,
    };
    let (records, rate) = basic();
    let replayed = |records: &[Record], known_at| {
        replay_fixture(
            records,
            Selection::AsOf(20),
            known_at,
            &book(&[]),
            std::slice::from_ref(&rate),
        )
    };
    let (money, _) = replayed(&records, 5).unwrap();
    // Ten shares, and €3.00 that are $1.00 at the day's rate of 1/3.
    let purchase = |shares: Option<i128>| {
        let legs = [
            leg("1000", true, SHARE, 10, shares),
            leg("3000", false, SHARE, 10, shares),
            leg("1000", true, EUR, 300, Some(100)),
            leg("3000", false, EUR, 300, Some(100)),
        ];
        let mut all = records.clone();
        all.push(entry(
            6,
            1,
            10,
            b"shares-for-euros",
            &legs,
            Some((1, &rate, None)),
            None,
            None,
        ));
        replayed(&all, 6)
    };
    let (result, _) = purchase(None).unwrap();
    let net = |report: &VerifiedFunctionalTrialBalance, code: &str| {
        let cell = report
            .cells
            .iter()
            .find(|cell| cell.account == id(code))
            .unwrap();
        cell.debits - cell.credits
    };
    assert_eq!(net(&result, "1000"), net(&money, "1000") + 100);
    assert_eq!(net(&result, "3000"), net(&money, "3000") - 100);
    assert_eq!(result.entries, money.entries + 1);

    let error = purchase(Some(100)).unwrap_err();
    assert_eq!(error.predicate, "functional_valuation", "{error}");
}
/// fa-r8zg.32: an entry in euros without a rate and its exact reversal come to
/// zero dollars at any rate, so a report that covers both counts neither. A
/// report that covers one of them has no total to give and is refused by name.
#[test]
fn an_entry_without_a_value_counts_as_zero_only_together_with_its_reversal() {
    let (mut records, rate) = basic();
    let sale = without_value("1000", "3000", 50);
    let back = taken_back(&sale);
    records.push(entry(6, 1, 10, b"euros", &sale, None, None, None));
    records.push(entry(
        7,
        4,
        40,
        b"euros-back",
        &back,
        None,
        Some(&records[5]),
        None,
    ));
    let replayed = |records: &[Record], selected: &Selection, known_at| {
        replay_fixture(
            records,
            selected.clone(),
            known_at,
            &book(&[]),
            std::slice::from_ref(&rate),
        )
    };
    let refused = |records: &[Record], selected: &Selection, named: usize| {
        let known_at = records.last().unwrap().envelope.commit_seq;
        let error = replayed(records, selected, known_at).unwrap_err();
        assert_eq!(error.predicate, "functional_valuation", "{error}");
        let name = format!("entry {:032x} leg 0", handle(&records[named]).0);
        assert!(error.detail.contains(&name), "{selected:?}: {error}");
    };
    let activity = |periods: &[&str]| {
        Selection::Activity(periods.iter().map(|period| (*period).into()).collect())
    };
    let whole = [
        Selection::AsOf(58),
        Selection::Periods(vec!["P2".into()]),
        activity(&["P1", "P2"]),
    ];
    for selected in &whole {
        let (before, _) = replayed(&records, selected, 5).unwrap();
        let (with_both, _) = replayed(&records, selected, 7).unwrap();
        assert_eq!(with_both.cells, before.cells, "{selected:?}");
        assert_eq!(with_both.pending, before.pending, "{selected:?}");
        assert_eq!(with_both.entries, before.entries + 2, "{selected:?}");
        assert_ne!(with_both.fold_digest, before.fold_digest, "{selected:?}");
    }
    // One of the two only: the sale through January, its reversal in February.
    refused(&records, &Selection::AsOf(30), 5);
    refused(&records, &activity(&["P1"]), 5);
    refused(&records, &activity(&["P2"]), 6);

    // The reversal is itself taken back: the euros stand again, once.
    records.push(entry(
        8,
        4,
        50,
        b"euros-again",
        &sale,
        None,
        Some(&records[6]),
        None,
    ));
    for selected in &whole {
        refused(&records, selected, 7);
    }
    assert!(replayed(&records, &Selection::AsOf(45), 8).is_ok());

    // Not every cent came back, so this is no reversal at all.
    let mut short = back;
    for leg in &mut short {
        leg.native = 49;
    }
    records.truncate(6);
    let false_reversal = entry(7, 4, 40, b"short", &short, None, Some(&records[5]), None);
    records.push(false_reversal);
    assert_eq!(
        replayed(&records, &Selection::AsOf(58), 7)
            .unwrap_err()
            .predicate,
        "functional_reversal"
    );
}
/// The ledger writes entries by itself: from a rule, a migration, the expiry
/// sweep and a schedule, each with an origin of its own. A statement in the
/// book's currency reads every one of them, here at the schema minor that has
/// an extension list.
#[test]
fn entries_the_ledger_wrote_by_itself_replay_in_the_book_currency() {
    const SCHEDULE: u128 = 77;
    const TICK: u128 = 78;
    let origin = |fill: &dyn Fn(&mut Writer)| {
        let mut w = Writer::default();
        fill(&mut w);
        w.buf
    };
    let intent = origin(&|w| {
        w.u8(0).fixed(&[0; 32]).u16(1);
    });
    let rule = origin(&|w| {
        w.u8(1).fixed(&[1; 32]).u128(79).fixed(&[2; 32]);
    });
    let migrated = origin(&|w| {
        w.u8(2).u128(migration::run()).bytes(b"legacy");
        erasable(w);
        w.u8(0).u8(0).u8(0).fixed(&[0; 32]);
    });
    let sweep = origin(&|w| {
        w.u8(4).u8(1).fixed(&[3; 32]);
    });
    let schedule = origin(&|w| {
        w.u8(5).u128(SCHEDULE).u8(0).u128(TICK);
    });
    let occurrence = origin(&|w| {
        w.u16(1).u128(SCHEDULE).u64(0).u128(TICK);
    });
    // Class 3 releases `target` without legs, class 4 reverses it exactly.
    let written = |seq: u64,
                   class: u16,
                   amount: i128,
                   origin: &[u8],
                   target: Option<&Record>,
                   extension: Option<(u16, &[u8])>| {
        let mut w = prefix_minor(1, class, 10);
        let legs = if class == 3 { 0 } else { 2 };
        w.count(legs);
        for (code, debit) in [("1000", class != 4), ("3000", class == 4)]
            .into_iter()
            .take(legs)
        {
            w.u8(u8::from(!debit))
                .u128(id(code))
                .u32(0)
                .i128(amount)
                .u8(0)
                .count(0)
                .u8(0)
                .count(0);
        }
        if class == 3 {
            w.u8(1).u8(11).count(0);
        } else {
            w.u8(0).count(1).u32(0).i128(amount).i128(amount);
        }
        w.u8(0).bytes(&seq.to_le_bytes());
        w.buf.extend_from_slice(origin);
        w.u128(PRINCIPAL).u8(0).count(0);
        match (class, target.map(handle)) {
            (4, Some((identity, digest))) => {
                w.count(1).u128(identity).fixed(&digest).u8(1).u16(12).u8(0);
            }
            (3, Some((identity, digest))) => {
                w.count(0).u8(1).u8(0).u8(1).u128(identity).fixed(&digest);
                w.u8(1).u8(2).u64(9);
            }
            (2, None) => {
                w.count(0).u8(1).u8(0).u8(0).u8(0);
            }
            _ => {
                w.count(0).u8(0);
            }
        }
        w.count(0).count(0).count(usize::from(extension.is_some()));
        if let Some((tag, body)) = extension {
            w.u16(tag).bytes(body);
        }
        finish(w, seq)
    };
    let run = migration::body(0, false);
    let mut records = schema();
    records.push(written(3, 1, 100, &intent, None, None));
    records.push(written(4, 1, 20, &rule, None, None));
    let marker = Some((31, occurrence.as_slice()));
    records.push(written(5, 1, 30, &schedule, None, marker));
    let accrual = written(6, 1, 40, &intent, None, None);
    records.push(accrual.clone());
    records.push(written(7, 4, 40, &schedule, Some(&accrual), None));
    let hold = written(8, 2, 7, &intent, None, None);
    records.push(hold.clone());
    records.push(written(9, 3, 0, &sweep, Some(&hold), None));
    records.push(migration::control(10, 0, migration::run(), &run));
    records.push(written(11, 12, 50, &migrated, None, None));
    records.push(migration::control(12, 1, migration::run(), &run));
    let bodies = [(9, run.as_slice())];
    let at = |known_at| {
        // The bundle carries the run's body once the cut holds its entries.
        let (report, _) = replay_migration_fixture(
            &records,
            Selection::AsOf(20),
            known_at,
            &book(&[]),
            &[],
            if known_at < 11 { &[] } else { &bodies },
        )
        .unwrap_or_else(|error| panic!("known at {known_at}: {error}"));
        let cash = report
            .cells
            .iter()
            .filter(|cell| cell.account == id("1000"))
            .map(|cell| cell.debits - cell.credits)
            .sum::<i128>();
        let held = report.pending.iter().map(|cell| cell.debits).sum::<i128>();
        (cash, held)
    };
    assert_eq!(at(3), (100, 0), "a person's entry");
    assert_eq!(at(4), (120, 0), "the entry a rule derived");
    assert_eq!(at(5), (150, 0), "the occurrence of a recurring entry");
    assert_eq!(at(7), (150, 0), "the scheduled reversal of an accrual");
    assert_eq!(at(8), (150, 7), "a hold");
    assert_eq!(at(9), (150, 0), "the hold the sweep let expire");
    assert_eq!(at(12), (200, 0), "a migrated opening balance");
}
#[test]
fn later_effective_release_changes_historical_stock_and_preserves_its_witness() {
    let (mut records, rate) = basic();
    records.push(entry(
        6,
        3,
        40,
        b"release",
        &[],
        None,
        None,
        Some(&records[4]),
    ));
    let (before, _) = replay_fixture(
        &records,
        Selection::AsOf(20),
        5,
        &book(&[]),
        std::slice::from_ref(&rate),
    )
    .unwrap();
    let (after, _) = replay_fixture(&records, Selection::AsOf(20), 6, &book(&[]), &[rate]).unwrap();
    assert_eq!(before.cells, after.cells);
    assert!(!before.pending.is_empty());
    assert!(after.pending.is_empty());
    assert_eq!(after.watermark, Some(6));
    assert_ne!(before.fold_digest, after.fold_digest);
}
#[test]
fn exact_reversals_preserve_original_rate_date_and_residual_assignment() {
    let (mut records, rate) = basic();
    let reversed: Vec<_> = residual_legs()
        .into_iter()
        .map(|mut leg| {
            leg.debit = !leg.debit;
            leg
        })
        .collect();
    records.push(entry(
        6,
        4,
        40,
        b"reverse",
        &reversed,
        Some((1, &rate, Some((1, 1)))),
        Some(&records[3]),
        None,
    ));
    let (result, _) = replay_fixture(
        &records,
        Selection::AsOf(58),
        6,
        &book(&[]),
        std::slice::from_ref(&rate),
    )
    .unwrap();
    assert!(
        result
            .cells
            .iter()
            .all(|cell| cell.debits == 3 && cell.credits == 3)
    );
    let mut forged = reversed;
    forged[1].base = Some(1);
    forged[2].base = Some(2);
    records[5] = entry(
        6,
        4,
        40,
        b"reverse",
        &forged,
        Some((1, &rate, Some((2, 1)))),
        Some(&records[3]),
        None,
    );
    assert_eq!(
        replay_fixture(&records, Selection::AsOf(58), 6, &book(&[]), &[rate])
            .unwrap_err()
            .predicate,
        "functional_reversal"
    );
}
#[test]
fn average_date_is_the_authenticated_period_end_and_out_of_scope_claims_are_checked() {
    let rate = rate_fixture(5, 4, 3, 30);
    let mut records = schema();
    records.push(intake(&rate, 3));
    records.push(entry(
        4,
        1,
        10,
        b"average",
        &pair(100, 125),
        Some((3, &rate, None)),
        None,
        None,
    ));
    let (result, _) = replay_fixture(
        &records,
        Selection::Activity(vec!["P1".into()]),
        4,
        &book(&[]),
        std::slice::from_ref(&rate),
    )
    .unwrap();
    assert_eq!(
        result.cells.iter().map(|cell| cell.debits).sum::<i128>(),
        125
    );
    records[3] = entry(
        4,
        1,
        10,
        b"average",
        &pair(100, 124),
        Some((3, &rate, None)),
        None,
        None,
    );
    assert_eq!(
        replay_fixture(&records, Selection::AsOf(0), 4, &book(&[]), &[rate])
            .unwrap_err()
            .predicate,
        "functional_valuation"
    );
}
#[test]
fn entity_fallback_is_declared_and_residuals_cannot_cross_partitions() {
    let (records, rate) = basic();
    let (single, _) = replay_fixture(
        &records,
        Selection::AsOf(20),
        5,
        &book(&["A"]),
        std::slice::from_ref(&rate),
    )
    .unwrap();
    assert!(
        single
            .cells
            .iter()
            .all(|cell| cell.entity.as_deref() == Some("A"))
    );
    assert_eq!(
        replay_fixture(
            &records,
            Selection::AsOf(20),
            5,
            &book(&["A", "B"]),
            std::slice::from_ref(&rate)
        )
        .unwrap_err()
        .predicate,
        "functional_entity"
    );
    let mut doubled = residual_legs();
    for leg in &mut doubled {
        leg.entity = Some("A");
    }
    let mut second = residual_legs();
    for leg in &mut second {
        leg.entity = Some("B");
    }
    doubled.extend(second);
    let mut records = schema();
    records.push(intake(&rate, 3));
    records.push(entry(
        4,
        1,
        10,
        b"two-residuals",
        &doubled,
        Some((1, &rate, Some((1, 1)))),
        None,
        None,
    ));
    assert_eq!(
        replay_fixture(
            &records,
            Selection::AsOf(20),
            4,
            &book(&["A", "B"]),
            &[rate]
        )
        .unwrap_err()
        .predicate,
        "functional_residual"
    );
}
#[test]
fn rate_closure_rejects_missing_extra_tampered_and_late_or_missing_intake() {
    let (records, rate) = basic();
    assert_eq!(
        replay_fixture(&records, Selection::AsOf(20), 5, &book(&[]), &[])
            .unwrap_err()
            .predicate,
        "functional_rates"
    );
    let extra = rate_fixture(2, 3, 1, 10);
    assert_eq!(
        replay_fixture(
            &records,
            Selection::AsOf(20),
            5,
            &book(&[]),
            &[rate.clone(), extra]
        )
        .unwrap_err()
        .predicate,
        "functional_rates"
    );
    let mut changed = rate.clone();
    let last = changed.document.len() - 1;
    changed.document[last] ^= 1;
    assert_eq!(
        replay_fixture(&records, Selection::AsOf(20), 5, &book(&[]), &[changed])
            .unwrap_err()
            .predicate,
        "functional_rates"
    );
    let mut missing = records.clone();
    missing.remove(2);
    assert_eq!(
        replay_fixture(
            &missing,
            Selection::AsOf(20),
            5,
            &book(&[]),
            std::slice::from_ref(&rate)
        )
        .unwrap_err()
        .predicate,
        "functional_rate_visibility"
    );
    let mut late = records;
    late[2] = intake(&rate, 5);
    assert_eq!(
        replay_fixture(
            &late,
            Selection::AsOf(20),
            5,
            &book(&[]),
            std::slice::from_ref(&rate)
        )
        .unwrap_err()
        .predicate,
        "functional_rate_visibility"
    );
    late[2] = intake(&rate, 4);
    replay_fixture(&late, Selection::AsOf(20), 5, &book(&[]), &[rate]).unwrap();
}
/// The Rate's own bytes, which a scenario bundle carries beside kind 11.
fn scenario_rate_bytes(rate: &RateFixture) -> &[u8] {
    let mut r = Reader::new(&rate.document);
    r.u16("document.version").unwrap();
    r.fixed::<16>("document.book").unwrap();
    r.u8("document.kind").unwrap();
    r.bytes(64, "document.mime").unwrap();
    let len = usize::try_from(r.u64("document.size").unwrap()).unwrap();
    let content = &rate.document[rate.document.len() - len..];
    assert_eq!(crate::document::doc_commit(11, content), rate.commitment);
    content
}
/// Value entries a scenario assumes, which are not in the signed prefix,
/// against the Rates that prefix received at or before `fork_at`.
fn value_assumed(
    prefix: &[Record],
    fork_at: u64,
    documents: &[([u8; 32], u8, &[u8])],
    assumed: &[&Record],
) -> Result<Vec<Option<valuation::AssumedValue>>, ReportError> {
    let spec = BookParameters::read(&book(&[]), &BOOK)?;
    let mut schema = metadata::Schema::default();
    for record in prefix {
        if record.envelope.kind != KIND_ENTRY {
            continue;
        }
        let info = metadata::entry_info(&record.bytes[..record.len], &record.envelope)?;
        if let Some((kind, bytes)) = info.schema {
            schema.apply(kind, bytes, &BOOK, record.envelope.commit_seq)?;
        }
    }
    let envelopes: Vec<_> = prefix
        .iter()
        .map(|record| record.envelope.clone())
        .collect();
    let raw: Vec<_> = prefix
        .iter()
        .map(|record| (record.len, record.bytes.as_slice()))
        .collect();
    let legs: Vec<_> = assumed
        .iter()
        .map(|record| check_record(&record.envelope, &record.bytes, record.len).unwrap())
        .collect();
    let infos = assumed
        .iter()
        .map(|record| metadata::entry_info(&record.bytes[..record.len], &record.envelope))
        .collect::<Result<Vec<_>, _>>()?;
    let inputs: Vec<_> = assumed
        .iter()
        .zip(&legs)
        .zip(&infos)
        .map(|((record, legs), info)| valuation::AssumedInput {
            proposal: &record.bytes[..record.len],
            legs,
            info,
            day: 10,
            period: "P1",
        })
        .collect();
    valuation::verify_assumed(
        fork_at,
        &spec,
        &definitions(),
        documents,
        &schema,
        &envelopes,
        &raw,
        &inputs,
    )
}
/// A scenario's entry, which the signed prefix does not hold.
fn assume(legs: &[TestLeg], claim: Option<ValuationClaim<'_>>) -> Record {
    entry(9, 1, 10, b"assumed", legs, claim, None, None)
}
/// The Rate of 1/3 that the book received at sequence 3, before a fork at 3.
fn received_rate() -> (RateFixture, Vec<Record>) {
    let rate = rate_fixture(1, 3, 1, 10);
    let mut prefix = schema();
    prefix.push(intake(&rate, 3));
    (rate, prefix)
}
/// fa-9wvf: a but-for entry in another currency is valued again from the Rate
/// it cites, as a journal entry is.
#[test]
fn an_assumed_conversion_is_recomputed_from_its_rate_document() {
    let (rate, prefix) = received_rate();
    let documents = [(rate.oid, 11, scenario_rate_bytes(&rate))];
    let valued = assume(&pair(3, 1), Some((1, &rate, None)));
    // Foreign money that states no value stays additive per native unit, as
    // under the method without values.
    let unvalued = assume(&without_value("1000", "3000", 3), None);
    assert_eq!(
        value_assumed(&prefix, 3, &documents, &[&valued, &unvalued]).unwrap(),
        [
            Some(valuation::AssumedValue {
                law: 1,
                rates: vec![rate.oid],
                debits: 1,
                credits: 1,
            }),
            None,
        ]
    );
    // A later intake outside the fork changes nothing.
    let mut later = prefix.clone();
    later.push(intake(&rate_fixture(2, 3, 1, 10), 7));
    assert_eq!(
        value_assumed(&later, 3, &documents, &[&valued]).unwrap(),
        [Some(valuation::AssumedValue {
            law: 1,
            rates: vec![rate.oid],
            debits: 1,
            credits: 1,
        })]
    );
}
/// fa-9wvf: the Rate counts only when the book had received it by the fork,
/// once, with these bytes and this day, and only the direct laws are
/// recomputed.
#[test]
fn a_wrong_or_missing_rate_of_an_assumed_entry_is_refused() {
    fn refused(
        prefix: &[Record],
        fork_at: u64,
        documents: &[([u8; 32], u8, &[u8])],
        assumed: &Record,
    ) -> &'static str {
        value_assumed(prefix, fork_at, documents, &[assumed])
            .unwrap_err()
            .predicate
    }
    let (rate, prefix) = received_rate();
    let documents = [(rate.oid, 11, scenario_rate_bytes(&rate))];
    let valued = assume(&pair(3, 1), Some((1, &rate, None)));
    // A wrong Rate with a value that matches it: the book never received it
    // by the fork.
    let wrong = rate_fixture(2, 3, 1, 10);
    let mut after = prefix.clone();
    after.push(intake(&wrong, 5));
    assert_eq!(
        refused(
            &after,
            3,
            &[(wrong.oid, 11, scenario_rate_bytes(&wrong))],
            &assume(&pair(3, 2), Some((1, &wrong, None)))
        ),
        "functional_rate_visibility"
    );
    // One smallest unit off its conversion.
    let off = assume(&pair(3, 2), Some((1, &rate, None)));
    assert_eq!(
        refused(&prefix, 3, &documents, &off),
        "functional_valuation"
    );
    // Received after the fork, then received twice.
    let mut late = prefix.clone();
    late[2] = intake(&rate, 5);
    assert_eq!(
        refused(&late, 4, &documents, &valued),
        "functional_rate_visibility"
    );
    let mut twice = prefix.clone();
    twice.push(intake(&rate, 4));
    assert_eq!(
        refused(&twice, 4, &documents, &valued),
        "functional_rate_visibility"
    );
    // Absent from the bundle, or another Rate's bytes in its place.
    assert_eq!(refused(&prefix, 3, &[], &valued), "scenario_valuation");
    let other = rate_fixture(2, 3, 1, 10);
    assert_eq!(
        refused(
            &prefix,
            3,
            &[(rate.oid, 11, scenario_rate_bytes(&other))],
            &valued
        ),
        "functional_rates"
    );
    assert_eq!(
        refused(
            &prefix,
            3,
            &[(rate.oid, 1, scenario_rate_bytes(&rate))],
            &valued
        ),
        "functional_rates"
    );
    // A Rate of another day, and a law the method does not recompute.
    let next_day = rate_fixture(1, 3, 1, 11);
    let mut dated = schema();
    dated.push(intake(&next_day, 3));
    assert_eq!(
        refused(
            &dated,
            3,
            &[(next_day.oid, 11, scenario_rate_bytes(&next_day))],
            &assume(&pair(3, 1), Some((1, &next_day, None)))
        ),
        "functional_valuation"
    );
    assert_eq!(
        refused(
            &prefix,
            3,
            &documents,
            &assume(&pair(3, 1), Some((2, &rate, None)))
        ),
        "scenario_valuation"
    );
}
#[test]
fn unsupported_laws_missing_revaluation_basis_and_wrong_date_are_refused() {
    let (mut records, rate) = basic();
    // Aggregate law 2 is supported only with its retained cumulative basis;
    // item-allocated law 9 still requires its own independent source proof.
    for (law, predicate) in [(2, "functional_revaluation"), (9, "supported_report")] {
        records[3] = entry(
            4,
            1,
            10,
            b"unproved-law",
            &residual_legs(),
            Some((law, &rate, Some((1, 1)))),
            None,
            None,
        );
        let error = replay_fixture(
            &records,
            Selection::AsOf(0),
            5,
            &book(&[]),
            std::slice::from_ref(&rate),
        )
        .unwrap_err();
        assert_eq!(error.predicate, predicate);
        if law == 2 {
            assert!(error.detail.contains("complete source-bound basis"));
        }
    }
    let wrong_date = rate_fixture(1, 3, 1, 11);
    let mut records = schema();
    records.push(intake(&wrong_date, 3));
    records.push(entry(
        4,
        1,
        10,
        b"wrong-date",
        &pair(3, 1),
        Some((1, &wrong_date, None)),
        None,
        None,
    ));
    assert_eq!(
        replay_fixture(&records, Selection::AsOf(20), 4, &book(&[]), &[wrong_date])
            .unwrap_err()
            .predicate,
        "functional_valuation"
    );
}
fn pack(
    records: &[Record],
    selected: &Selection,
    known_at: u64,
    spec: &[u8],
    rates: &[RateFixture],
    output: &[u8],
) -> (Vec<u8>, SignedCheckpoint, [u8; 32]) {
    pack_with_registries(
        records,
        selected,
        known_at,
        spec,
        rates,
        output,
        &registries(),
    )
}

fn pack_with_registries(
    records: &[Record],
    selected: &Selection,
    known_at: u64,
    spec: &[u8],
    rates: &[RateFixture],
    output: &[u8],
    docs: &[(String, Vec<u8>)],
) -> (Vec<u8>, SignedCheckpoint, [u8; 32]) {
    let mut selector = Writer::default();
    selector.u8(8);
    selection(&mut selector, selected).unwrap();
    pack_profile_with_registries(
        records,
        known_at,
        spec,
        rates,
        output,
        CertificateProfile {
            format: FUNCTIONAL_CERTIFICATE_FORMAT,
            output_format: OUTPUT_FORMAT,
            selector: &selector.buf,
        },
        docs,
    )
}

struct CertificateProfile<'a> {
    format: &'a [u8],
    output_format: &'a [u8],
    selector: &'a [u8],
}

fn pack_profile_with_registries(
    records: &[Record],
    known_at: u64,
    spec: &[u8],
    rates: &[RateFixture],
    output: &[u8],
    profile: CertificateProfile<'_>,
    docs: &[(String, Vec<u8>)],
) -> (Vec<u8>, SignedCheckpoint, [u8; 32]) {
    pack_profile_with_migrations(records, known_at, spec, rates, output, profile, docs, &[])
}

#[allow(clippy::too_many_arguments)]
fn pack_profile_with_migrations(
    records: &[Record],
    known_at: u64,
    spec: &[u8],
    rates: &[RateFixture],
    output: &[u8],
    profile: CertificateProfile<'_>,
    docs: &[(String, Vec<u8>)],
    bodies: &[(u64, &[u8])],
) -> (Vec<u8>, SignedCheckpoint, [u8; 32]) {
    let mut last = None;
    let mut ordinal = 0u32;
    let historical: Vec<_> = records
        .iter()
        .filter(|record| {
            record.envelope.kind == KIND_ENTRY && record.envelope.commit_seq <= known_at
        })
        .map(|record| {
            let mut envelope = record.envelope.clone();
            if last != Some(envelope.commit_seq) {
                last = Some(envelope.commit_seq);
                ordinal = 0;
            }
            envelope.within_commit_ordinal = ordinal;
            ordinal += 1;
            leaf_hash(&envelope.encode())
        })
        .collect();
    let mut cert = Writer::default();
    cert.fixed(profile.format)
        .bytes(b"fa-fold-over-prefix")
        .bytes(b"embedded-owner")
        .bytes(profile.output_format)
        .fixed(&BOOK)
        .fixed(&[0; 16])
        .u64(known_at)
        .fixed(profile.selector);
    let inputs = if profile.format == FUNCTIONAL_DIMENSION_CERTIFICATE_FORMAT {
        9
    } else {
        8
    };
    cert.fixed(&closure(docs))
        .fixed(&root_of(&historical))
        .u64(historical.len() as u64)
        .count(inputs);
    for _ in 0..inputs {
        cert.bytes(b"native read witnesses are opaque");
    }
    cert.bytes(output)
        .fixed(&hash_parts(b"fa:report-output:v1", &[output]))
        .u8(0);
    let pin = hash_parts(profile.format, &[&cert.buf]);
    cert.fixed(&pin);
    assert!(certificate(&cert.buf).unwrap().functional);
    let all: Vec<_> = records
        .iter()
        .map(|record| record.envelope.encode())
        .collect();
    let checkpoint = Checkpoint {
        book_id: BOOK,
        branch_id: [0; 16],
        through_seq: records
            .iter()
            .map(|record| record.envelope.commit_seq)
            .max()
            .unwrap(),
        leaf_count: all.len() as u64,
        root: root_of(&all.iter().map(|bytes| leaf_hash(bytes)).collect::<Vec<_>>()),
    };
    let mut prefix = Writer::default();
    prefix
        .bytes(PREFIX_FORMAT)
        .fixed(&checkpoint.encode())
        .count(all.len());
    for envelope in &all {
        prefix.bytes(envelope);
    }
    let mut w = Writer::default();
    w.bytes(REPORT_BUNDLE_FORMAT)
        .u16(3)
        .u16(0)
        .bytes(&cert.buf)
        .bytes(b"externally trusted fixture")
        .bytes(&prefix.buf)
        .count(records.len());
    for record in records {
        w.u32(record.len as u32).bytes(&record.bytes);
    }
    w.count(bodies.len());
    for (index, body) in bodies {
        w.u64(*index).bytes(body);
    }
    w.count(docs.len());
    for (name, bytes) in docs {
        w.bytes(name.as_bytes()).bytes(bytes);
    }
    w.bytes(spec).count(rates.len());
    let mut rates: Vec<_> = rates.iter().collect();
    rates.sort_by_key(|rate| rate.oid);
    for rate in rates {
        w.fixed(&rate.oid).bytes(&rate.document);
    }
    let signed = SignedCheckpoint {
        checkpoint,
        state_oid: [0; 32],
        scope_index_root: [0; 32],
        substrate_chain_commitment: [0; 32],
        witness_policy_oid: None,
        time_evidence_oid: None,
        totals_index_root: None,
        body_digest: [0; 32],
        oid: [0; 32],
        signed_by: Vec::new(),
        not_judged: Vec::new(),
    };
    (w.buf, signed, pin)
}
#[test]
fn v3_complete_bundle_requires_independent_inputs_and_rejects_resealed_output() {
    let (records, rate) = basic();
    let selected = Selection::AsOf(20);
    let spec = book(&[]);
    let (expected, output) = replay_fixture(
        &records,
        selected.clone(),
        5,
        &spec,
        std::slice::from_ref(&rate),
    )
    .unwrap();
    let (bundle, signed, pin) = pack(
        &records,
        &selected,
        5,
        &spec,
        std::slice::from_ref(&rate),
        &output,
    );
    let verify = |bytes: &[u8], pin: Option<&[u8; 32]>| {
        verify_report_with_inputs(bytes, &[], None, None, pin, None, |_, _| Ok(signed.clone()))
    };
    assert_eq!(
        verify(&bundle, None).unwrap_err().predicate,
        "report_input_authority"
    );
    let verified = verify(&bundle, Some(&pin)).unwrap();
    assert_eq!(verified.functional_trial_balance, Some(expected));
    assert_eq!(verified.output, output);
    let alternate_minor = crate::report::tests::with_empty_source_manifest_list(&bundle);
    assert_eq!(
        verify(&alternate_minor, Some(&pin))
            .expect_err("functional report minor 1 requires source manifests")
            .predicate,
        "supported_report"
    );
    assert_eq!(
        verify(&bundle, Some(&[99; 32])).unwrap_err().predicate,
        "recipient_certificate"
    );
    let mut changed = output;
    let last = changed.len() - 1;
    changed[last] ^= 1;
    let (forged, _, forged_pin) = pack(&records, &selected, 5, &spec, &[rate], &changed);
    assert_eq!(
        verify(&forged, Some(&forged_pin)).unwrap_err().predicate,
        "report_recomputation"
    );
}
#[test]
fn registry_semantic_changes_refuse_even_under_a_new_matching_closure() {
    let mut docs = registries();
    let bytes = &mut docs[4].1;
    let needle = b"entry_effective_date";
    let offset = bytes
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap();
    bytes[offset] = b'X';
    let inputs: Vec<_> = docs
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    assert_eq!(
        registry::verify_functional(&inputs, &closure(&docs))
            .err()
            .unwrap()
            .predicate,
        "registry_closure"
    );
}

#[test]
fn spot_carrying_law_requires_exact_registered_semantics_under_resealed_closure() {
    assert!(!definitions().spot_carrying);
    assert!(spot_definitions().spot_carrying);
    let mut docs = registries();
    docs[4].1 = registry::spot_law_fixture(&docs[4].1);
    let needle = b"settlement_spot_carrying";
    let at = docs[4]
        .1
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap();
    docs[4].1[at] = b'X';
    let inputs: Vec<_> = docs
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    assert_eq!(
        registry::verify_functional(&inputs, &closure(&docs))
            .err()
            .unwrap()
            .predicate,
        "registry_closure"
    );
}
