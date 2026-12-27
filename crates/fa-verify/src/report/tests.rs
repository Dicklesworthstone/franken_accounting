//! These tests provide the trusted checkpoint directly to the fold boundary;
//! checkpoint signatures are tested independently in `checkpoint`, and the
//! producer differential tests exercise the public signed-report entry point.
use super::*;
use crate::envelope::{
    ENTRY_DIGEST_DOMAIN, LeafEnvelope, PROPOSAL_DIGEST_DOMAIN, envelope_of_entry,
};
use crate::proof::PREFIX_FORMAT;

const BOOK: [u8; 16] = [3; 16];
const PRINCIPAL: u128 = 7;
struct Record {
    bytes: Vec<u8>,
    len: usize,
    envelope: LeafEnvelope,
}
fn account_id(code: &str) -> u128 {
    crate::ads::account_vid(&BOOK, code)
}
fn erasable(w: &mut Writer) {
    w.fixed(&[0; 32]).u8(0).fixed(&[0; 24]).bytes(&[]);
}
/// One fixture leaf: each argument is one field of the encoded record.
#[allow(clippy::too_many_arguments)]
fn record(
    class: u16,
    seq: u64,
    day: i32,
    key: &[u8],
    amount: i128,
    schema: Option<(u16, &[u8])>,
    resolution: Option<(u128, [u8; 32])>,
    period: Option<&str>,
) -> Record {
    let mut w = Writer::default();
    w.u16(1)
        .u16(0)
        .fixed(&BOOK)
        .fixed(&[0; 16])
        .u16(class)
        .i32(day)
        .u8(0);
    erasable(&mut w);
    w.u8(u8::from(period.is_some()));
    if let Some(period) = period {
        w.bytes(b"cy").bytes(period.as_bytes());
    }
    w.count(if amount == 0 { 0 } else { 2 });
    if amount != 0 {
        for (code, side) in [("1000", 0), ("3000", 1)] {
            w.u8(side)
                .u128(account_id(code))
                .u32(1)
                .i128(amount)
                .u8(0)
                .count(0)
                .u8(0)
                .count(0);
        }
    }
    w.u8(u8::from(schema.is_some()));
    if let Some((kind, body)) = schema {
        w.u8(1).u16(kind).bytes(body);
    }
    w.count(0).u8(0).bytes(key);
    if let Some((kind, _)) = schema {
        w.u8(3).u16(if kind == 13 { 13 } else { 1 }).fixed(&[0; 32]);
    } else {
        w.u8(0).fixed(&[0; 32]).u16(1);
    }
    w.u128(PRINCIPAL).u8(0).count(0).count(0);
    if class == 2 || resolution.is_some() {
        w.u8(1).u8(0).u8(u8::from(resolution.is_some()));
        if let Some((vid, digest)) = resolution {
            w.u128(vid).fixed(&digest).u8(1).u8(1);
        } else {
            w.u8(0);
        }
    } else {
        w.u8(0);
    }
    w.count(0).count(0);
    let len = w.buf.len();
    let proposal_digest = hash_parts(PROPOSAL_DIGEST_DOMAIN, &[&w.buf]);
    // The record digest commits its acceptance envelope, which is opaque to
    // arithmetic verification. The kernel differential fixture supplies real ones.
    let entry_digest = hash_parts(ENTRY_DIGEST_DOMAIN, &[&proposal_digest, &[]]);
    w.fixed(&proposal_digest).fixed(&entry_digest);
    let envelope = envelope_of_entry(&w.buf, len, seq, 0).unwrap();
    Record {
        bytes: w.buf,
        len,
        envelope,
    }
}

#[test]
fn source_shape_detects_inline_valuation_in_original_canonical_extensions() {
    for (tags, descriptive) in [
        (vec![], true),
        // A source event, rule inputs, a due date and a document describe
        // an entry; a bill that has them is still an ordinary source.
        (vec![6, 32, 33, 48], true),
        (vec![48], true),
        (vec![1], false),
        (vec![34], false),
        (vec![2, 48], false),
        (vec![33, 35], false),
        (vec![1, 34, 50], false),
    ] {
        let original = record(1, 7, i32::MAX, b"valuation-source", 100, None, None, None);
        let mut proposal = Writer {
            buf: original.bytes[..original.len].to_vec(),
        };
        proposal.buf[2..4].copy_from_slice(&1u16.to_le_bytes());
        proposal.count(tags.len());
        for tag in &tags {
            // Source eligibility is determined by the original extension tag;
            // its body cannot be replaced with a producer's claimed finding.
            proposal.u16(*tag).bytes(b"original source bytes");
        }
        let len = proposal.buf.len();
        let digest = hash_parts(PROPOSAL_DIGEST_DOMAIN, &[&proposal.buf]);
        let entry_digest = hash_parts(ENTRY_DIGEST_DOMAIN, &[&digest, &[]]);
        proposal.fixed(&digest).fixed(&entry_digest);
        let envelope = envelope_of_entry(&proposal.buf, len, 7, 0).unwrap();
        let shape = metadata::entry_source_shape(&proposal.buf[..len], &envelope).unwrap();
        assert_eq!(shape.valuation_adjustment, tags.contains(&34));
        assert_eq!(shape.descriptive_only, descriptive, "{tags:?}");
        // A future effective date must not hide a source at this known-at.
        assert_eq!(envelope.effective_day, Some(i32::MAX));
    }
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
            .fixed(&1i64.to_le_bytes())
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
        record(17, 1, 0, b"chart", 0, Some((1, &chart.buf)), None, None),
        record(
            17,
            2,
            0,
            b"periods",
            0,
            Some((13, &periods.buf)),
            None,
            None,
        ),
    ]
}
fn signed(checkpoint: Checkpoint) -> SignedCheckpoint {
    SignedCheckpoint {
        checkpoint,
        state_oid: [0; 32],
        scope_index_root: [0; 32],
        substrate_chain_commitment: [0; 32],
        witness_policy_oid: None,
        time_evidence_oid: None,
        totals_index_root: None,
        body_digest: [0; 32],
        oid: [0; 32],
        signed_by: vec![],
        not_judged: vec![],
    }
}
fn rows(posted: i128, pending: i128) -> Vec<ReportRow> {
    vec![
        ReportRow {
            account: account_id("1000"),
            code: "1000".into(),
            name: "Cash".into(),
            account_type: 1,
            unit: 1,
            debits: posted,
            credits: 0,
            debits_pending: pending,
            credits_pending: 0,
        },
        ReportRow {
            account: account_id("3000"),
            code: "3000".into(),
            name: "Equity".into(),
            account_type: 3,
            unit: 1,
            debits: 0,
            credits: posted,
            debits_pending: 0,
            credits_pending: pending,
        },
    ]
}
fn bundle(
    records: &[Record],
    known_at: u64,
    selection: Selection,
    expected_rows: &[ReportRow],
) -> (Vec<u8>, SignedCheckpoint) {
    bundle_with_native_inputs(records, known_at, selection, expected_rows, 7)
}

fn bundle_with_native_inputs(
    records: &[Record],
    known_at: u64,
    selection: Selection,
    expected_rows: &[ReportRow],
    native_inputs: usize,
) -> (Vec<u8>, SignedCheckpoint) {
    let inputs = vec![b"native read attestations are not outsider proofs".to_vec(); native_inputs];
    bundle_with_input_values(records, known_at, selection, expected_rows, &inputs)
}

fn entry_fragment_attestation(known_at: u64) -> Vec<u8> {
    let statement = format!(
        "MATCH (n:EntryFragment) FOR SYSTEM_TIME AS OF SEQ {known_at} RETURN n,n._fa_payload,n._fa_digest,n.book_id ORDER BY n"
    );
    let mut input = b"fgdb:native-result-certificate:v1".to_vec();
    input.push(1);
    input.extend_from_slice(&[0; 32]);
    input.extend_from_slice(&known_at.to_be_bytes());
    input.extend_from_slice(&[0; 128]);
    input.push(4); // TemporalPattern
    input.extend_from_slice(&(statement.len() as u64).to_be_bytes());
    input.extend_from_slice(statement.as_bytes());
    input
}

fn bundle_with_input_values(
    records: &[Record],
    known_at: u64,
    selection: Selection,
    expected_rows: &[ReportRow],
    native_inputs: &[Vec<u8>],
) -> (Vec<u8>, SignedCheckpoint) {
    let envelopes: Vec<_> = records.iter().map(|r| r.envelope.encode()).collect();
    let checkpoint = Checkpoint {
        book_id: BOOK,
        branch_id: [0; 16],
        through_seq: records.last().unwrap().envelope.commit_seq,
        leaf_count: records.len() as u64,
        root: root_of(&envelopes.iter().map(|e| leaf_hash(e)).collect::<Vec<_>>()),
    };
    let mut prefix = Writer::default();
    prefix
        .bytes(PREFIX_FORMAT)
        .fixed(&checkpoint.encode())
        .count(envelopes.len());
    for envelope in &envelopes {
        prefix.bytes(envelope);
    }
    let historical: Vec<_> = records
        .iter()
        .filter(|r| r.envelope.commit_seq <= known_at)
        .map(|r| leaf_hash(&r.envelope.encode()))
        .collect();
    let (codes, cutoff, activity) = match &selection {
        Selection::Statement(_)
        | Selection::CustomStatement(_)
        | Selection::RegulatorySchedule(_)
        | Selection::Consolidation(_)
        | Selection::DeclaredConsolidation(_)
        | Selection::ConsolidationRange(_)
        | Selection::OpenItems(_)
        | Selection::ExplainBalance { .. } => {
            panic!("use the report-family fixture")
        }
        Selection::AsOf(day) => (
            if *day < 31 {
                vec!["P1".into()]
            } else {
                vec!["P1".into(), "P2".into()]
            },
            Some(*day),
            false,
        ),
        Selection::Periods(p) => (
            p.clone(),
            Some(if p.last().unwrap() == "P1" { 30 } else { 58 }),
            false,
        ),
        Selection::Activity(p) => (p.clone(), None, true),
    };
    let mut totals = BTreeMap::new();
    for row in expected_rows {
        let t = totals.entry(row.unit).or_insert([0i128; 4]);
        t[0] += row.debits;
        t[1] += row.credits;
        t[2] += row.debits_pending;
        t[3] += row.credits_pending;
    }
    let output = output(&codes, known_at, cutoff, activity, expected_rows, &totals);
    let mut cert = Writer::default();
    cert.fixed(CERTIFICATE_FORMAT)
        .bytes(b"fa-fold-over-prefix")
        .bytes(b"embedded-owner")
        .bytes(OUTPUT_FORMAT)
        .fixed(&BOOK)
        .fixed(&[0; 16])
        .u64(known_at);
    match selection {
        Selection::Statement(_)
        | Selection::CustomStatement(_)
        | Selection::RegulatorySchedule(_)
        | Selection::Consolidation(_)
        | Selection::DeclaredConsolidation(_)
        | Selection::ConsolidationRange(_)
        | Selection::OpenItems(_)
        | Selection::ExplainBalance { .. } => {
            panic!("use the report-family fixture")
        }
        Selection::AsOf(day) => {
            cert.u8(1).i32(day);
        }
        Selection::Periods(p) | Selection::Activity(p) => {
            cert.u8(if activity { 2 } else { 0 }).count(p.len());
            for code in p {
                cert.bytes(code.as_bytes());
            }
        }
    }
    cert.fixed(&[0; 32])
        .fixed(&root_of(&historical))
        .u64(historical.len() as u64)
        .count(native_inputs.len());
    for input in native_inputs {
        cert.bytes(input);
    }
    cert.bytes(&output)
        .fixed(&hash_parts(b"fa:report-output:v1", &[&output]));
    let digest = hash_parts(CERTIFICATE_FORMAT, &[&cert.buf]);
    cert.fixed(&digest);
    let mut out = Writer::default();
    out.bytes(REPORT_BUNDLE_FORMAT)
        .u16(1)
        .u16(0)
        .bytes(&cert.buf)
        .bytes(b"external trusted fixture")
        .bytes(&prefix.buf)
        .count(records.len());
    for record in records {
        out.u32(record.len as u32).bytes(&record.bytes);
    }
    out.count(0);
    (out.buf, signed(checkpoint))
}
fn verify_fixture(bytes: &[u8], anchor: SignedCheckpoint) -> Result<VerifiedReport, ReportError> {
    verify_report_with(bytes, &[], None, None, None, |_, _| Ok(anchor))
}

/// Change only the transport minor and insert an empty source-manifest list.
/// The authenticated checkpoint, certificate, records and all later registry
/// or functional inputs remain byte-for-byte identical.
pub(super) fn with_empty_source_manifest_list(bytes: &[u8]) -> Vec<u8> {
    let mut r = Reader::new(bytes);
    assert_eq!(r.bytes(64, "format").unwrap(), REPORT_BUNDLE_FORMAT);
    assert!(matches!(r.u16("major").unwrap(), 1..=3));
    let minor_offset = bytes.len() - r.remaining();
    assert_eq!(r.u16("minor").unwrap(), 0);
    for field in ["certificate", "checkpoint", "prefix"] {
        r.bytes(MAX_REPORT_BUNDLE_BYTES, field).unwrap();
    }
    let n = r.count(MAX_ROWS, 8, "records").unwrap();
    for _ in 0..n {
        r.u32("proposal_len").unwrap();
        r.bytes(MAX_RECORD_BYTES, "record").unwrap();
    }
    let n = r.count(MAX_ROWS, 12, "migrations").unwrap();
    for _ in 0..n {
        r.u64("open_index").unwrap();
        r.bytes(MAX_RECORD_BYTES, "body").unwrap();
    }
    let after_bodies = bytes.len() - r.remaining();
    let mut changed = bytes.to_vec();
    changed[minor_offset..minor_offset + 2].copy_from_slice(&1u16.to_le_bytes());
    changed.splice(after_bodies..after_bodies, 0u32.to_le_bytes());
    changed
}

#[test]
fn original_and_fragment_source_closures_reproduce_the_same_report() {
    let mut records = schema();
    records.push(record(1, 3, 10, b"fragment-closure", 125, None, None, None));
    for count in [6, 7, 8, 9] {
        let (bytes, anchor) =
            bundle_with_native_inputs(&records, 3, Selection::AsOf(20), &rows(125, 0), count);
        let checked = verify_fixture(&bytes, anchor);
        if count == 7 || count == 8 {
            let checked = checked.unwrap();
            assert_eq!(checked.checked_records, 3);
            assert_eq!(checked.rows[0].debits, 125);
            assert_eq!(checked.rows[1].credits, 125);
        } else {
            assert!(
                checked.is_err(),
                "incomplete or extra closure with {count} inputs"
            );
        }
    }
}

#[test]
fn entry_fragment_closure_preserves_the_source_profile_and_rejects_malformed_tails() {
    let mut records = schema();
    records.push(record(
        1,
        3,
        10,
        b"entry-fragment-closure",
        125,
        None,
        None,
        None,
    ));
    let opaque = b"native read attestations are not outsider proofs".to_vec();
    // Both an inline migration run and a fragmented run can coexist with an
    // EntryFragment input, without claiming there was a BindSource control.
    for original in [7, 8] {
        let mut inputs = vec![opaque.clone(); original];
        inputs.push(entry_fragment_attestation(3));
        let (bytes, anchor) =
            bundle_with_input_values(&records, 3, Selection::AsOf(20), &rows(125, 0), &inputs);
        assert_eq!(verify_fixture(&bytes, anchor).unwrap().rows, rows(125, 0));
    }
    let valid = entry_fragment_attestation(3);
    let mut trailing = valid.clone();
    trailing.push(0);
    let mut wrong_snapshot = valid.clone();
    let snapshot_at = b"fgdb:native-result-certificate:v1".len() + 1 + 32;
    wrong_snapshot[snapshot_at..snapshot_at + 8].copy_from_slice(&2u64.to_be_bytes());
    let mut wrong_version = valid.clone();
    wrong_version[b"fgdb:native-result-certificate:v1".len()] = 2;
    for tail in [
        trailing,
        wrong_snapshot,
        wrong_version,
        entry_fragment_attestation(2),
    ] {
        let mut inputs = vec![opaque.clone(); 7];
        inputs.push(tail);
        let (bytes, anchor) =
            bundle_with_input_values(&records, 3, Selection::AsOf(20), &rows(125, 0), &inputs);
        assert!(verify_fixture(&bytes, anchor).is_err());
    }
    for inputs in [
        vec![valid.clone(); 8],
        [vec![opaque.clone(); 7], vec![valid.clone(), opaque.clone()]].concat(),
        [vec![opaque.clone(); 7], vec![valid.clone(), valid]].concat(),
        vec![opaque; 11],
    ] {
        let (bytes, anchor) =
            bundle_with_input_values(&records, 3, Selection::AsOf(20), &rows(125, 0), &inputs);
        assert!(verify_fixture(&bytes, anchor).is_err());
    }
}
#[test]
fn stock_activity_and_historical_reports_are_independently_recomputed() {
    let mut records = schema();
    records.push(record(1, 3, 10, b"jan", 100, None, None, None));
    records.push(record(1, 4, 40, b"feb", 200, None, None, None));
    for (known_at, selection, total) in [
        (4, Selection::AsOf(20), 100),
        (4, Selection::Periods(vec!["P2".into()]), 300),
        (4, Selection::Activity(vec!["P2".into()]), 200),
        (3, Selection::AsOf(58), 100),
    ] {
        let (bytes, anchor) = bundle(&records, known_at, selection, &rows(total, 0));
        let verified = verify_fixture(&bytes, anchor).unwrap();
        assert_eq!(verified.rows[0].debits, total);
        assert_eq!(verified.rows[1].credits, total);
        assert_eq!(verified.checked_records, 4);
    }
}
#[test]
fn pending_is_separate_and_resolution_releases_it_at_known_at() {
    let mut records = schema();
    records.push(record(2, 3, 10, b"hold", 75, None, None, None));
    let info =
        metadata::entry_info(&records[2].bytes[..records[2].len], &records[2].envelope).unwrap();
    let target = (info.identity, records[2].envelope.record_digest);
    records.push(record(3, 4, 40, b"void", 0, None, Some(target), None));
    let (bytes, anchor) = bundle(&records, 3, Selection::AsOf(20), &rows(0, 75));
    assert_eq!(
        verify_fixture(&bytes, anchor).unwrap().rows[0].debits_pending,
        75
    );
    let (bytes, anchor) = bundle(&records, 4, Selection::AsOf(20), &[]);
    assert!(verify_fixture(&bytes, anchor).unwrap().rows.is_empty());
}

#[test]
fn atomic_pending_resolution_replays_in_either_journal_identity_order() {
    for resolution_first in [false, true] {
        let mut records = schema();
        let hold = record(2, 3, 10, b"atomic-hold", 75, None, None, None);
        let info = metadata::entry_info(&hold.bytes[..hold.len], &hold.envelope).unwrap();
        let target = (info.identity, hold.envelope.record_digest);
        let resolution = record(3, 3, 40, b"atomic-void", 0, None, Some(target), None);
        // Journal ordinals follow entry identity, not batch execution order.
        // Both payloads are authenticated at the same atomic frontier.
        if resolution_first {
            records.extend([resolution, hold]);
        } else {
            records.extend([hold, resolution]);
        }
        records[3].envelope.within_commit_ordinal = 1;
        for known_at in [2, 3] {
            let (bytes, anchor) = bundle(&records, known_at, Selection::AsOf(20), &[]);
            assert!(verify_fixture(&bytes, anchor).unwrap().rows.is_empty());
        }
    }
}

#[test]
fn atomic_resolution_still_requires_one_authentic_nonfuture_pending_target() {
    for corruption in ["class", "future", "identity", "digest", "duplicate"] {
        let mut records = schema();
        let hold = record(
            if corruption == "class" { 1 } else { 2 },
            if corruption == "future" { 4 } else { 3 },
            10,
            b"target",
            75,
            None,
            None,
            None,
        );
        let info = metadata::entry_info(&hold.bytes[..hold.len], &hold.envelope).unwrap();
        let mut target = (info.identity, hold.envelope.record_digest);
        if corruption == "identity" {
            target.0 ^= 1;
        }
        if corruption == "digest" {
            target.1[0] ^= 1;
        }
        let resolution = record(3, 3, 40, b"release", 0, None, Some(target), None);
        if corruption == "future" {
            records.extend([resolution, hold]);
        } else {
            records.extend([hold, resolution]);
            records[3].envelope.within_commit_ordinal = 1;
        }
        if corruption == "duplicate" {
            let mut duplicate = record(3, 3, 40, b"duplicate", 0, None, Some(target), None);
            duplicate.envelope.within_commit_ordinal = 2;
            records.push(duplicate);
        }
        let known_at = records.last().unwrap().envelope.commit_seq;
        let (bytes, anchor) = bundle(&records, known_at, Selection::AsOf(20), &[]);
        assert_eq!(
            verify_fixture(&bytes, anchor).unwrap_err().predicate,
            "pending_resolution",
            "{corruption}"
        );
    }
}

#[test]
fn resealed_false_amount_or_account_label_does_not_verify() {
    let mut records = schema();
    records.push(record(1, 3, 10, b"posting", 100, None, None, None));
    let mut altered = rows(101, 0);
    let (bytes, anchor) = bundle(&records, 3, Selection::AsOf(20), &altered);
    assert_eq!(
        verify_fixture(&bytes, anchor).unwrap_err().predicate,
        "report_recomputation"
    );
    altered = rows(100, 0);
    altered[0].name = "fabricated label".into();
    let (bytes, anchor) = bundle(&records, 3, Selection::AsOf(20), &altered);
    assert_eq!(
        verify_fixture(&bytes, anchor).unwrap_err().predicate,
        "report_recomputation"
    );
    let (bytes, anchor) = bundle(&records, 3, Selection::AsOf(20), &[]);
    assert_eq!(
        verify_fixture(&bytes, anchor).unwrap_err().predicate,
        "report_recomputation"
    );
}
#[test]
fn incomplete_payloads_wrong_anchor_and_unsigned_self_trust_are_refused() {
    let mut records = schema();
    records.push(record(1, 3, 10, b"posting", 100, None, None, None));
    let (mut bytes, anchor) = bundle(&records, 3, Selection::AsOf(20), &rows(100, 0));
    assert_eq!(
        verify_report(&bytes, &[], None, None)
            .unwrap_err()
            .predicate,
        "checkpoint_signature"
    );
    let mut other = anchor.checkpoint;
    other.through_seq += 1;
    assert_eq!(
        verify_report_with(&bytes, &[], Some(&other), None, None, |_, _| Ok(
            anchor.clone()
        ))
        .unwrap_err()
        .predicate,
        "recipient_checkpoint"
    );
    let last_payload = bytes
        .windows(records[2].bytes.len())
        .position(|w| w == records[2].bytes)
        .unwrap();
    bytes[last_payload + 38] ^= 1;
    assert_eq!(
        verify_fixture(&bytes, anchor).unwrap_err().predicate,
        "record_derivation"
    );
}

mod explain;
mod open_items;
mod source_binding;
mod statements;
mod summary;
mod temporal;

// Hand-written definition and expected output, without the producer evaluator
// or this verifier's statement fold. The extra unit is deliberately all zero.
fn native_statement_fixture(amount: i128, omit_mapping: bool) -> (Vec<u8>, SignedCheckpoint) {
    let mappings = [
        ("1000", "Cash", 1, true, "assets"),
        ("3000", "Equity", 3, true, "equity"),
    ];
    let printed = if omit_mapping { 1 } else { 2 };
    native_statement_fixture_with(amount, &[], &mappings[..printed])
}

// The same statement after `controls` (schema-change kind and body) were
// recorded, with the printed accounts as (code, name, type, posting, line).
fn native_statement_fixture_with(
    amount: i128,
    controls: &[(u16, Vec<u8>)],
    mappings: &[(&str, &str, u8, bool, &str)],
) -> (Vec<u8>, SignedCheckpoint) {
    let mut records = schema();
    records.push(record(1, 3, 10, b"jan", 100, None, None, None));
    records.push(record(1, 4, 40, b"feb", 200, None, None, None));
    let mut known_at = 4;
    for (kind, body) in controls {
        known_at += 1;
        let key = known_at.to_string();
        records.push(record(
            17,
            known_at,
            0,
            key.as_bytes(),
            0,
            Some((*kind, body)),
            None,
            None,
        ));
    }
    records.push(record(
        1,
        known_at + 1,
        10,
        b"later-knowledge",
        50,
        None,
        None,
        None,
    ));
    let (tb, anchor) = bundle(
        &records,
        known_at,
        Selection::Periods(vec!["P2".into()]),
        &rows(300, 0),
    );
    let mut old = Reader::new(&tb);
    old.bytes(64, "format").unwrap();
    old.u16("major").unwrap();
    old.u16("minor").unwrap();
    let native = certificate(old.bytes(MAX_REPORT_BUNDLE_BYTES, "certificate").unwrap()).unwrap();
    let signed = old.bytes(1024, "checkpoint").unwrap();
    let prefix = old.bytes(MAX_REPORT_BUNDLE_BYTES, "prefix").unwrap();
    let mut definition = Writer::default();
    definition
        .fixed(b"FA-STATEMENT-DEF\0")
        .u16(1)
        .u16(0)
        .bytes(b"test-balance")
        .bytes(b"Independent balance")
        .u32(1)
        .u8(0)
        .count(3);
    for (code, typ, sign) in [("assets", 1, 0), ("equity", 3, 1)] {
        definition
            .bytes(code.as_bytes())
            .bytes(code.as_bytes())
            .u8(0)
            .count(1)
            .u8(typ)
            .u8(sign);
    }
    definition
        .bytes(b"balance")
        .bytes(b"balance")
        .u8(1)
        .count(1)
        .bytes(b"assets")
        .count(1)
        .bytes(b"equity")
        .count(1)
        .bytes(b"balance");
    let definition_digest = hash_parts(
        b"fa:statement-definition:v1",
        &[
            &(definition.buf.len() as u32).to_le_bytes(),
            &definition.buf,
        ],
    );
    let mut output = Writer::default();
    output
        .fixed(b"FA-STATEMENT\0")
        .u16(1)
        .u16(0)
        .fixed(&BOOK)
        .fixed(&[0; 16])
        .u64(known_at)
        .bytes(b"test-balance")
        .u32(1)
        .fixed(&definition_digest)
        .bytes(&definition.buf)
        .count(2);
    for (label, period, through) in [("current", "P2", 58), ("comparative", "P1", 30)] {
        output
            .bytes(label.as_bytes())
            .count(1)
            .bytes(period.as_bytes())
            .u8(0)
            .i32(through);
    }
    output.count(6);
    for code in ["assets", "equity", "balance"] {
        for unit in [1, 7] {
            let nonzero = code != "balance" && unit == 1;
            output
                .bytes(code.as_bytes())
                .bytes(code.as_bytes())
                .u32(unit)
                .count(2)
                .i128(if nonzero { amount } else { 0 })
                .i128(if nonzero { 100 } else { 0 });
        }
    }
    output.count(mappings.len());
    for (code, name, typ, posting, line) in mappings {
        output
            .u128(account_id(code))
            .bytes(code.as_bytes())
            .bytes(name.as_bytes())
            .u8(*typ)
            .u8(u8::from(*posting))
            .bytes(line.as_bytes());
    }
    let mut cert = Writer::default();
    cert.fixed(STATEMENT_CERTIFICATE_FORMAT)
        .bytes(b"fa-fold-over-prefix")
        .bytes(b"embedded-owner")
        .bytes(b"fa:statement:v1")
        .fixed(&BOOK)
        .fixed(&[0; 16])
        .u64(known_at)
        .u8(2)
        .bytes(&definition.buf)
        .count(1)
        .bytes(b"P2")
        .count(1)
        .bytes(b"P1")
        .fixed(&[0; 32])
        .fixed(&native.journal_root)
        .u64(native.leaves)
        .count(7);
    for _ in 0..7 {
        cert.bytes(b"not an outsider proof");
    }
    cert.bytes(&output.buf)
        .fixed(&hash_parts(b"fa:report-output:v1", &[&output.buf]))
        .u8(0);
    let digest = hash_parts(STATEMENT_CERTIFICATE_FORMAT, &[&cert.buf]);
    cert.fixed(&digest);
    let mut result = Writer::default();
    result
        .bytes(REPORT_BUNDLE_FORMAT)
        .u16(1)
        .u16(0)
        .bytes(&cert.buf)
        .bytes(signed)
        .bytes(prefix)
        .count(records.len());
    for record in records {
        result.u32(record.len as u32).bytes(&record.bytes);
    }
    result.count(0);
    (result.buf, anchor)
}

#[test]
fn native_statement_uses_recipient_units_comparatives_and_authenticated_mappings() {
    let (bytes, anchor) = native_statement_fixture(300, false);
    let report = verify_report_with_units(&bytes, &[], None, None, Some(&[1, 7]), |_, _| {
        Ok(anchor.clone())
    })
    .unwrap();
    assert!(report.rows.is_empty());
    assert_eq!(report.unit_universe_source, "recipient-supplied");
    let statement = report.statement.unwrap();
    assert_eq!(statement.columns.len(), 2);
    assert_eq!(statement.lines[0].amounts, [300, 100]);
    assert_eq!(statement.lines[1].amounts, [0, 0]);
    assert_eq!(statement.lines[4].amounts, [0, 0]);
    assert_eq!(
        verify_fixture(&bytes, anchor.clone())
            .unwrap_err()
            .predicate,
        "statement_units"
    );
    assert_eq!(
        verify_report_with_units(&bytes, &[], None, None, Some(&[7]), |_, _| Ok(
            anchor.clone()
        ))
        .unwrap_err()
        .predicate,
        "statement_units"
    );
    assert_eq!(
        verify_report_with_units(&bytes, &[], None, None, Some(&[1]), |_, _| Ok(anchor))
            .unwrap_err()
            .predicate,
        "report_recomputation"
    );
    for (amount, omitted) in [(301, false), (300, true)] {
        let (bytes, anchor) = native_statement_fixture(amount, omitted);
        assert_eq!(
            verify_report_with_units(&bytes, &[], None, None, Some(&[1, 7]), |_, _| Ok(anchor))
                .unwrap_err()
                .predicate,
            "report_recomputation"
        );
    }
}

#[test]
fn a_statement_carries_a_promoted_account_only_while_it_has_an_amount() {
    let opened = |code: &str| {
        let mut body = Writer::default();
        body.bytes(code.as_bytes())
            .bytes(b"Reserve")
            .u8(3)
            .u8(1)
            .u8(1)
            .fixed(&1i64.to_le_bytes())
            .u8(0) // no parent
            .u8(0) // no limit
            .i32(0)
            .u8(0); // no end date
        (2, body.buf)
    };
    let promoted = |code: &str| {
        let mut body = Writer::default();
        body.bytes(code.as_bytes()).i32(50);
        (4, body.buf)
    };
    // 3000 has the equity of both columns and becomes a summary; 3100 becomes
    // one without ever having had an entry.
    let controls = [opened("3100"), promoted("3000"), promoted("3100")];
    let cash = ("1000", "Cash", 1, true, "assets");
    let equity = ("3000", "Equity", 3, false, "equity");
    let verify = |mappings: &[(&str, &str, u8, bool, &str)]| {
        let (bytes, anchor) = native_statement_fixture_with(300, &controls, mappings);
        verify_report_with_units(&bytes, &[], None, None, Some(&[1, 7]), |_, _| Ok(anchor))
    };
    let statement = verify(&[cash, equity]).unwrap().statement.unwrap();
    assert_eq!(statement.lines[2].amounts, [300, 100]);
    assert_eq!(statement.lines[4].amounts, [0, 0]);
    let printed: Vec<_> = statement
        .mappings
        .iter()
        .map(|a| (a.code.as_str(), a.is_leaf))
        .collect();
    assert_eq!(printed, [("1000", true), ("3000", false)]);
    for wrong in [
        // It is missing, still called a posting account, or printed although
        // nothing was ever posted to it.
        vec![cash],
        vec![cash, ("3000", "Equity", 3, true, "equity")],
        vec![cash, equity, ("3100", "Reserve", 3, false, "equity")],
    ] {
        assert_eq!(
            verify(&wrong).unwrap_err().predicate,
            "report_recomputation",
            "{wrong:?}"
        );
    }
}

#[test]
fn recipient_statement_unit_lists_are_validated_before_untrusted_bytes() {
    for units in [vec![], vec![2, 1], vec![1, 1], (0..4097).collect()] {
        assert_eq!(
            verify_statement_report(&[], &[], None, None, &units)
                .unwrap_err()
                .predicate,
            "statement_units"
        );
    }
    let records = schema();
    let (bytes, _) = bundle(&records, 2, Selection::AsOf(30), &[]);
    assert_eq!(
        verify_statement_report(&bytes, &[], None, None, &[1])
            .unwrap_err()
            .predicate,
        "supported_report"
    );
}

// This certificate fixture covers framing and method selection only. Its
// opaque native inputs and output are not journal proofs or financial reports.
fn consolidation_parser_certificate(version: u8, selector: u8, output_format: &[u8]) -> Vec<u8> {
    let format = format!("fa:report-certificate:v{version}");
    let native_inputs = if matches!(version, 7 | 15) { 8 } else { 7 };
    let output = b"parser-only consolidation output";
    let mut writer = Writer::default();
    writer
        .fixed(format.as_bytes())
        .bytes(b"fa-fold-over-prefix")
        .bytes(b"embedded-owner")
        .bytes(output_format)
        .fixed(&BOOK)
        .fixed(&[0; 16])
        .u64(7)
        .u8(selector)
        .bytes(b"FY2026-P01")
        .fixed(&[0; 32])
        .fixed(&[1; 32])
        .u64(0)
        .count(native_inputs);
    for _ in 0..native_inputs {
        writer.bytes(b"parser-only native input");
    }
    writer
        .bytes(output)
        .fixed(&hash_parts(b"fa:report-output:v1", &[output]))
        .u8(0);
    let digest = hash_parts(format.as_bytes(), &[&writer.buf]);
    writer.fixed(&digest);
    writer.buf
}

#[test]
fn consolidation_certificate_parser_pins_legacy_and_declared_method_tags() {
    for (version, selector, functional, declared, output_format) in [
        (6, 4, false, false, b"fa:consolidation:v1".as_slice()),
        (
            7,
            5,
            true,
            false,
            b"fa:functional-consolidation:v1".as_slice(),
        ),
        (14, 12, false, true, b"fa:consolidation:v1".as_slice()),
        (
            15,
            13,
            true,
            true,
            b"fa:functional-consolidation:v1".as_slice(),
        ),
    ] {
        let bytes = consolidation_parser_certificate(version, selector, output_format);
        let parsed = certificate(&bytes).unwrap();
        assert_eq!(parsed.functional, functional);
        assert_eq!(parsed.known_at, 7);
        assert!(parsed.time_selection.is_none());
        match (&parsed.selection, declared) {
            (Selection::Consolidation(period), false)
            | (Selection::DeclaredConsolidation(period), true) => {
                assert_eq!(period, "FY2026-P01");
            }
            _ => panic!("version {version} was interpreted as another consolidation method"),
        }
        // These malformed artifacts have freshly recomputed commitments.
        // Refusal must come from the version/selector contract, not hashing.
        for other_selector in [4, 5, 12, 13] {
            if other_selector == selector {
                continue;
            }
            let crossed = consolidation_parser_certificate(version, other_selector, output_format);
            let error = certificate(&crossed)
                .err()
                .expect("a version must refuse another method's selector");
            assert_eq!(error.predicate, "supported_report");
        }
        let wrong_output: &[u8] = if functional {
            b"fa:consolidation:v1"
        } else {
            b"fa:functional-consolidation:v1"
        };
        let crossed = consolidation_parser_certificate(version, selector, wrong_output);
        let error = certificate(&crossed)
            .err()
            .expect("the valuation basis must match the output format");
        assert_eq!(error.predicate, "supported_report");
    }
}

#[test]
fn consolidation_certificate_method_versions_bind_their_exact_digest_domain() {
    for (legacy_version, legacy_selector, version, selector, output_format) in [
        (6, 4, 14, 12, b"fa:consolidation:v1".as_slice()),
        (7, 5, 15, 13, b"fa:functional-consolidation:v1".as_slice()),
    ] {
        let legacy =
            consolidation_parser_certificate(legacy_version, legacy_selector, output_format);
        let declared = consolidation_parser_certificate(version, selector, output_format);
        let legacy_certificate = certificate(&legacy).unwrap();
        let declared_certificate = certificate(&declared).unwrap();
        assert_eq!(legacy_certificate.output, declared_certificate.output);
        assert_ne!(legacy_certificate.digest, declared_certificate.digest);

        // The framing and selector now select the declared method, but the
        // original artifact's unchanged commitment cannot authenticate it.
        let body_len = declared.len() - 32;
        let mut swapped = declared.clone();
        swapped[body_len..].copy_from_slice(&legacy_certificate.digest);
        let error = certificate(&swapped)
            .err()
            .expect("changing method version requires a new commitment");
        assert_eq!(error.predicate, "certificate_digest");

        // Even hashing the complete new body under the old format's domain
        // fails: both the retained body and its version domain are bound.
        let legacy_format = format!("fa:report-certificate:v{legacy_version}");
        let wrong_domain = hash_parts(legacy_format.as_bytes(), &[&declared[..body_len]]);
        swapped[body_len..].copy_from_slice(&wrong_domain);
        let error = certificate(&swapped)
            .err()
            .expect("the new format cannot use the legacy digest domain");
        assert_eq!(error.predicate, "certificate_digest");
    }
}

#[test]
fn unit_evolution_schema_change_kind_32_validates_and_rejects_malformed_controls() {
    let encode_unit_def = |id: u32,
                           code: &str,
                           version: u16,
                           scale: u8,
                           kind: u8,
                           iso4217: Option<u16>,
                           rounding: u16| {
        let mut w = Writer::default();
        w.fixed(b"FAU\0")
            .u16(1)
            .u16(0)
            .u32(id)
            .bytes(code.as_bytes())
            .u16(version)
            .u8(scale)
            .u8(kind)
            .u8(u8::from(iso4217.is_some()));
        if let Some(iso) = iso4217 {
            w.u16(iso);
        }
        w.u16(rounding);
        w.buf
    };
    let encode_spec = |magic: &[u8; 4], def: &[u8], cut: Option<(u32, u8, i32, u8)>| {
        let mut w = Writer::default();
        w.fixed(magic)
            .u16(1)
            .u16(0)
            .bytes(def)
            .u8(u8::from(cut.is_some()));
        if let Some((prev_id, prev_scale, effective_from, law)) = cut {
            w.u32(prev_id).u8(prev_scale).i32(effective_from).u8(law);
        }
        w.buf
    };

    // Positive: v1 TrialBalance prefix containing kind-32 add_unit (XAU@v0,
    // id 21) and version_unit (USD@v1, id 22 superseding id 0) verifies cleanly.
    let mut records = schema();
    let xau_def = encode_unit_def(21, "XAU", 0, 6, 2, None, 3);
    let xau_spec = encode_spec(b"FAUE", &xau_def, None);
    records.push(record(
        17,
        3,
        0,
        b"add-xau",
        0,
        Some((32, &xau_spec)),
        None,
        None,
    ));
    let usd_v1_def = encode_unit_def(22, "USD", 1, 4, 1, Some(840), 3);
    let usd_v1_spec = encode_spec(b"FAUE", &usd_v1_def, Some((0, 2, 20_544, 1)));
    records.push(record(
        17,
        4,
        0,
        b"ver-usd",
        0,
        Some((32, &usd_v1_spec)),
        None,
        None,
    ));
    records.push(record(1, 5, 10, b"post-1", 100, None, None, Some("P1")));
    let expected = rows(100, 0);
    let (bytes, anchor) = bundle(&records, 5, Selection::AsOf(30), &expected);
    let verified = verify_fixture(&bytes, anchor).unwrap();
    assert_eq!(verified.rows, expected);

    // Planted negatives: every malformed kind-32 control must be refused as
    // `schema_history` rather than silently skipped.
    let bad_cases: Vec<(&str, Vec<u8>)> = vec![
        ("bad_magic", encode_spec(b"FAUX", &xau_def, None)),
        (
            "non_increasing_scale",
            encode_spec(
                b"FAUE",
                &encode_unit_def(23, "USD", 1, 2, 1, Some(840), 3),
                Some((0, 2, 20_544, 1)),
            ),
        ),
        (
            "unknown_conversion_law",
            encode_spec(b"FAUE", &usd_v1_def, Some((0, 2, 20_544, 2))),
        ),
        (
            "missing_iso_for_currency",
            encode_spec(b"FAUE", &encode_unit_def(23, "NZD", 0, 2, 1, None, 3), None),
        ),
        (
            "v1_without_cutover",
            encode_spec(b"FAUE", &usd_v1_def, None),
        ),
    ];
    for (name, bad_spec) in bad_cases {
        let mut bad_records = schema();
        bad_records.push(record(
            17,
            3,
            0,
            b"bad-unit-ctrl",
            0,
            Some((32, &bad_spec)),
            None,
            None,
        ));
        let (bad_bytes, bad_anchor) = bundle(&bad_records, 3, Selection::AsOf(30), &[]);
        let err = verify_fixture(&bad_bytes, bad_anchor)
            .err()
            .unwrap_or_else(|| panic!("{name} must fail"));
        assert_eq!(err.predicate, "schema_history", "{name}: {err}");
    }

    // Planted duplicate predecessor supersession must also refuse.
    let mut dup_records = schema();
    dup_records.push(record(
        17,
        3,
        0,
        b"ver-usd-a",
        0,
        Some((32, &usd_v1_spec)),
        None,
        None,
    ));
    let usd_v2_dup = encode_spec(
        b"FAUE",
        &encode_unit_def(23, "USD", 2, 6, 1, Some(840), 3),
        Some((0, 2, 20_545, 1)),
    );
    dup_records.push(record(
        17,
        4,
        0,
        b"ver-usd-b",
        0,
        Some((32, &usd_v2_dup)),
        None,
        None,
    ));
    let (dup_bytes, dup_anchor) = bundle(&dup_records, 4, Selection::AsOf(30), &[]);
    let err = verify_fixture(&dup_bytes, dup_anchor).unwrap_err();
    assert_eq!(err.predicate, "schema_history");

    // Cross-check registry::verify_evolved_units directly on canonical units
    // bytes: matching passes; omitting or altering scale/predecessor fails.
    let mut evolved = BTreeMap::new();
    evolved.insert(
        21,
        metadata::EvolvedUnit {
            code: "XAU".into(),
            version: 0,
            scale: 6,
            kind: 2,
            iso4217: None,
            rounding_default: 3,
            supersedes: None,
        },
    );
    evolved.insert(
        22,
        metadata::EvolvedUnit {
            code: "USD".into(),
            version: 1,
            scale: 4,
            kind: 1,
            iso4217: Some(840),
            rounding_default: 3,
            supersedes: Some(metadata::EvolvedUnitCutover {
                previous_unit_id: 0,
                previous_scale: 2,
            }),
        },
    );
    let encode_reg_table = |fields: &[(&str, u8, i128, &str)]| {
        let mut w = Writer::default();
        w.u64(fields.len() as u64);
        for &(k, tag, num, txt) in fields {
            w.u64(k.len() as u64).fixed(k.as_bytes()).u8(tag);
            match tag {
                1 => {
                    w.u64(txt.len() as u64).fixed(txt.as_bytes());
                }
                2 => {
                    w.i128(num);
                }
                _ => unreachable!(),
            }
        }
        w.buf
    };
    let encode_units_doc = |rows: &[Vec<u8>]| {
        let mut w = Writer::default();
        w.fixed(b"fa:registry-document:v1");
        // root table: schema_version = 1
        w.u64(1).u64(14).fixed(b"schema_version").u8(2).i128(1);
        // named tables: 0
        w.u64(0);
        // arrays: 1 ("unit")
        w.u64(1).u64(4).fixed(b"unit").u64(rows.len() as u64);
        for row in rows {
            w.fixed(row);
        }
        w.buf
    };
    let usd0_row = encode_reg_table(&[
        ("code", 1, 0, "USD"),
        ("id", 2, 0, ""),
        ("iso4217", 2, 840, ""),
        ("kind", 1, 0, "currency"),
        ("rounding_default", 2, 3, ""),
        ("scale", 2, 2, ""),
        ("version", 2, 0, ""),
    ]);
    let xau_row = encode_reg_table(&[
        ("code", 1, 0, "XAU"),
        ("id", 2, 21, ""),
        ("kind", 1, 0, "commodity"),
        ("rounding_default", 2, 3, ""),
        ("scale", 2, 6, ""),
        ("version", 2, 0, ""),
    ]);
    let usd1_row = encode_reg_table(&[
        ("code", 1, 0, "USD"),
        ("id", 2, 22, ""),
        ("iso4217", 2, 840, ""),
        ("kind", 1, 0, "currency"),
        ("rounding_default", 2, 3, ""),
        ("scale", 2, 4, ""),
        ("version", 2, 1, ""),
    ]);
    let usd1_bad_scale = encode_reg_table(&[
        ("code", 1, 0, "USD"),
        ("id", 2, 22, ""),
        ("iso4217", 2, 840, ""),
        ("kind", 1, 0, "currency"),
        ("rounding_default", 2, 3, ""),
        ("scale", 2, 5, ""),
        ("version", 2, 1, ""),
    ]);
    let good_doc = encode_units_doc(&[usd0_row.clone(), xau_row.clone(), usd1_row]);
    registry::verify_evolved_units(&good_doc, &evolved).unwrap();
    let missing_doc = encode_units_doc(&[usd0_row.clone(), xau_row.clone()]);
    assert_eq!(
        registry::verify_evolved_units(&missing_doc, &evolved)
            .unwrap_err()
            .predicate,
        "registry_closure"
    );
    let altered_doc = encode_units_doc(&[usd0_row, xau_row, usd1_bad_scale]);
    assert_eq!(
        registry::verify_evolved_units(&altered_doc, &evolved)
            .unwrap_err()
            .predicate,
        "registry_closure"
    );
}

#[path = "tests/dimension.rs"]
mod dimension_tests;

#[path = "tests/class_laws.rs"]
mod class_laws;
