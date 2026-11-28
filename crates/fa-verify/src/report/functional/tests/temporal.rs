//! Functional reports retain the independently proved TimeEvidence bucket.
//! Re-sealed certificates and fresh authenticated prefixes cannot substitute a
//! different monetary cut or discard an inconvenient clock observation.

use super::*;
use crate::report::{TimeObservation, VerifiedInstantSelection};

pub(super) fn tick(seq: u64, ns: u64, corroborated: bool) -> Record {
    tick_source(seq, ns, corroborated, 0)
}

fn tick_source(seq: u64, ns: u64, corroborated: bool, source: u8) -> Record {
    let mut w = prefix(19, 0);
    w.count(0)
        .u8(1)
        .u8(4)
        .u64(ns)
        .u8(source)
        .u8(u8::from(corroborated))
        .count(0)
        .u8(0)
        .bytes(format!("tick-{seq}").as_bytes())
        .u8(3)
        .u16(4)
        .fixed(&hash_parts(b"", &[&ns.to_le_bytes()]))
        .u128(PRINCIPAL)
        .u8(0)
        .count(0)
        .count(0)
        .u8(0)
        .count(0)
        .count(0);
    finish(w, seq)
}

fn identity(seq: u64) -> u128 {
    let mut w = Writer::default();
    w.bytes(&BOOK)
        .bytes(&PRINCIPAL.to_le_bytes())
        .bytes(format!("tick-{seq}").as_bytes());
    let digest = hash_parts(b"fa:vid:entry:v1", &[&w.buf]);
    u128::from_le_bytes(digest[..16].try_into().unwrap())
}

fn observation(tick: (u64, u64, bool)) -> TimeObservation {
    TimeObservation {
        recorded_at: tick.0,
        observed_utc_ns: tick.1,
        source: 0,
        monotonic_ok: tick.2,
    }
}

pub(super) fn instant(
    request: u64,
    frontier: u64,
    resolved_seq: u64,
    lower: (u64, u64, bool),
    upper: Option<(u64, u64, bool)>,
) -> VerifiedInstantSelection {
    VerifiedInstantSelection {
        requested_utc_ns: request,
        frontier,
        resolved_seq,
        lower: observation(lower),
        upper: upper.map(observation),
        lower_entry: identity(lower.0),
        upper_entry: upper.map(|tick| identity(tick.0)),
    }
}

fn write_observation(w: &mut Writer, tick: TimeObservation) {
    w.u64(tick.recorded_at)
        .u64(tick.observed_utc_ns)
        .u8(tick.source)
        .u8(u8::from(tick.monotonic_ok));
}

/// Populate the optional time field of an existing functional certificate.
/// All certificate bytes, including its original version, remain committed.
pub(super) fn with_time(
    bundle: &[u8],
    time: &VerifiedInstantSelection,
) -> (Vec<u8>, [u8; 32]) {
    let mut r = Reader::new(bundle);
    let format = r.bytes(64, "format").unwrap();
    let major = r.u16("major").unwrap();
    let minor = r.u16("minor").unwrap();
    let original = r.bytes(bundle.len(), "certificate").unwrap();
    let rest = &bundle[bundle.len() - r.remaining()..];
    let certificate_format = [
        FUNCTIONAL_CERTIFICATE_FORMAT.as_slice(),
        FUNCTIONAL_DIMENSION_CERTIFICATE_FORMAT.as_slice(),
        crate::report::FUNCTIONAL_STATEMENT_CERTIFICATE_FORMAT.as_slice(),
    ]
    .into_iter()
    .find(|format| original.starts_with(format))
    .expect("fixture must use a functional report certificate");
    let parsed = certificate(original).unwrap();
    assert!(parsed.time_selection.is_none());
    let end = original.len() - 33;
    assert_eq!(original[end], 0);
    let mut cert = Writer::default();
    cert.fixed(&original[..end])
        .u8(1)
        .u64(time.requested_utc_ns)
        .u64(time.frontier)
        .u64(time.resolved_seq);
    write_observation(&mut cert, time.lower);
    cert.u8(u8::from(time.upper.is_some()));
    if let Some(tick) = time.upper {
        write_observation(&mut cert, tick);
    }
    cert.u128(time.lower_entry)
        .u8(u8::from(time.upper_entry.is_some()));
    if let Some(identity) = time.upper_entry {
        cert.u128(identity);
    }
    let digest = hash_parts(certificate_format, &[&cert.buf]);
    cert.fixed(&digest);
    let mut result = Writer::default();
    result
        .bytes(format)
        .u16(major)
        .u16(minor)
        .bytes(&cert.buf)
        .fixed(rest);
    (result.buf, digest)
}

fn history() -> (Vec<Record>, Vec<RateFixture>) {
    let first = rate_fixture(1, 3, 1, 10);
    let second = rate_fixture(1, 3, 1, 40);
    let mut records = schema();
    records.extend([
        intake(&first, 3),
        tick(4, 100, false),
        entry(
            5,
            1,
            10,
            b"first-period",
            &pair(6, 2),
            Some((1, &first, None)),
            None,
            None,
        ),
        intake(&second, 6),
        entry(
            7,
            1,
            40,
            b"second-period",
            &pair(9, 3),
            Some((1, &second, None)),
            None,
            None,
        ),
        tick(8, 200, true),
        entry(
            9,
            1,
            10,
            b"later-first-period",
            &pair(12, 4),
            Some((1, &first, None)),
            None,
            None,
        ),
        tick(10, 300, true),
        entry(
            11,
            1,
            40,
            b"later-second-period",
            &pair(15, 5),
            Some((1, &second, None)),
            None,
            None,
        ),
    ]);
    (records, vec![first, second])
}

fn verify(
    bundle: &[u8],
    signed: &SignedCheckpoint,
    pin: &[u8; 32],
) -> Result<crate::report::VerifiedReport, ReportError> {
    verify_report_with_inputs(
        bundle,
        &[],
        Some(&signed.checkpoint),
        None,
        Some(pin),
        None,
        |_, _| Ok(signed.clone()),
    )
}

#[test]
fn functional_instant_stock_and_activity_retain_open_closed_and_exact_tick_buckets() {
    let (records, rates) = history();
    let spec = book(&[]);
    for (time, stock, first, second, grade) in [
        (
            instant(150, 5, 5, (4, 100, false), None),
            2,
            2,
            0,
            "uncorroborated_daemon_clock",
        ),
        (
            instant(150, 11, 7, (4, 100, false), Some((8, 200, true))),
            5,
            2,
            3,
            "uncorroborated_daemon_clock",
        ),
        (
            instant(200, 11, 9, (8, 200, true), Some((10, 300, true))),
            9,
            6,
            3,
            "corroborated_daemon_clock",
        ),
        (
            instant(300, 11, 11, (10, 300, true), None),
            14,
            6,
            8,
            "corroborated_daemon_clock",
        ),
    ] {
        // The later quote and its first use are authenticated by the checkpoint
        // but do not enter the original open bucket's valuation closure.
        let historical_rates = if time.resolved_seq < 6 {
            &rates[..1]
        } else {
            rates.as_slice()
        };
        for (selected, amount) in [
            (Selection::AsOf(58), stock),
            (Selection::Periods(vec!["P2".into()]), stock),
            (
                Selection::Periods(vec!["P1".into(), "P2".into()]),
                stock,
            ),
            (Selection::Activity(vec!["P1".into()]), first),
            (Selection::Activity(vec!["P2".into()]), second),
            (
                Selection::Activity(vec!["P1".into(), "P2".into()]),
                stock,
            ),
        ] {
            let (expected, output) = replay_fixture(
                &records,
                selected.clone(),
                time.resolved_seq,
                &spec,
                historical_rates,
            )
            .unwrap();
            assert_eq!(
                expected.cells.iter().map(|cell| cell.debits).sum::<i128>(),
                amount
            );
            assert_eq!(
                expected.cells.iter().map(|cell| cell.credits).sum::<i128>(),
                amount
            );
            let (bundle, signed, _) = pack(
                &records,
                &selected,
                time.resolved_seq,
                &spec,
                historical_rates,
                &output,
            );
            let (bundle, pin) = with_time(&bundle, &time);
            let verified = verify(&bundle, &signed, &pin).unwrap();
            assert_eq!(verified.known_at, time.resolved_seq);
            assert_eq!(verified.time_selection.as_ref(), Some(&time));
            assert_eq!(
                verified.time_selection.as_ref().unwrap().source_grade(),
                grade
            );
            assert_eq!(verified.functional_trial_balance, Some(expected));
            assert_eq!(verified.output, output);
        }
    }
}

#[test]
fn functional_instant_resealed_cutoffs_require_the_exact_authenticated_brackets() {
    let (records, rates) = history();
    let selected = Selection::AsOf(58);
    let time = instant(150, 11, 7, (4, 100, false), Some((8, 200, true)));
    let (_, output) = replay_fixture(&records, selected.clone(), 7, &book(&[]), &rates).unwrap();
    let (bundle, signed, _) = pack(&records, &selected, 7, &book(&[]), &rates, &output);
    for attack in 0..13 {
        let mut forged = time.clone();
        match attack {
            0 => forged.frontier = 12,
            1 => forged.frontier = 6,
            2 => forged.resolved_seq = 9,
            3 => forged.lower_entry ^= 1,
            4 => forged.upper_entry = Some(123),
            5 => forged.upper.as_mut().unwrap().observed_utc_ns = 201,
            6 => forged.lower.monotonic_ok = true,
            7 => forged.lower.source = 1,
            8 => forged.requested_utc_ns = 250,
            9 => forged.requested_utc_ns = 99,
            10 => forged.upper = None,
            11 => {
                forged.upper = None;
                forged.upper_entry = None;
            }
            12 => forged.upper.as_mut().unwrap().recorded_at = 10,
            _ => unreachable!(),
        }
        let (forged, pin) = with_time(&bundle, &forged);
        let error = verify(&forged, &signed, &pin).unwrap_err();
        assert!(
            matches!(error.predicate, "time_selection" | "time_frontier"),
            "attack {attack}: {error}"
        );
    }

    let (_, later_output) =
        replay_fixture(&records, selected.clone(), 9, &book(&[]), &rates).unwrap();
    let (later_bundle, signed, _) =
        pack(&records, &selected, 9, &book(&[]), &rates, &later_output);
    let (forged, pin) = with_time(&later_bundle, &time);
    assert_eq!(
        verify(&forged, &signed, &pin).unwrap_err().predicate,
        "time_selection"
    );
}

#[test]
fn functional_instant_cannot_omit_either_clock_bracket_from_a_freshly_sealed_prefix() {
    let (records, rates) = history();
    let selected = Selection::AsOf(58);
    let time = instant(150, 11, 7, (4, 100, false), Some((8, 200, true)));
    let (_, output) = replay_fixture(&records, selected.clone(), 7, &book(&[]), &rates).unwrap();
    for missing in [4, 8] {
        let incomplete: Vec<_> = records
            .iter()
            .filter(|record| record.envelope.commit_seq != missing)
            .cloned()
            .collect();
        let (bundle, signed, _) =
            pack(&incomplete, &selected, 7, &book(&[]), &rates, &output);
        let (bundle, pin) = with_time(&bundle, &time);
        assert_eq!(
            verify(&bundle, &signed, &pin).unwrap_err().predicate,
            "time_selection",
            "missing bracket at sequence {missing}"
        );
    }
}

#[test]
fn functional_instant_checks_later_ticks_only_through_the_original_frontier() {
    let (records, rates) = history();
    let selected = Selection::AsOf(58);
    let (_, output) = replay_fixture(&records, selected.clone(), 7, &book(&[]), &rates).unwrap();
    let closed = instant(150, 11, 7, (4, 100, false), Some((8, 200, true)));
    let original_open = instant(150, 7, 7, (4, 100, false), None);
    for later in [tick(10, 199, true), tick_source(10, 300, true, 1)] {
        let mut changed = records.clone();
        changed[9] = later;
        let (bundle, signed, _) = pack(&changed, &selected, 7, &book(&[]), &rates, &output);
        let (closed_bundle, pin) = with_time(&bundle, &closed);
        assert_eq!(
            verify(&closed_bundle, &signed, &pin).unwrap_err().predicate,
            "time_history"
        );
        let (open_bundle, pin) = with_time(&bundle, &original_open);
        let verified = verify(&open_bundle, &signed, &pin).unwrap();
        assert_eq!(verified.time_selection, Some(original_open.clone()));
        assert_eq!(verified.known_at, 7);
        assert_eq!(
            verified
                .functional_trial_balance
                .unwrap()
                .cells
                .iter()
                .map(|cell| cell.debits)
                .sum::<i128>(),
            5
        );
    }
}

#[test]
fn functional_instants_refuse_unproved_opening_date_even_with_resealed_amounts() {
    let (records, rates) = history();
    let time = instant(150, 11, 7, (4, 100, false), Some((8, 200, true)));
    let mut spec = Writer::default();
    spec.fixed(&book(&[])).u8(0).count(0).i32(0);
    for selected in [
        Selection::AsOf(58),
        Selection::Activity(vec!["P1".into(), "P2".into()]),
    ] {
        let (expected, output) =
            replay_fixture(&records, selected.clone(), 7, &spec.buf, &rates).unwrap();
        let (bundle, signed, pin) =
            pack(&records, &selected, 7, &spec.buf, &rates, &output);
        assert_eq!(
            verify(&bundle, &signed, &pin)
                .unwrap()
                .functional_trial_balance,
            Some(expected),
            "the existing recorded-sequence profile remains supported"
        );
        let (instant_bundle, pin) = with_time(&bundle, &time);
        assert_eq!(
            verify(&instant_bundle, &signed, &pin).unwrap_err().predicate,
            "time_genesis_policy"
        );
    }
}
