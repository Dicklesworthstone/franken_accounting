//! Exact multi-period amounts and independently reconstructed period witnesses.

use super::*;

fn base_pair(amount: i128, entity: &'static str) -> Vec<TestLeg> {
    pair(amount, amount)
        .into_iter()
        .map(|mut leg| {
            leg.unit = 0;
            leg.base = None;
            leg.entity = Some(entity);
            leg
        })
        .collect()
}

fn history() -> Vec<Record> {
    let mut records = schema();
    let mut periods = Writer::default();
    periods
        .fixed(b"fa:period-creation:v1")
        .bytes(b"cy")
        .i32(2026)
        .count(4);
    for (code, start, end, ordinal) in [
        ("P1", 0, 31, 1),
        ("P2", 31, 59, 2),
        ("P3", 59, 90, 3),
        ("P4", 90, 120, 4),
    ] {
        periods
            .bytes(code.as_bytes())
            .i32(2026)
            .u16(ordinal)
            .u8(0)
            .i32(start)
            .i32(end)
            .u8(0);
    }
    records[1] = schema_record(2, 13, &periods.buf);
    // Recorded order intentionally interleaves periods. P2 is a gap in the
    // activity selection; a late P1 posting must obey the recorded cutoff.
    for (seq, class, day, amount, entity) in [
        (3u64, 1, 10, 7, "A"),
        (4, 1, 70, 11, "A"),
        (5, 1, 15, 5, "A"),
        (6, 1, 40, 101, "B"),
        (7, 2, 75, 13, "B"),
        (8, 2, 20, 17, "A"),
    ] {
        records.push(entry(
            seq,
            class,
            day,
            &seq.to_le_bytes(),
            &base_pair(amount, entity),
            None,
            None,
            None,
        ));
    }
    records.push(entry(
        9,
        3,
        105,
        b"release-outside-selected-periods",
        &[],
        None,
        None,
        Some(&records[7]),
    ));
    records.push(entry(
        10,
        1,
        18,
        b"later-backdate",
        &base_pair(19, "B"),
        None,
        None,
        None,
    ));
    records
}

fn activity(codes: &[&str]) -> Selection {
    Selection::Activity(codes.iter().map(|code| (*code).into()).collect())
}

fn gross(cells: &[VerifiedFunctionalCell]) -> BTreeMap<(u128, &str), (i128, i128, u64)> {
    cells
        .iter()
        .map(|cell| {
            (
                (cell.account, cell.entity.as_deref().unwrap()),
                (cell.debits, cell.credits, cell.entry_count),
            )
        })
        .collect()
}

#[test]
fn activity_preserves_period_witnesses_entities_pending_and_recorded_history() {
    let records = history();
    let spec = book(&["A", "B"]);
    let selected = activity(&["P1", "P3"]);
    let (before, _) = replay_fixture(&records, selected.clone(), 8, &spec, &[]).unwrap();
    assert_eq!(before.periods, ["P1", "P3"]);
    assert_eq!(before.effective_through, None);
    assert!(before.activity);
    assert_eq!((before.entries, before.watermark), (3, Some(8)));
    assert_eq!(
        gross(&before.cells),
        BTreeMap::from([
            ((id("1000"), "A"), (23, 0, 3)),
            ((id("3000"), "A"), (0, 23, 3)),
        ])
    );
    assert_eq!(
        gross(&before.pending),
        BTreeMap::from([
            ((id("1000"), "A"), (17, 0, 1)),
            ((id("3000"), "A"), (0, 17, 1)),
            ((id("1000"), "B"), (13, 0, 1)),
            ((id("3000"), "B"), (0, 13, 1)),
        ])
    );
    let (released, _) = replay_fixture(&records, selected.clone(), 9, &spec, &[]).unwrap();
    assert_eq!(released.cells, before.cells);
    assert_eq!((released.entries, released.watermark), (3, Some(9)));
    assert_eq!(
        gross(&released.pending),
        BTreeMap::from([
            ((id("1000"), "B"), (13, 0, 1)),
            ((id("3000"), "B"), (0, 13, 1)),
        ])
    );
    assert_ne!(released.fold_digest, before.fold_digest);
    let (later, _) = replay_fixture(&records, selected.clone(), 10, &spec, &[]).unwrap();
    assert_eq!((later.entries, later.watermark), (4, Some(10)));
    assert_eq!(
        gross(&later.cells),
        BTreeMap::from([
            ((id("1000"), "A"), (23, 0, 3)),
            ((id("3000"), "A"), (0, 23, 3)),
            ((id("1000"), "B"), (19, 0, 1)),
            ((id("3000"), "B"), (0, 19, 1)),
        ])
    );
    let mut commitment = Writer::default();
    commitment.u32(0).count(2);
    for code in ["P1", "P3"] {
        let (period, _) = replay_fixture(&records, activity(&[code]), 9, &spec, &[]).unwrap();
        commitment.bytes(code.as_bytes()).fixed(&period.fold_digest);
    }
    assert_eq!(
        released.fold_digest,
        hash_parts(
            b"fa:functional-trial-balance-activity:v1",
            &[&commitment.buf]
        )
    );
    let (with_empty, _) =
        replay_fixture(&records, activity(&["P1", "P3", "P4"]), 9, &spec, &[]).unwrap();
    assert_eq!(with_empty.cells, released.cells);
    assert_eq!(with_empty.pending, released.pending);
    assert_eq!((with_empty.entries, with_empty.watermark), (3, Some(9)));
    assert_ne!(with_empty.fold_digest, released.fold_digest);
}

#[test]
fn stock_uses_latest_selected_end_and_includes_activity_in_unselected_periods() {
    let records = history();
    let spec = book(&["A", "B"]);
    let (multi, _) = replay_fixture(
        &records,
        Selection::Periods(vec!["P1".into(), "P3".into()]),
        9,
        &spec,
        &[],
    )
    .unwrap();
    let (single, _) = replay_fixture(
        &records,
        Selection::Periods(vec!["P3".into()]),
        9,
        &spec,
        &[],
    )
    .unwrap();
    assert_eq!(multi.cells, single.cells);
    assert_eq!(multi.pending, single.pending);
    assert_eq!(multi.fold_digest, single.fold_digest);
    assert_eq!(multi.effective_through, Some(89));
    assert_eq!((multi.entries, multi.watermark), (4, Some(9)));
    assert_eq!(gross(&multi.cells)[&(id("1000"), "B")], (101, 0, 1));
    for selection in [activity(&[]), Selection::Periods(Vec::new())] {
        assert_eq!(
            replay_fixture(&records, selection, 9, &spec, &[])
                .unwrap_err()
                .predicate,
            "report_selector"
        );
    }
    for selection in [
        activity(&["P1", "missing"]),
        Selection::Periods(vec!["P1".into(), "missing".into()]),
    ] {
        assert_eq!(
            replay_fixture(&records, selection, 9, &spec, &[])
                .unwrap_err()
                .predicate,
            "period_metadata"
        );
    }
}

#[test]
fn complete_multi_period_bundle_rejects_changed_scope_and_resealed_amounts() {
    let records = history();
    let spec = book(&["A", "B"]);
    let selected = activity(&["P1", "P3"]);
    let (expected, output) = replay_fixture(&records, selected.clone(), 9, &spec, &[]).unwrap();
    let (bundle, signed, pin) = pack(&records, &selected, 9, &spec, &[], &output);
    let verify = |bytes: &[u8], pin: &[u8; 32]| {
        verify_report_with_inputs(bytes, &[], None, None, Some(pin), None, |_, _| {
            Ok(signed.clone())
        })
    };
    assert_eq!(
        verify(&bundle, &pin).unwrap().functional_trial_balance,
        Some(expected.clone())
    );
    let (changed, _, pin) = pack(
        &records,
        &activity(&["P1", "P2", "P3"]),
        9,
        &spec,
        &[],
        &output,
    );
    assert_eq!(
        verify(&changed, &pin).unwrap_err().predicate,
        "report_recomputation"
    );
    let mut changed = expected;
    changed.pending[0].debits += 1;
    let forged_output = super::super::output(&changed, &selected, 9).unwrap();
    let (changed, _, pin) = pack(&records, &selected, 9, &spec, &[], &forged_output);
    assert_eq!(
        verify(&changed, &pin).unwrap_err().predicate,
        "report_recomputation"
    );
}

#[test]
fn individually_valid_periods_cannot_overflow_the_combined_cell() {
    let mut records = schema();
    for (seq, day) in [(3u64, 10), (4, 40)] {
        records.push(entry(
            seq,
            1,
            day,
            &seq.to_le_bytes(),
            &base_pair(i128::MAX / 2 + 1, "A"),
            None,
            None,
            None,
        ));
    }
    for code in ["P1", "P2"] {
        replay_fixture(&records, activity(&[code]), 4, &book(&["A"]), &[]).unwrap();
    }
    assert_eq!(
        replay_fixture(&records, activity(&["P1", "P2"]), 4, &book(&["A"]), &[])
            .unwrap_err()
            .predicate,
        "functional_arithmetic"
    );
}
