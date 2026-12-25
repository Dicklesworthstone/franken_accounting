//! Allocated-carrying settlement vectors, with independently encoded source
//! chains and hand-calculated historical, total and valuation relief.
use super::super::super::settlement::{Application, AppliedLeg, application_entry, leg, swapped};
use super::*;

/// The valuation release of a settlement that also realized a difference:
/// its six settlement legs come first.
const RELEASE_LEG: usize = 6;

#[derive(Clone)]
struct Component {
    legs: Vec<AppliedLeg>,
    source_digest: [u8; 32],
    historical: i128,
    total: i128,
    route_entry: u128,
    route_digest: [u8; 32],
}

#[derive(Clone)]
struct Payment {
    record: Record,
    legs: Vec<AppliedLeg>,
    basis: Vec<u8>,
}

fn allocated_registries() -> Vec<(String, Vec<u8>)> {
    let mut docs = item_registries();
    docs[4].1 = registry::allocated_law_fixture(&docs[4].1);
    docs
}

fn allocated_definitions() -> registry::FunctionalRegistry {
    let docs = allocated_registries();
    let inputs: Vec<_> = docs
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    let result = registry::verify_functional(&inputs, &closure(&docs)).unwrap();
    assert!(result.item_revaluation && result.allocated_carrying);
    result
}

fn replay_allocated(
    records: &[Record],
    rates: &[RateFixture],
) -> Result<(VerifiedFunctionalTrialBalance, Vec<u8>), ReportError> {
    replay_registry_fixture(
        records,
        Selection::AsOf(58),
        records.last().unwrap().envelope.commit_seq,
        &book(&[]),
        rates,
        &[],
        &allocated_definitions(),
    )
}

fn allocated_history(
    native: i128,
    historical: i128,
    target: i128,
    spot: (u128, u128),
    closing: (u128, u128),
    debit: bool,
) -> (Vec<Record>, Vec<RateFixture>, Record, Record) {
    let spot = rate_fixture(spot.0, spot.1, 1, 10);
    let close = close_rate(closing.0, closing.1);
    let mut records = settlement_declarations();
    records.push(intake(&spot, 5));
    let mut legs = pair(native, historical);
    if !debit {
        for leg in &mut legs {
            leg.debit = !leg.debit;
        }
    }
    let source = entry(
        6,
        1,
        10,
        b"allocated-original",
        &legs,
        Some((1, &spot, None)),
        None,
        None,
    );
    records.push(source.clone());
    records.push(intake(&close, 7));
    let item = Item {
        source: source.clone(),
        native,
        historical,
        prior: 0,
        target,
    };
    let allocation = item_adjustment(
        8,
        7,
        b"allocated-close",
        debit,
        &records[3],
        &close,
        &[(&source, 0)],
        &[item],
    );
    records.push(allocation.clone());
    (records, vec![spot, close], source, allocation)
}

fn carrying_digest(source: &Record, ordinal: u16, effects: &[&Record]) -> [u8; 32] {
    let (identity, digest) = handle(source);
    let mut w = Writer::default();
    w.u128(identity).fixed(&digest).u16(ordinal);
    for effect in effects {
        w.u64(effect.envelope.commit_seq)
            .u128(handle(effect).0)
            .fixed(&effect.envelope.record_digest);
    }
    hash_parts(b"fa:allocated-carrying-source:v1", &[&w.buf])
}

#[allow(clippy::too_many_arguments)]
fn component(
    source: &Record,
    debit: bool,
    native: i128,
    historical: i128,
    total: i128,
    cash: i128,
    route: &Record,
    effects: &[&Record],
) -> Component {
    let applying = !debit;
    let mut legs = vec![
        leg("1000", applying, 1, native, historical),
        leg("1900", !applying, 1, native, historical),
        leg("1010", !applying, 0, cash, cash),
        leg("1900", applying, 0, cash, cash),
    ];
    let realized = cash - historical;
    if realized != 0 {
        let side = if realized > 0 { applying } else { !applying };
        legs.push(leg("7000", side, 0, realized.abs(), realized.abs()));
        legs.push(leg("1900", !side, 0, realized.abs(), realized.abs()));
    }
    let valuation = total - historical;
    if valuation != 0 {
        let side = if valuation > 0 { applying } else { !applying };
        legs.push(leg("1290", side, 0, valuation.abs(), valuation.abs()));
        legs.push(leg("4700", !side, 0, valuation.abs(), valuation.abs()));
    }
    let (identity, digest) = handle(source);
    legs[0].applications.push(Application {
        identity,
        digest,
        ordinal: 0,
        unit: 1,
        amount: native,
    });
    Component {
        legs,
        source_digest: carrying_digest(source, 0, effects),
        historical,
        total,
        route_entry: handle(route).0,
        route_digest: framed_hash(b"fa:fx-revaluation-routes:v1", &[&BOOK, &route_body()]),
    }
}

#[allow(clippy::too_many_arguments)]
fn with_release(
    seq: u64,
    class: u16,
    day: i32,
    key: &[u8],
    legs: &[AppliedLeg],
    rate: &RateFixture,
    basis: &[u8],
    reverses: Option<&Record>,
) -> Record {
    let original = application_entry(seq, class, day, key, legs, (10, rate, None), reverses);
    let mut raw = original.bytes[..original.len].to_vec();
    raw[2..4].copy_from_slice(&4u16.to_le_bytes());
    let mut w = Writer::default();
    w.fixed(&raw).count(1).u16(37).bytes(basis);
    finish(w, seq)
}

fn payment(
    seq: u64,
    day: i32,
    key: &[u8],
    rate: &RateFixture,
    components: &[Component],
) -> Payment {
    let mut basis = Writer::default();
    basis
        .fixed(b"FA-FX-RELIEF\0")
        .u16(1)
        .count(components.len());
    let mut legs = Vec::new();
    for component in components {
        basis.u16(legs.len() as u16).fixed(&component.source_digest);
        for value in [
            component.historical,
            component.total,
            component.total - component.historical,
        ] {
            basis.u32(0).i128(value);
        }
        basis
            .u128(component.route_entry)
            .fixed(&component.route_digest)
            .u128(id("1290"))
            .u128(id("4700"));
        legs.extend(component.legs.iter().cloned());
    }
    let record = with_release(seq, 1, day, key, &legs, rate, &basis.buf, None);
    Payment {
        record,
        legs,
        basis: basis.buf,
    }
}

fn undo(seq: u64, key: &[u8], target: &Payment, rate: &RateFixture) -> Payment {
    let legs = swapped(&target.legs);
    Payment {
        record: with_release(
            seq,
            4,
            30,
            key,
            &legs,
            rate,
            &target.basis,
            Some(&target.record),
        ),
        legs,
        basis: target.basis.clone(),
    }
}

fn mutate_release(record: &Record, change: impl FnOnce(&mut Vec<u8>)) -> Record {
    let info = metadata::entry_info(&record.bytes[..record.len], &record.envelope).unwrap();
    let raw = info.fx_settlement_basis.unwrap();
    let mut changed = raw.to_vec();
    change(&mut changed);
    let mut w = Writer::default();
    w.fixed(&record.bytes[..record.len - raw.len() - 4])
        .bytes(&changed);
    finish(w, record.envelope.commit_seq)
}

#[allow(clippy::too_many_arguments)]
fn with_release_and_terms(
    seq: u64,
    class: u16,
    key: &[u8],
    legs: &[AppliedLeg],
    rate: &RateFixture,
    basis: &[u8],
    terms: &[u8],
    reverses: Option<&Record>,
) -> Record {
    let original = application_entry(seq, class, 30, key, legs, (10, rate, None), reverses);
    let mut raw = original.bytes[..original.len].to_vec();
    raw[2..4].copy_from_slice(&10u16.to_le_bytes());
    let mut w = Writer::default();
    w.fixed(&raw)
        .count(2)
        .u16(37)
        .bytes(basis)
        .u16(42)
        .bytes(terms);
    finish(w, seq)
}

#[test]
fn explicit_fx_terms_preserve_allocated_source_relief_and_exact_undo() {
    for debit in [true, false] {
        for (total, closing) in [(15, (3, 2)), (5, (1, 2))] {
            let (mut records, mut rates, source, allocation) =
                allocated_history(10, 10, total, (1, 1), closing, debit);
            // Keep every source/route account definition identical, and add
            // one separate base-currency expense for the declared charge.
            let mut chart = Writer::default();
            chart.count(8);
            for (code, kind, unit) in [
                ("1000", 1, 1i64),
                ("1010", 1, 0),
                ("1290", 1, 0),
                ("1900", 1, -1),
                ("3000", 3, 1),
                ("4700", 4, 0),
                ("7000", 4, 0),
                ("8000", 5, 0),
            ] {
                chart
                    .bytes(code.as_bytes())
                    .bytes(code.as_bytes())
                    .u8(kind)
                    .u8(u8::from(matches!(kind, 2..=4)))
                    .u8(1)
                    .fixed(&unit.to_le_bytes())
                    .u8(0);
            }
            records[0] = schema_record(1, 1, &chart.buf);
            let quote = rate_fixture(2, 1, 4, 30);
            records.push(intake(&quote, 9));
            let mut member = component(
                &source,
                debit,
                10,
                10,
                total,
                20,
                &records[3],
                &[&allocation],
            );
            let cash = if debit { 19 } else { 21 };
            let applying = !debit;
            let mut legs = vec![member.legs[0].clone(), member.legs[1].clone()];
            legs.extend([
                leg("1010", !applying, 0, cash, cash),
                leg("1900", applying, 0, cash, cash),
                leg("7000", applying, 0, 10, 10),
                leg("1900", !applying, 0, 10, 10),
                leg("8000", true, 0, 1, 1),
                leg("1900", false, 0, 1, 1),
            ]);
            // The valuation release stays the tail of the component.
            legs.extend_from_slice(&member.legs[RELEASE_LEG..]);
            member.legs = legs;
            let paid = payment(10, 30, b"allocated-net-cash", &quote, &[member]);
            let mut terms = Writer::default();
            terms
                .fixed(b"FA-FX-TERMS\0")
                .u16(2)
                .count(1)
                .u16(0)
                .count(1)
                .u16(6)
                .u8(4);
            let honest = with_release_and_terms(
                10,
                1,
                b"allocated-net-cash",
                &paid.legs,
                &quote,
                &paid.basis,
                &terms.buf,
                None,
            );
            records.push(honest.clone());
            rates.push(quote.clone());
            let mut docs = allocated_registries();
            docs[4].1 = registry::settlement_terms_fixture(&docs[4].1);
            let inputs: Vec<_> = docs
                .iter()
                .map(|(name, body)| (name.as_str(), body.as_slice()))
                .collect();
            let definitions = registry::verify_functional(&inputs, &closure(&docs)).unwrap();
            let replay = |records: &[Record]| {
                replay_registry_fixture(
                    records,
                    Selection::AsOf(58),
                    records.last().unwrap().envelope.commit_seq,
                    &book(&[]),
                    &rates,
                    &[],
                    &definitions,
                )
            };
            let (report, _) = replay(&records).unwrap();
            assert_eq!(net(&report, "1000"), 0);
            assert_eq!(net(&report, "1290"), 0);
            assert_eq!(net(&report, "4700"), 0);
            assert_eq!(net(&report, "1010"), if debit { cash } else { -cash });
            assert_eq!(net(&report, "7000"), if debit { -10 } else { 10 });
            assert_eq!(net(&report, "8000"), 1);

            let mut forged = paid.basis.clone();
            forged[21] ^= 1; // authenticated carrying source, not a display field
            *records.last_mut().unwrap() = with_release_and_terms(
                10,
                1,
                b"allocated-net-cash",
                &paid.legs,
                &quote,
                &forged,
                &terms.buf,
                None,
            );
            assert_eq!(
                replay(&records).unwrap_err().predicate,
                "functional_carrying"
            );
            *records.last_mut().unwrap() = honest.clone();
            records.push(with_release_and_terms(
                11,
                4,
                b"undo-allocated-net",
                &swapped(&paid.legs),
                &quote,
                &paid.basis,
                &terms.buf,
                Some(&honest),
            ));
            let (restored, _) = replay(&records).unwrap();
            let sign = if debit { 1 } else { -1 };
            assert_eq!(net(&restored, "1000"), sign * 10);
            assert_eq!(net(&restored, "1290"), sign * (total - 10));
            assert_eq!(net(&restored, "1010"), 0);
            assert_eq!(net(&restored, "8000"), 0);
        }
    }
}

#[test]
fn allocated_settlement_relieves_positive_and_negative_carrying_and_takes_the_final_remainder() {
    for (target, close, first_total) in [(15, (3, 2), 4), (5, (1, 2), 2)] {
        for debit in [true, false] {
            let (mut records, mut rates, source, allocation) =
                allocated_history(10, 10, target, (1, 1), close, debit);
            let quote = rate_fixture(2, 1, 4, 30);
            records.push(intake(&quote, 9));
            let first_native = if target == 15 { 3 } else { 5 };
            let first = payment(
                10,
                30,
                b"allocated-partial",
                &quote,
                &[component(
                    &source,
                    debit,
                    first_native,
                    first_native,
                    first_total,
                    first_native * 2,
                    &records[3],
                    &[&allocation],
                )],
            );
            records.push(first.record.clone());
            rates.push(quote.clone());
            let (partial, _) = replay_allocated(&records, &rates).unwrap();
            let sign = if debit { 1 } else { -1 };
            assert_eq!(net(&partial, "1000"), sign * (10 - first_native));
            assert_eq!(
                net(&partial, "1290"),
                sign * (target - 10 - first_total + first_native)
            );
            let remaining = 10 - first_native;
            let final_payment = payment(
                11,
                30,
                b"allocated-final",
                &quote,
                &[component(
                    &source,
                    debit,
                    remaining,
                    remaining,
                    target - first_total,
                    remaining * 2,
                    &records[3],
                    &[&allocation, &first.record],
                )],
            );
            records.push(final_payment.record.clone());
            let (closed, _) = replay_allocated(&records, &rates).unwrap();
            assert_eq!(net(&closed, "1000"), 0);
            assert_eq!(net(&closed, "1290"), 0);
            assert_eq!(net(&closed, "4700"), 0);
            assert_eq!(net(&closed, "1010"), sign * 20);
            assert_eq!(net(&closed, "7000"), -sign * 10);
            let reversed = undo(12, b"undo-final", &final_payment, &quote);
            records.push(reversed.record.clone());
            let (restored, _) = replay_allocated(&records, &rates).unwrap();
            assert_eq!(net(&restored, "1000"), sign * remaining);
            assert_eq!(
                net(&restored, "1290"),
                sign * (target - first_total - remaining)
            );
            let reinstated = undo(13, b"reinstate-final", &reversed, &quote);
            records.push(reinstated.record.clone());
            let (reapplied, _) = replay_allocated(&records, &rates).unwrap();
            for code in ["1000", "1290", "4700", "1010", "1900", "7000", "3000"] {
                assert_eq!(net(&reapplied, code), net(&closed, code));
            }
            let reversed_again = undo(14, b"undo-reinstated-final", &reinstated, &quote);
            records.push(reversed_again.record.clone());
            let (restored_again, _) = replay_allocated(&records, &rates).unwrap();
            for code in ["1000", "1290", "4700", "1010", "1900", "7000", "3000"] {
                assert_eq!(net(&restored_again, code), net(&restored, code));
            }
            records.push(undo(15, b"reinstate-final-again", &reversed_again, &quote).record);
            let (closed_again, _) = replay_allocated(&records, &rates).unwrap();
            for code in ["1000", "1290", "4700", "1010", "1900", "7000", "3000"] {
                assert_eq!(net(&closed_again, code), net(&closed, code));
            }
        }
    }
}

#[test]
fn allocated_settlement_then_revaluation_uses_each_remaining_carrying_component() {
    let (mut records, mut rates, source, allocation) =
        allocated_history(10, 10, 15, (1, 1), (3, 2), true);
    let quote = rate_fixture(2, 1, 4, 30);
    records.push(intake(&quote, 9));
    let partial = payment(
        10,
        30,
        b"partial-before-reclose",
        &quote,
        &[component(
            &source,
            true,
            4,
            4,
            6,
            8,
            &records[3],
            &[&allocation],
        )],
    );
    records.push(partial.record.clone());
    let next_rate = close_rate(2, 1);
    records.push(intake(&next_rate, 11));
    let item = Item {
        source: source.clone(),
        native: 6,
        historical: 6,
        prior: 3,
        target: 12,
    };
    let reclose = item_adjustment(
        12,
        11,
        b"reclose-after-release",
        true,
        &records[3],
        &next_rate,
        &[
            (&source, 0),
            (&allocation, 0),
            (&partial.record, 0),
            (&partial.record, RELEASE_LEG),
        ],
        &[item],
    );
    records.push(reclose.clone());
    rates.extend([quote.clone(), next_rate.clone()]);
    let (report, _) = replay_allocated(&records, &rates).unwrap();
    assert_eq!(net(&report, "1000"), 6);
    assert_eq!(net(&report, "1290"), 6);
    assert_eq!(net(&report, "4700"), -6);
    records.push(with_release(
        13,
        4,
        29,
        b"backdated-undo-after-reclose",
        &swapped(&partial.legs),
        &quote,
        &partial.basis,
        Some(&partial.record),
    ));
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "an exact allocated-payment undo cannot predate the item's latest closing"
    );
    records.pop();
    let restored = undo(13, b"undo-after-reclose", &partial, &quote);
    records.push(restored.record.clone());
    let (after_undo, _) = replay_allocated(&records, &rates).unwrap();
    assert_eq!(net(&after_undo, "1000"), 10);
    assert_eq!(
        net(&after_undo, "1290"),
        8,
        "undo restores the recorded +2 release, not a current proportion"
    );
    let reclosed = item_adjustment(
        14,
        13,
        b"reclose-after-exact-undo",
        true,
        &records[3],
        &next_rate,
        &[
            (&source, 0),
            (&allocation, 0),
            (&partial.record, 0),
            (&partial.record, RELEASE_LEG),
            (&reclose, 0),
            (&restored.record, 0),
            (&restored.record, RELEASE_LEG),
        ],
        &[Item {
            source: source.clone(),
            native: 10,
            historical: 10,
            prior: 8,
            target: 20,
        }],
    );
    records.push(reclosed.clone());
    let (after_reclose, _) = replay_allocated(&records, &rates).unwrap();
    assert_eq!(
        net(&after_reclose, "1290"),
        10,
        "only +2 is required after the undo"
    );
    let final_payment = payment(
        15,
        30,
        b"final-after-reclose",
        &quote,
        &[component(
            &source,
            true,
            10,
            10,
            20,
            20,
            &records[3],
            &[
                &allocation,
                &partial.record,
                &reclose,
                &restored.record,
                &reclosed,
            ],
        )],
    );
    records.push(final_payment.record);
    let (closed, _) = replay_allocated(&records, &rates).unwrap();
    assert_eq!(net(&closed, "1000"), 0);
    assert_eq!(net(&closed, "1290"), 0);
    assert_eq!(net(&closed, "4700"), 0);
}

#[test]
fn allocated_reapplication_uses_recorded_signed_relief_after_a_later_revaluation() {
    for (target, closing, total) in [(15, (3, 2), 6), (5, (1, 2), 2)] {
        for debit in [true, false] {
            let (mut records, mut rates, source, allocation) =
                allocated_history(10, 10, target, (1, 1), closing, debit);
            let quote = rate_fixture(2, 1, 4, 30);
            records.push(intake(&quote, 9));
            let partial = payment(
                10,
                30,
                b"reapplication-original",
                &quote,
                &[component(
                    &source,
                    debit,
                    4,
                    4,
                    total,
                    8,
                    &records[3],
                    &[&allocation],
                )],
            );
            records.push(partial.record.clone());
            let restored = undo(11, b"reapplication-undo", &partial, &quote);
            records.push(restored.record.clone());
            let later = close_rate(2, 1);
            records.push(intake(&later, 12));
            let reclosed = item_adjustment(
                13,
                12,
                b"revalue-before-reapplication",
                debit,
                &records[3],
                &later,
                &[
                    (&source, 0),
                    (&allocation, 0),
                    (&partial.record, 0),
                    (&partial.record, RELEASE_LEG),
                    (&restored.record, 0),
                    (&restored.record, RELEASE_LEG),
                ],
                &[Item {
                    source: source.clone(),
                    native: 10,
                    historical: 10,
                    prior: target - 10,
                    target: 20,
                }],
            );
            records.push(reclosed.clone());
            rates.extend([quote.clone(), later]);
            let (before, _) = replay_allocated(&records, &rates).unwrap();
            let sign = if debit { 1 } else { -1 };
            assert_eq!(net(&before, "1000"), sign * 10);
            assert_eq!(net(&before, "1290"), sign * 10);

            records.push(with_release(
                14,
                4,
                29,
                b"backdated-reapplication",
                &swapped(&restored.legs),
                &quote,
                &restored.basis,
                Some(&restored.record),
            ));
            assert!(
                replay_allocated(&records, &rates).is_err(),
                "reapplication cannot predate the latest allocation"
            );
            records.pop();
            let reinstated = undo(14, b"reapplication-after-revalue", &restored, &quote);
            let sibling = entry(
                14,
                1,
                10,
                b"reapplication-sibling",
                &pair(1, 1),
                Some((1, &rates[0], None)),
                None,
                None,
            );
            records.push(sibling);
            replay_allocated(&records, &rates).unwrap();
            records.push(reinstated.record.clone());
            assert!(
                replay_allocated(&records, &rates).is_err(),
                "allocated reversal chains require a standalone publication"
            );
            records.pop();
            records.pop();
            records.push(reinstated.record.clone());
            let (after, _) = replay_allocated(&records, &rates).unwrap();
            assert_eq!(net(&after, "1000"), sign * 6);
            assert_eq!(
                net(&after, "1290"),
                sign * (14 - total),
                "reapplication must reuse the original signed valuation release"
            );
            assert_eq!(net(&after, "1010"), sign * 8);
            *records.last_mut().unwrap() = mutate_release(&reinstated.record, |raw| raw[21] ^= 1);
            assert!(
                replay_allocated(&records, &rates).is_err(),
                "reapplication cannot replace its inherited source proof"
            );
            *records.last_mut().unwrap() = reinstated.record.clone();
            let final_payment = payment(
                15,
                30,
                b"final-after-reapplication",
                &quote,
                &[component(
                    &source,
                    debit,
                    6,
                    6,
                    20 - total,
                    12,
                    &records[3],
                    &[
                        &allocation,
                        &partial.record,
                        &restored.record,
                        &reclosed,
                        &reinstated.record,
                    ],
                )],
            );
            records.push(final_payment.record);
            let (closed, _) = replay_allocated(&records, &rates).unwrap();
            assert_eq!(net(&closed, "1000"), 0);
            assert_eq!(net(&closed, "1290"), 0);
            assert_eq!(net(&closed, "4700"), 0);
            assert_eq!(net(&closed, "1010"), sign * 20);
        }
    }
}

#[test]
fn allocated_reapplication_checks_current_capacity_after_another_payment() {
    let (mut records, mut rates, source, allocation) =
        allocated_history(10, 10, 15, (1, 1), (3, 2), true);
    let quote = rate_fixture(2, 1, 4, 30);
    records.push(intake(&quote, 9));
    let partial = payment(
        10,
        30,
        b"capacity-original",
        &quote,
        &[component(
            &source,
            true,
            4,
            4,
            6,
            8,
            &records[3],
            &[&allocation],
        )],
    );
    records.push(partial.record.clone());
    let restored = undo(11, b"capacity-undo", &partial, &quote);
    records.push(restored.record.clone());
    rates.push(quote.clone());
    let prefix = records.len();
    for (native, total, accepted) in [(6, 9, true), (7, 10, false)] {
        records.truncate(prefix);
        let competing = payment(
            12,
            30,
            b"capacity-competing-payment",
            &quote,
            &[component(
                &source,
                true,
                native,
                native,
                total,
                native * 2,
                &records[3],
                &[&allocation, &partial.record, &restored.record],
            )],
        );
        records.push(competing.record);
        replay_allocated(&records, &rates).unwrap();
        records.push(undo(13, b"capacity-reapplication", &restored, &quote).record);
        let result = replay_allocated(&records, &rates);
        if accepted {
            let (closed, _) = result.unwrap();
            assert_eq!(net(&closed, "1000"), 0);
            assert_eq!(net(&closed, "1290"), 0);
            assert_eq!(net(&closed, "4700"), 0);
        } else {
            assert!(
                result.is_err(),
                "recorded relief cannot spend capacity used by another payment"
            );
        }
    }
}

#[test]
fn allocated_reapplication_cannot_strand_offsetting_components_or_exceed_historical_capacity() {
    for (historical, target, spot, closing, relief) in
        [(1, 0, (1, 2), (1, 8), 0), (3, 1, (3, 2), (1, 2), 2)]
    {
        let (mut records, mut rates, source, allocation) =
            allocated_history(2, historical, target, spot, closing, true);
        let quote = rate_fixture(1, 1, 4, 30);
        records.push(intake(&quote, 9));
        let partial = payment(
            10,
            30,
            b"component-capacity-original",
            &quote,
            &[component(
                &source,
                true,
                1,
                relief,
                0,
                1,
                &records[3],
                &[&allocation],
            )],
        );
        records.push(partial.record.clone());
        let restored = undo(11, b"component-capacity-undo", &partial, &quote);
        records.push(restored.record.clone());
        let competing = payment(
            12,
            30,
            b"component-capacity-competing",
            &quote,
            &[component(
                &source,
                true,
                1,
                relief,
                0,
                1,
                &records[3],
                &[&allocation, &partial.record, &restored.record],
            )],
        );
        records.push(competing.record);
        rates.push(quote.clone());
        let (before, _) = replay_allocated(&records, &rates).unwrap();
        assert_eq!(net(&before, "1000"), 1);
        assert_eq!(net(&before, "1290"), if target == 0 { -1 } else { 0 });
        records.push(undo(13, b"component-capacity-reapplication", &restored, &quote).record);
        assert_eq!(
            replay_allocated(&records, &rates).unwrap_err().predicate,
            "functional_carrying",
            "native capacity and a nonnegative total cannot hide stranded or negative components"
        );
    }
}

#[test]
fn allocated_settlement_preserves_zero_relief_and_restores_it_without_repricing() {
    let (mut records, mut rates, source, allocation) =
        allocated_history(100, 1, 2, (1, 100), (1, 50), true);
    let quote = rate_fixture(1, 1, 4, 30);
    records.push(intake(&quote, 9));
    let zero = payment(
        10,
        30,
        b"zero-relief",
        &quote,
        &[component(
            &source,
            true,
            1,
            0,
            0,
            1,
            &records[3],
            &[&allocation],
        )],
    );
    assert_eq!(
        zero.legs.len(),
        6,
        "all of the cash is gain, and zero valuation relief has no legs"
    );
    records.push(zero.record.clone());
    rates.push(quote.clone());
    let (partial, _) = replay_allocated(&records, &rates).unwrap();
    assert_eq!(net(&partial, "1000"), 1);
    assert_eq!(net(&partial, "1290"), 1);
    let reversed = undo(11, b"undo-zero-relief", &zero, &quote);
    records.push(reversed.record.clone());
    let (restored, _) = replay_allocated(&records, &rates).unwrap();
    assert_eq!(net(&restored, "1000"), 1);
    assert_eq!(net(&restored, "1290"), 1);
    assert_eq!(net(&restored, "1010"), 0);
    let reinstated = undo(12, b"reinstate-zero-relief", &reversed, &quote);
    records.push(reinstated.record.clone());
    let (reapplied, _) = replay_allocated(&records, &rates).unwrap();
    for code in ["1000", "1290", "4700", "1010", "1900", "7000", "3000"] {
        assert_eq!(net(&reapplied, code), net(&partial, code));
    }
    records.push(undo(13, b"undo-reinstated-zero", &reinstated, &quote).record);
    let (restored_again, _) = replay_allocated(&records, &rates).unwrap();
    for code in ["1000", "1290", "4700", "1010", "1900", "7000", "3000"] {
        assert_eq!(net(&restored_again, code), net(&restored, code));
    }
}

#[test]
fn allocated_settlement_authenticates_balanced_relief_quote_route_and_tail_claims() {
    let (mut records, mut rates, source, allocation) =
        allocated_history(10, 10, 15, (1, 1), (3, 2), true);
    let quote = rate_fixture(2, 1, 4, 30);
    records.push(intake(&quote, 9));
    let honest = payment(
        10,
        30,
        b"honest-release",
        &quote,
        &[component(
            &source,
            true,
            4,
            4,
            6,
            8,
            &records[3],
            &[&allocation],
        )],
    );
    records.push(honest.record.clone());
    rates.push(quote.clone());
    replay_allocated(&records, &rates).unwrap();
    let index = records.len() - 1;
    // Every malformed case is resealed, so rejection is accounting evidence,
    // canonical shape or source authentication, never a stale entry digest.
    for offset in [13, 19, 21, 53, 57, 73, 77, 93, 97, 113, 129, 161, 177] {
        records[index] = mutate_release(&honest.record, |raw| raw[offset] ^= 1);
        assert!(
            replay_allocated(&records, &rates).is_err(),
            "release byte {offset}"
        );
    }
    records[index] = mutate_release(&honest.record, |raw| raw.resize(64 * 1024 + 1, 0));
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "oversized release frame"
    );
    for (historical, total, cash) in [(5, 6, 8), (4, 5, 8), (4, 6, 9)] {
        records[index] = payment(
            10,
            30,
            b"balanced-false-relief",
            &quote,
            &[component(
                &source,
                true,
                4,
                historical,
                total,
                cash,
                &records[3],
                &[&allocation],
            )],
        )
        .record;
        assert!(
            replay_allocated(&records, &rates).is_err(),
            "false relief {historical}/{total}/{cash}"
        );
    }
    let mut wrong = component(&source, true, 4, 4, 6, 8, &records[3], &[&allocation]);
    let tail = wrong.legs.len() - 2;
    wrong.legs[tail].leg.code = "1010";
    records[index] = payment(10, 30, b"rerouted-release", &quote, &[wrong]).record;
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "valuation cannot be released to cash"
    );
    let mut wrong = component(&source, true, 4, 4, 6, 8, &records[3], &[&allocation]);
    let last = wrong.legs.len() - 1;
    wrong.legs.swap(last - 1, last);
    records[index] = payment(10, 30, b"unordered-tail", &quote, &[wrong]).record;
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "the retained tail order is intrinsic"
    );
    let mut wrong = component(&source, true, 4, 4, 6, 8, &records[3], &[&allocation]);
    wrong
        .legs
        .extend([leg("1010", true, 0, 1, 1), leg("7000", false, 0, 1, 1)]);
    records[index] = payment(10, 30, b"extra-effects", &quote, &[wrong]).record;
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "balanced unrelated legs are not a settlement"
    );
    let mut no_basis = Writer::default();
    no_basis
        .fixed(&honest.record.bytes[..honest.record.len - honest.basis.len() - 10])
        .count(0);
    records[index] = finish(no_basis, 10);
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "law 10 requires its retained release basis"
    );
    let mut stale = component(&source, true, 4, 4, 6, 8, &records[3], &[]);
    records[index] = payment(10, 30, b"omitted-allocation", &quote, &[stale.clone()]).record;
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "source chain must include its allocation"
    );
    stale.source_digest = honest.basis[21..53].try_into().unwrap();
    records[index] = payment(10, 29, b"retroactive-release", &quote, &[stale]).record;
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "a settlement cannot predate the allocation"
    );
}

#[test]
fn allocated_settlement_undo_retains_exact_provenance_and_uses_no_new_rate() {
    let (mut records, mut rates, source, allocation) =
        allocated_history(10, 10, 15, (1, 1), (3, 2), true);
    let quote = rate_fixture(2, 1, 4, 30);
    records.push(intake(&quote, 9));
    let partial = payment(
        10,
        30,
        b"release",
        &quote,
        &[component(
            &source,
            true,
            4,
            4,
            6,
            8,
            &records[3],
            &[&allocation],
        )],
    );
    records.push(partial.record.clone());
    let reverse = undo(11, b"undo-release", &partial, &quote);
    records.push(reverse.record.clone());
    rates.push(quote.clone());
    let (report, _) = replay_allocated(&records, &rates).unwrap();
    assert_eq!(net(&report, "1000"), 10);
    assert_eq!(net(&report, "1290"), 5);
    *records.last_mut().unwrap() = mutate_release(&reverse.record, |raw| raw[21] ^= 1);
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "an undo cannot replace the original source proof"
    );
    *records.last_mut().unwrap() = reverse.record;
    let fresh = rate_fixture(3, 1, 4, 30);
    records.insert(records.len() - 1, intake(&fresh, 10));
    let changed = with_release(
        11,
        4,
        30,
        b"repriced-undo",
        &swapped(&partial.legs),
        &fresh,
        &partial.basis,
        Some(&partial.record),
    );
    *records.last_mut().unwrap() = changed;
    rates.push(fresh);
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "a current quote cannot reprice a recorded undo"
    );
}

#[test]
fn allocated_settlement_bundle_replays_complete_carrying_and_rejects_false_certified_output() {
    let (mut records, mut rates, source, allocation) =
        allocated_history(10, 10, 15, (1, 1), (3, 2), true);
    let quote = rate_fixture(2, 1, 4, 30);
    records.push(intake(&quote, 9));
    let partial = payment(
        10,
        30,
        b"bundle-release",
        &quote,
        &[component(
            &source,
            true,
            4,
            4,
            6,
            8,
            &records[3],
            &[&allocation],
        )],
    );
    records.push(partial.record.clone());
    let restored = undo(11, b"bundle-undo", &partial, &quote);
    records.push(restored.record.clone());
    records.push(undo(12, b"bundle-reapplication", &restored, &quote).record);
    rates.push(quote);
    let (expected, output) = replay_allocated(&records, &rates).unwrap();
    let selected = Selection::AsOf(58);
    let docs = allocated_registries();
    let (bundle, signed, pin) =
        pack_with_registries(&records, &selected, 12, &book(&[]), &rates, &output, &docs);
    let verified = verify_report_with_inputs(&bundle, &[], None, None, Some(&pin), None, |_, _| {
        Ok(signed.clone())
    })
    .unwrap();
    assert_eq!(verified.functional_trial_balance, Some(expected));
    let mut false_output = output;
    let last = false_output.len() - 1;
    false_output[last] ^= 1;
    let (bundle, signed, pin) = pack_with_registries(
        &records,
        &selected,
        12,
        &book(&[]),
        &rates,
        &false_output,
        &docs,
    );
    assert_eq!(
        verify_report_with_inputs(&bundle, &[], None, None, Some(&pin), None, |_, _| {
            Ok(signed.clone())
        })
        .unwrap_err()
        .predicate,
        "report_recomputation"
    );
}

#[test]
fn allocated_settlement_groups_distinct_items_including_a_zero_valuation_item() {
    let (mut records, mut rates, mut items) = initial(&[1, 1], true, (3, 2));
    records[0] = settlement_declarations()[0].clone();
    items[0].target = 2;
    append_first(&mut records, &rates, &items, true);
    let allocation = records.last().unwrap().clone();
    let quote = rate_fixture(2, 1, 4, 30);
    records.push(intake(&quote, 10));
    // Group execution order is independently retained; it need not match the
    // closing population's canonical target order.
    let components = [
        component(
            &items[1].source,
            true,
            1,
            1,
            1,
            2,
            &records[3],
            &[&allocation],
        ),
        component(
            &items[0].source,
            true,
            1,
            1,
            2,
            2,
            &records[3],
            &[&allocation],
        ),
    ];
    assert_eq!(
        components[0].legs.len(),
        6,
        "a zero valuation release adds no tail"
    );
    assert_eq!(components[1].legs.len(), 8);
    let group = payment(11, 30, b"two-item-group", &quote, &components);
    records.push(group.record.clone());
    rates.push(quote.clone());
    let (report, _) = replay_allocated(&records, &rates).unwrap();
    assert_eq!(net(&report, "1000"), 0);
    assert_eq!(net(&report, "1290"), 0);
    assert_eq!(net(&report, "4700"), 0);
    assert_eq!(net(&report, "1010"), 4);
    assert_eq!(net(&report, "7000"), -2);
    let index = records.len() - 1;
    records[index] = payment(
        11,
        30,
        b"duplicate-item-group",
        &quote,
        &[components[0].clone(), components[0].clone()],
    )
    .record;
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "a grouped publication cannot spend one item twice"
    );
    records[index] = mutate_release(&group.record, |raw| {
        raw.truncate(raw.len() - 174);
        raw[15..19].copy_from_slice(&1u32.to_le_bytes());
    });
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "every component needs exactly one release row"
    );
    records[index] = mutate_release(&group.record, |raw| raw[193] ^= 1);
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "release ordinals must match complete component starts"
    );
}

#[test]
fn ordinary_functional_reversal_keeps_its_same_publication_compatibility() {
    let spot = rate_fixture(1, 1, 1, 10);
    let mut records = declarations();
    records.push(intake(&spot, 5));
    let source = entry(
        6,
        1,
        10,
        b"ordinary-source",
        &pair(10, 10),
        Some((1, &spot, None)),
        None,
        None,
    );
    let mut reversed = pair(10, 10);
    for leg in &mut reversed {
        leg.debit = !leg.debit;
    }
    let reversal = entry(
        6,
        4,
        10,
        b"same-publication-reversal",
        &reversed,
        Some((1, &spot, None)),
        Some(&source),
        None,
    );
    records.extend([source, reversal]);
    let (report, _) = replay_allocated(&records, &[spot]).unwrap();
    assert_eq!(net(&report, "1000"), 0);
    assert_eq!(net(&report, "3000"), 0);
}

fn add_secondary_route_accounts(records: &mut [Record]) {
    let mut chart = Writer::default();
    chart.count(10);
    for (code, kind, unit) in [
        ("1000", 1, 1i64),
        ("1010", 1, 0),
        ("1100", 1, 1),
        ("1290", 1, 0),
        ("1390", 1, 0),
        ("1900", 1, -1),
        ("3000", 3, 1),
        ("4700", 4, 0),
        ("4800", 4, 0),
        ("7000", 4, 0),
    ] {
        chart
            .bytes(code.as_bytes())
            .bytes(code.as_bytes())
            .u8(kind)
            .u8(u8::from(matches!(kind, 2..=4)))
            .u8(1)
            .fixed(&unit.to_le_bytes())
            .u8(0);
    }
    records[0] = schema_record(1, 1, &chart.buf);
}

fn additional_route_declaration(seq: u64, valuation: &str, key: &[u8]) -> Record {
    let mut rows = vec![
        (id("1000"), id("1290"), id("4700")),
        (id("1100"), id(valuation), id("4800")),
    ];
    rows.sort_unstable();
    let mut map = Writer::default();
    map.fixed(b"FA-FX-ROUTES\0")
        .u16(1)
        .i32(0)
        .u32(0)
        .count(rows.len());
    for (source, valuation, unrealized) in rows {
        map.u128(source).u128(valuation).u128(unrealized);
    }
    control(seq, 1, 14, &map.buf, key)
}

#[test]
fn allocated_settlement_cannot_use_another_sources_dedicated_valuation_as_cash() {
    let (mut records, mut rates, source, allocation) =
        allocated_history(10, 10, 15, (1, 1), (3, 2), true);
    add_secondary_route_accounts(&mut records);
    let mut rows = vec![
        (id("1000"), id("1290"), id("4700")),
        (id("1100"), id("1390"), id("4800")),
    ];
    rows.sort_unstable();
    let mut route_map = Writer::default();
    route_map
        .fixed(b"FA-FX-ROUTES\0")
        .u16(1)
        .i32(0)
        .u32(0)
        .count(rows.len());
    for (source, valuation, unrealized) in rows {
        route_map.u128(source).u128(valuation).u128(unrealized);
    }
    records.push(control(
        9,
        1,
        14,
        &route_map.buf,
        b"additional-dedicated-route",
    ));
    let quote = rate_fixture(2, 1, 4, 30);
    records.push(intake(&quote, 10));
    let legitimate = component(&source, true, 4, 4, 6, 8, &records[3], &[&allocation]);
    let honest = payment(
        11,
        30,
        b"ordinary-cash-account",
        &quote,
        std::slice::from_ref(&legitimate),
    );
    records.push(honest.record);
    rates.push(quote.clone());
    replay_allocated(&records, &rates).unwrap();
    let mut polluted = legitimate;
    polluted
        .legs
        .iter_mut()
        .find(|leg| leg.leg.code == "1010")
        .unwrap()
        .leg
        .code = "1390";
    *records.last_mut().unwrap() =
        payment(11, 30, b"polluted-other-valuation", &quote, &[polluted]).record;
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "a final settlement cannot pollute another source's dedicated valuation account even without a later revaluation"
    );
}

#[test]
fn allocated_settlement_rejects_a_later_route_dedication_of_used_cash() {
    let (mut records, mut rates, source, allocation) =
        allocated_history(10, 10, 15, (1, 1), (3, 2), true);
    add_secondary_route_accounts(&mut records);
    let quote = rate_fixture(2, 1, 4, 30);
    records.push(intake(&quote, 9));
    let settled = payment(
        10,
        30,
        b"cash-before-new-route",
        &quote,
        &[component(
            &source,
            true,
            4,
            4,
            6,
            8,
            &records[3],
            &[&allocation],
        )],
    );
    records.push(settled.record);
    rates.push(quote);
    let (_, output) = replay_allocated(&records, &rates).unwrap();
    records.push(additional_route_declaration(
        11,
        "1390",
        b"route-after-cash-payment",
    ));
    replay_allocated(&records, &rates).unwrap();
    *records.last_mut().unwrap() =
        additional_route_declaration(11, "1010", b"route-after-cash-payment");
    assert!(
        replay_allocated(&records, &rates).is_err(),
        "a final route declaration cannot dedicate a leaf with any earlier cash posting, even without a later closing"
    );

    // These are hostile, independently encoded offline histories, not a
    // claim that the native route command admits monetary siblings.
    let prefix = &records[..records.len() - 1];
    let cash = prefix.last().unwrap();
    let cash_identity = metadata::entry_info(&cash.bytes[..cash.len], &cash.envelope)
        .unwrap()
        .identity;
    let selected = Selection::AsOf(58);
    let docs = allocated_registries();
    for identity_first in [true, false] {
        for valuation in ["1390", "1010"] {
            let declaration = (0..128)
                .find_map(|nonce| {
                    let key = format!("same-publication-route-{valuation}-{nonce}");
                    let candidate = additional_route_declaration(10, valuation, key.as_bytes());
                    let identity = metadata::entry_info(
                        &candidate.bytes[..candidate.len],
                        &candidate.envelope,
                    )
                    .unwrap()
                    .identity;
                    (identity != cash_identity && (identity < cash_identity) == identity_first)
                        .then_some(candidate)
                })
                .expect("fixture supplies both route/payment identity orders");
            for leaf_first in [true, false] {
                let mut grouped = prefix.to_vec();
                grouped.last_mut().unwrap().envelope.within_commit_ordinal = u32::from(leaf_first);
                let mut declaration = declaration.clone();
                declaration.envelope.within_commit_ordinal = u32::from(!leaf_first);
                grouped.push(declaration);
                grouped.sort_by_key(|record| record.envelope.position());
                let (bundle, signed, pin) = pack_with_registries(
                    &grouped,
                    &selected,
                    10,
                    &book(&[]),
                    &rates,
                    &output,
                    &docs,
                );
                let verified = verify_report_with_inputs(
                    &bundle,
                    &[],
                    None,
                    None,
                    Some(&pin),
                    None,
                    |_, _| Ok(signed.clone()),
                );
                if valuation == "1390" {
                    assert_eq!(replay_allocated(&grouped, &rates).unwrap().1, output);
                    assert_eq!(verified.unwrap().output, output);
                } else {
                    for error in [
                        replay_allocated(&grouped, &rates).unwrap_err(),
                        verified.unwrap_err(),
                    ] {
                        assert_eq!(error.predicate, "functional_revaluation");
                        assert!(error.detail.contains("newly dedicated valuation account"));
                    }
                }
            }
        }
    }
}

#[test]
fn route_dedication_before_first_revaluation_checks_posting_history() {
    let mut records = settlement_declarations();
    add_secondary_route_accounts(&mut records);
    let cash = [
        TestLeg {
            code: "1010",
            debit: true,
            unit: 0,
            native: 10,
            base: None,
            entity: None,
        },
        TestLeg {
            code: "7000",
            debit: false,
            unit: 0,
            native: 10,
            base: None,
            entity: None,
        },
    ];
    records.push(entry(
        5,
        1,
        10,
        b"cash-before-first-revaluation",
        &cash,
        None,
        None,
        None,
    ));
    records.push(additional_route_declaration(
        6,
        "1390",
        b"unused-before-first-revaluation",
    ));
    assert!(records.iter().all(|record| record.envelope.class != 10));
    let (expected, output) = replay_allocated(&records, &[]).unwrap();
    assert_eq!(net(&expected, "1010"), 10);
    assert_eq!(net(&expected, "7000"), -10);
    let selected = Selection::AsOf(58);
    let docs = allocated_registries();
    let verify = |records: &[Record]| {
        let (bundle, signed, pin) =
            pack_with_registries(records, &selected, 6, &book(&[]), &[], &output, &docs);
        verify_report_with_inputs(&bundle, &[], None, None, Some(&pin), None, |_, _| {
            Ok(signed.clone())
        })
    };
    let verified = verify(&records).unwrap();
    assert_eq!(verified.functional_trial_balance, Some(expected));
    assert_eq!(verified.output, output);

    *records.last_mut().unwrap() =
        additional_route_declaration(6, "1010", b"used-before-first-revaluation");
    for error in [
        replay_allocated(&records, &[]).unwrap_err(),
        verify(&records).unwrap_err(),
    ] {
        assert_eq!(error.predicate, "functional_revaluation");
        assert!(error.detail.contains("newly dedicated valuation account"));
    }
}
