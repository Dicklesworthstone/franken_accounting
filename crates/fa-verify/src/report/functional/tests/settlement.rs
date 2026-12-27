//! Independently encoded settlement histories. Expected carrying relief is
//! calculated in each test, without calling native planners or the verifier's
//! settlement arithmetic. Malformed histories are rehashed by the fixture so
//! rejection must come from their accounting meaning, not a broken digest.

use super::*;

mod differences;
mod fresh_source;

#[derive(Clone)]
pub(super) struct Application {
    pub(super) identity: u128,
    pub(super) digest: [u8; 32],
    pub(super) ordinal: u16,
    pub(super) unit: u32,
    pub(super) amount: i128,
}

#[derive(Clone)]
pub(super) struct AppliedLeg {
    pub(super) leg: TestLeg,
    pub(super) applications: Vec<Application>,
}

pub(super) fn leg(
    code: &'static str,
    debit: bool,
    unit: u32,
    native: i128,
    base: i128,
) -> AppliedLeg {
    AppliedLeg {
        leg: TestLeg {
            code,
            debit,
            unit,
            native,
            base: Some(base),
            entity: None,
        },
        applications: Vec::new(),
    }
}

// The source-bound law has no extension carrying a caller-selected balance.
// Its sources are the authenticated target handle, prior applications, their
// exact reversals, and the retained Settlement Rate document.
#[allow(clippy::too_many_arguments)]
pub(super) fn application_entry(
    seq: u64,
    class: u16,
    day: i32,
    key: &[u8],
    legs: &[AppliedLeg],
    claim: ValuationClaim<'_>,
    reverses: Option<&Record>,
) -> Record {
    applied_entry(seq, class, day, key, legs, Some(claim), reverses)
}

/// The same entry, also without a valuation claim: a native entry can apply
/// its legs too, as a sale of goods does to the purchase it draws on.
#[allow(clippy::too_many_arguments)]
fn applied_entry(
    seq: u64,
    class: u16,
    day: i32,
    key: &[u8],
    legs: &[AppliedLeg],
    claim: Option<ValuationClaim<'_>>,
    reverses: Option<&Record>,
) -> Record {
    let mut w = prefix(class, day);
    w.count(legs.len());
    let mut native: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
    let mut base = (0, 0);
    for applied in legs {
        let leg = &applied.leg;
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
        w.u8(0).count(applied.applications.len());
        for application in &applied.applications {
            w.u128(application.identity)
                .fixed(&application.digest)
                .u16(application.ordinal)
                .u32(application.unit)
                .i128(application.amount);
        }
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
    w.bytes(key)
        .u8(0)
        .fixed(&[0; 32])
        .u16(1)
        .u128(PRINCIPAL)
        .u8(0)
        .count(usize::from(claim.is_some()));
    if let Some((_, rate, _)) = claim {
        w.fixed(&rate.oid).fixed(&rate.commitment).u8(3);
    }
    w.count(usize::from(reverses.is_some()));
    if let Some(target) = reverses {
        let (identity, digest) = handle(target);
        w.u128(identity).fixed(&digest).u8(1).u16(0);
    }
    w.u8(0).count(0).count(0);
    finish(w, seq)
}

fn settlement_schema() -> Vec<Record> {
    let mut chart = Writer::default();
    chart.count(7);
    for (code, name, typ, normal) in [
        ("1000", "Cash", 1, 0),
        ("1100", "Receivables", 1, 0),
        ("1900", "FX conversion", 1, 0),
        ("2000", "Payables", 2, 1),
        ("4000", "Revenue", 4, 1),
        ("5000", "Expense", 5, 0),
        ("7000", "Realized FX", 4, 1),
    ] {
        chart
            .bytes(code.as_bytes())
            .bytes(name.as_bytes())
            .u8(typ)
            .u8(normal)
            .u8(1)
            .fixed(&(-1i64).to_le_bytes())
            .u8(0);
    }
    let mut records = schema();
    records[0] = schema_record(1, 1, &chart.buf);
    records
}

fn invoice(seq: u64, key: &[u8], native: i128, base: i128, rate: &RateFixture) -> Record {
    let mut legs = pair(native, base);
    legs[0].code = "1100";
    legs[1].code = "4000";
    entry(seq, 1, 10, key, &legs, Some((1, rate, None)), None, None)
}

fn history(
    native: i128,
    base: i128,
    spot: (u128, u128),
    settlement: (u128, u128),
) -> (Vec<Record>, Vec<RateFixture>, Record) {
    let spot = rate_fixture(spot.0, spot.1, 1, 10);
    let settlement = rate_fixture(settlement.0, settlement.1, 4, 20);
    let source = invoice(4, b"invoice", native, base, &spot);
    let mut records = settlement_schema();
    records.extend([intake(&spot, 3), source.clone(), intake(&settlement, 5)]);
    (records, vec![spot, settlement], source)
}

#[allow(clippy::too_many_arguments)]
fn component(
    source: &Record,
    ordinal: u16,
    account: &'static str,
    source_debit: bool,
    native: i128,
    relief: i128,
    cash: i128,
) -> Vec<AppliedLeg> {
    let side = !source_debit;
    let mut legs = vec![
        leg(account, side, 1, native, relief),
        leg("1900", !side, 1, native, relief),
    ];
    let mut push_pair = |code, debit: bool, amount| {
        legs.push(leg(code, debit, 0, amount, amount));
        legs.push(leg("1900", !debit, 0, amount, amount));
    };
    push_pair("1000", !side, cash);
    let difference = cash - relief;
    if difference != 0 {
        push_pair(
            "7000",
            if difference > 0 { side } else { !side },
            difference.abs(),
        );
    }
    let (identity, digest) = handle(source);
    legs[0].applications.push(Application {
        identity,
        digest,
        ordinal,
        unit: 1,
        amount: native,
    });
    legs
}

fn payment(seq: u64, day: i32, key: &[u8], legs: &[AppliedLeg], rate: &RateFixture) -> Record {
    application_entry(seq, 1, day, key, legs, (4, rate, None), None)
}

fn order_publications(records: &mut [Record]) {
    records.sort_by_key(|record| {
        (
            record.envelope.commit_seq,
            if record.envelope.kind == KIND_ENTRY {
                handle(record).0
            } else {
                0
            },
        )
    });
    let mut previous = None;
    let mut ordinal = 0;
    for record in records {
        if previous == Some(record.envelope.commit_seq) {
            ordinal += 1;
        } else {
            ordinal = 0;
            previous = Some(record.envelope.commit_seq);
        }
        record.envelope.within_commit_ordinal = ordinal;
    }
}

pub(super) fn swapped(legs: &[AppliedLeg]) -> Vec<AppliedLeg> {
    legs.iter()
        .cloned()
        .map(|mut applied| {
            applied.leg.debit = !applied.leg.debit;
            applied.applications.clear();
            applied
        })
        .collect()
}

fn replay_settlements(
    records: &[Record],
    rates: &[RateFixture],
) -> Result<VerifiedFunctionalTrialBalance, ReportError> {
    replay_fixture(
        records,
        Selection::AsOf(58),
        records.iter().map(|r| r.envelope.commit_seq).max().unwrap(),
        &book(&[]),
        rates,
    )
    .map(|(report, _)| report)
}

fn totals(report: &VerifiedFunctionalTrialBalance, code: &str) -> (i128, i128) {
    report
        .cells
        .iter()
        .filter(|cell| cell.account == id(code))
        .fold((0, 0), |sum, cell| {
            (sum.0 + cell.debits, sum.1 + cell.credits)
        })
}

fn spot_legs(source: &Record, complete: i128, applied: i128, base: i128) -> Vec<AppliedLeg> {
    let (identity, digest) = handle(source);
    let mut legs = vec![
        leg("1100", false, 1, complete, base),
        leg("1000", true, 1, complete, base),
    ];
    legs[0].applications.push(Application {
        identity,
        digest,
        ordinal: 0,
        unit: 1,
        amount: applied,
    });
    legs
}
fn replay_spot(
    records: &[Record],
    rates: &[RateFixture],
) -> Result<VerifiedFunctionalTrialBalance, ReportError> {
    replay_registry_fixture(
        records,
        Selection::AsOf(58),
        records.iter().map(|r| r.envelope.commit_seq).max().unwrap(),
        &book(&[]),
        rates,
        &[],
        &spot_definitions(),
    )
    .map(|(report, _)| report)
}

#[test]
fn spot_carrying_partial_remainder_final_and_later_undo_use_recorded_quote() {
    let (mut records, rates, source) = history(100, 150, (3, 2), (3, 2));
    // The complete 80 EUR leg is valued at 120 USD minor units. Only
    // 70 EUR is applied: its relief is 105, leaving an unapplied 10 EUR.
    let first_legs = spot_legs(&source, 80, 70, 120);
    let first = application_entry(
        6,
        1,
        20,
        b"spot-partial",
        &first_legs,
        (11, &rates[1], None),
        None,
    );
    records.push(first.clone());
    assert_eq!(
        totals(&replay_spot(&records, &rates).unwrap(), "1100"),
        (150, 120)
    );
    let final_legs = spot_legs(&source, 30, 30, 45);
    let final_payment = application_entry(
        7,
        1,
        20,
        b"spot-final",
        &final_legs,
        (11, &rates[1], None),
        None,
    );
    records.push(final_payment);
    assert_eq!(
        totals(&replay_spot(&records, &rates).unwrap(), "1100"),
        (150, 165)
    );
    records.push(application_entry(
        8,
        4,
        22,
        b"spot-undo",
        &swapped(&first_legs),
        (11, &rates[1], None),
        Some(&first),
    ));
    assert_eq!(
        totals(&replay_spot(&records, &rates).unwrap(), "1100"),
        (270, 165)
    );
    // An old authenticated closure remains usable for old laws, but cannot
    // authorize this new law just because its numeric identifier is known.
    assert!(!definitions().spot_carrying);
    assert_eq!(
        replay_settlements(&records, &rates).unwrap_err().predicate,
        "supported_report"
    );
}

#[test]
fn spot_carrying_resealed_wrong_relief_quote_date_and_source_are_refused() {
    for (spot, settlement, date, complete, applied, recorded) in [
        ((3, 2), (2, 1), 20, 80, 70, 160), // correctly quoted cash, wrong carrying relief
        ((3, 2), (3, 2), 20, 80, 70, 119), // wrong full-leg valuation
        ((3, 2), (3, 2), 21, 80, 70, 120), // current quote is not effective on this day
        ((3, 2), (3, 2), 20, 80, 81, 120), // application exceeds complete leg
        ((3, 2), (3, 2), 20, 101, 101, 152), // source capacity exceeded
    ] {
        let (mut records, rates, source) = history(100, 150, spot, settlement);
        records.push(application_entry(
            6,
            1,
            date,
            b"forged-spot",
            &spot_legs(&source, complete, applied, recorded),
            (11, &rates[1], None),
            None,
        ));
        assert!(
            replay_spot(&records, &rates).is_err(),
            "accepted {settlement:?}/{date}/{complete}/{applied}/{recorded}"
        );
    }
    let (mut records, rates, source) = history(100, 150, (3, 2), (3, 2));
    let mut legs = spot_legs(&source, 80, 70, 120);
    legs[0].applications[0].digest[0] ^= 1;
    records.push(application_entry(
        6,
        1,
        20,
        b"forged-source",
        &legs,
        (11, &rates[1], None),
        None,
    ));
    assert!(replay_spot(&records, &rates).is_err());
}

#[test]
fn partial_zero_and_final_relief_recompute_remaining_native_and_base() {
    let (mut records, rates, source) = history(3, 2, (2, 3), (1, 1));
    // 2/3 rounds to 1; the remaining 1/2 ties to even zero; the final
    // native unit takes the entire one-unit base remainder.
    for (seq, relief) in [(6, 1), (7, 0), (8, 1)] {
        records.push(payment(
            seq,
            20 + (seq - 6) as i32,
            &seq.to_le_bytes(),
            &component(&source, 0, "1100", true, 1, relief, 1),
            &rates[1],
        ));
    }
    let report = replay_settlements(&records, &rates).unwrap();
    assert_eq!(totals(&report, "1100"), (2, 2));
    assert_eq!(totals(&report, "1000"), (3, 0));
    // The second payment relieves nothing, so its cash is all gain.
    assert_eq!(totals(&report, "1900"), (3, 3));
    assert_eq!(totals(&report, "7000"), (0, 1));
    assert_eq!(totals(&report, "4000"), (0, 2));
    assert_eq!(report.entries, 4);
}

#[test]
fn half_even_rounds_both_tie_directions_and_final_application_takes_the_remainder() {
    for (base, first, final_relief) in [(5, 2, 3), (7, 4, 3)] {
        let (mut records, rates, source) = history(4, base, (base as u128, 4), (1, 1));
        records.push(payment(
            6,
            20,
            b"half",
            &component(&source, 0, "1100", true, 2, first, 2),
            &rates[1],
        ));
        records.push(payment(
            7,
            21,
            b"final",
            &component(&source, 0, "1100", true, 2, final_relief, 2),
            &rates[1],
        ));
        assert_eq!(
            totals(&replay_settlements(&records, &rates).unwrap(), "1100"),
            (base, base)
        );
        // Reassigning one base unit preserves all entry-level and final
        // source totals, but violates the first application's exact law.
        records[5] = payment(
            6,
            20,
            b"half",
            &component(&source, 0, "1100", true, 2, first + 1, 2),
            &rates[1],
        );
        records[6] = payment(
            7,
            21,
            b"final",
            &component(&source, 0, "1100", true, 2, final_relief - 1, 2),
            &rates[1],
        );
        assert!(replay_settlements(&records, &rates).is_err());
    }
}

#[test]
fn grouped_receivable_and_payable_applications_balance_separately() {
    let (mut records, rates, source) = history(100, 110, (11, 10), (3, 2));
    let payable_legs = vec![
        TestLeg {
            code: "5000",
            debit: true,
            unit: 1,
            native: 80,
            base: Some(88),
            entity: None,
        },
        TestLeg {
            code: "2000",
            debit: false,
            unit: 1,
            native: 80,
            base: Some(88),
            entity: None,
        },
    ];
    let payable = entry(
        6,
        1,
        10,
        b"payable",
        &payable_legs,
        Some((1, &rates[0], None)),
        None,
        None,
    );
    records.push(payable.clone());
    let mut effects = component(&source, 0, "1100", true, 100, 110, 150);
    effects.extend(component(&payable, 1, "2000", false, 80, 88, 120));
    records.push(payment(7, 20, b"group", &effects, &rates[1]));
    let report = replay_settlements(&records, &rates).unwrap();
    assert_eq!(totals(&report, "1100"), (110, 110));
    assert_eq!(totals(&report, "2000"), (88, 88));
    assert_eq!(totals(&report, "1000"), (150, 120));
    // Receipt: relief 110 and gain 40 against cash 150. Payment: cash 120
    // against relief 88 and loss 32.
    assert_eq!(totals(&report, "1900"), (270, 270));
    assert_eq!(totals(&report, "7000"), (32, 40));
}

#[test]
fn reversal_and_reversal_of_reversal_restore_exact_recorded_relief() {
    let (mut records, rates, source) = history(10, 15, (3, 2), (2, 1));
    let effects = component(&source, 0, "1100", true, 4, 6, 8);
    let first = payment(6, 20, b"first", &effects, &rates[1]);
    let undo_effects = swapped(&effects);
    let undo = application_entry(
        7,
        4,
        21,
        b"undo",
        &undo_effects,
        (4, &rates[1], None),
        Some(&first),
    );
    let second = payment(8, 22, b"second", &effects, &rates[1]);
    let restore = application_entry(
        9,
        4,
        23,
        b"restore",
        &swapped(&undo_effects),
        (4, &rates[1], None),
        Some(&undo),
    );
    records.extend([first, undo, second, restore]);
    records.push(payment(
        10,
        24,
        b"final",
        &component(&source, 0, "1100", true, 2, 3, 4),
        &rates[1],
    ));
    let report = replay_settlements(&records, &rates).unwrap();
    assert_eq!(totals(&report, "1100"), (21, 21));
    assert_eq!(totals(&report, "1000"), (28, 8));
    assert_eq!(totals(&report, "7000"), (2, 7));
    // Every payment and exact undo posts both sides of the conversion
    // account, relief and gain against the cash: 8 + 8 + 8 + 8 + 4 = 36 on
    // each side, with no net balance.
    assert_eq!(totals(&report, "1900"), (36, 36));
}

#[test]
fn zero_recorded_relief_is_restored_without_repricing() {
    let (mut records, rates, source) = history(3, 2, (2, 3), (1, 1));
    let first_effects = component(&source, 0, "1100", true, 1, 1, 1);
    let second_effects = component(&source, 0, "1100", true, 1, 0, 1);
    let first = payment(6, 20, b"first", &first_effects, &rates[1]);
    let second = payment(7, 21, b"second", &second_effects, &rates[1]);
    let undo_second = application_entry(
        8,
        4,
        22,
        b"undo-zero",
        &swapped(&second_effects),
        (4, &rates[1], None),
        Some(&second),
    );
    records.extend([first, second, undo_second]);
    records.push(payment(
        9,
        23,
        b"final",
        &component(&source, 0, "1100", true, 2, 1, 2),
        &rates[1],
    ));
    let report = replay_settlements(&records, &rates).unwrap();
    assert_eq!(totals(&report, "1100"), (2, 2));
    assert_eq!(totals(&report, "1000"), (4, 1));
    assert_eq!(totals(&report, "7000"), (1, 2));
}

#[test]
fn authenticated_target_identity_digest_ordinal_and_full_allocation_are_required() {
    let (records, rates, source) = history(10, 15, (3, 2), (2, 1));
    let valid = component(&source, 0, "1100", true, 4, 6, 8);
    for variant in 0..7 {
        let mut effects = valid.clone();
        let application = &mut effects[0].applications[0];
        match variant {
            0 => application.identity ^= 1,
            1 => application.digest[0] ^= 1,
            2 => application.ordinal = 99,
            3 => application.unit = 0,
            4 => application.amount = 3,
            5 => effects[0].applications.clear(),
            6 => {
                let duplicate = effects[0].applications[0].clone();
                effects[0].applications.push(duplicate);
            }
            _ => unreachable!(),
        }
        let mut changed = records.clone();
        changed.push(payment(6, 20, b"payment", &effects, &rates[1]));
        assert!(
            replay_settlements(&changed, &rates).is_err(),
            "target variant {variant}"
        );
    }
}

#[test]
fn balanced_but_wrong_carrying_cash_and_component_shapes_refuse() {
    let (records, rates, source) = history(10, 15, (3, 2), (2, 1));
    let variants = [
        component(&source, 0, "1100", true, 4, 7, 8),
        component(&source, 0, "1100", true, 4, 6, 9),
        component(&source, 0, "2000", true, 4, 6, 8),
        component(&source, 0, "1100", false, 4, 6, 8),
    ];
    for (variant, effects) in variants.iter().enumerate() {
        let mut changed = records.clone();
        changed.push(payment(6, 20, b"payment", effects, &rates[1]));
        assert!(
            replay_settlements(&changed, &rates).is_err(),
            "balanced variant {variant}"
        );
    }
    for variant in 0..6 {
        let mut effects = component(&source, 0, "1100", true, 4, 6, 8);
        match variant {
            0 => effects.swap(0, 1),
            1 => {
                effects.push(leg("1000", true, 0, 1, 1));
                effects.push(leg("7000", false, 0, 1, 1));
            }
            2 => effects[3].leg.code = "5000",
            3 => effects[4].leg.code = "1000",
            4 => effects[5].leg.code = "5000",
            // The cash and the gain netted against the relief on the
            // conversion account, instead of a leg for each of them.
            5 => {
                effects.remove(5);
                effects.remove(3);
                effects.insert(2, leg("1900", false, 0, 6, 6));
            }
            _ => unreachable!(),
        }
        let mut changed = records.clone();
        changed.push(payment(6, 20, b"payment", &effects, &rates[1]));
        assert!(
            replay_settlements(&changed, &rates).is_err(),
            "shape variant {variant}"
        );
    }
    let mut changed = records;
    changed.push(application_entry(
        6,
        1,
        20,
        b"residual",
        &component(&source, 0, "1100", true, 4, 6, 8),
        (4, &rates[1], Some((0, 1))),
        None,
    ));
    assert!(replay_settlements(&changed, &rates).is_err());
}

#[test]
fn native_capacity_is_enforced_even_when_remaining_base_is_zero() {
    let (mut records, rates, source) = history(3, 1, (1, 3), (1, 1));
    records.push(payment(
        6,
        20,
        b"first",
        &component(&source, 0, "1100", true, 2, 1, 2),
        &rates[1],
    ));
    records.push(payment(
        7,
        21,
        b"over",
        &component(&source, 0, "1100", true, 2, 0, 2),
        &rates[1],
    ));
    assert!(replay_settlements(&records, &rates).is_err());
}

#[test]
fn late_undo_cannot_conceal_prior_overapplication_or_duplicate_reversal_lineage() {
    let (mut records, rates, source) = history(10, 15, (3, 2), (2, 1));
    let effects = component(&source, 0, "1100", true, 6, 9, 12);
    let first = payment(6, 20, b"first", &effects, &rates[1]);
    let second = payment(7, 21, b"second", &effects, &rates[1]);
    let undo = application_entry(
        8,
        4,
        22,
        b"undo",
        &swapped(&effects),
        (4, &rates[1], None),
        Some(&first),
    );
    records.extend([first, second, undo]);
    assert!(replay_settlements(&records, &rates).is_err());

    let (mut records, rates, source) = history(10, 10, (1, 1), (2, 1));
    let effects = component(&source, 0, "1100", true, 2, 2, 4);
    let first = payment(6, 20, b"first", &effects, &rates[1]);
    let second = payment(7, 21, b"second", &effects, &rates[1]);
    let undo = application_entry(
        8,
        4,
        22,
        b"undo",
        &swapped(&effects),
        (4, &rates[1], None),
        Some(&first),
    );
    let duplicate = application_entry(
        9,
        4,
        23,
        b"duplicate-undo",
        &swapped(&effects),
        (4, &rates[1], None),
        Some(&first),
    );
    records.extend([first, second, undo, duplicate]);
    // Aggregate capacity is still within the original 10. It does not prove
    // that the same immutable application may be restored twice.
    assert!(replay_settlements(&records, &rates).is_err());
}

#[test]
fn carrying_source_cannot_be_from_a_future_publication_or_reversed() {
    let (records, rates, source) = history(10, 15, (3, 2), (2, 1));
    let effects = component(&source, 0, "1100", true, 4, 6, 8);
    let mut future = records.clone();
    future[3].envelope.commit_seq = 7;
    future.push(payment(6, 20, b"future-source", &effects, &rates[1]));
    future.sort_by_key(|record| record.envelope.commit_seq);
    assert!(replay_settlements(&future, &rates).is_err());

    let mut reversed = records;
    let reversed_source = vec![
        TestLeg {
            code: "1100",
            debit: false,
            unit: 1,
            native: 10,
            base: Some(15),
            entity: None,
        },
        TestLeg {
            code: "4000",
            debit: true,
            unit: 1,
            native: 10,
            base: Some(15),
            entity: None,
        },
    ];
    reversed.push(entry(
        6,
        4,
        20,
        b"reverse-source",
        &reversed_source,
        Some((1, &rates[0], None)),
        Some(&source),
        None,
    ));
    reversed.push(payment(7, 21, b"after-reversal", &effects, &rates[1]));
    assert!(replay_settlements(&reversed, &rates).is_err());
}

#[test]
fn separate_targets_may_share_a_commit_but_same_target_effects_need_order() {
    let (mut records, rates, source) = history(3, 2, (2, 3), (1, 1));
    let another = invoice(6, b"another-invoice", 3, 2, &rates[0]);
    records.push(another.clone());
    records.push(payment(
        7,
        20,
        b"one",
        &component(&source, 0, "1100", true, 1, 1, 1),
        &rates[1],
    ));
    let mut second = payment(
        7,
        20,
        b"two",
        &component(&another, 0, "1100", true, 1, 1, 1),
        &rates[1],
    );
    second.envelope.within_commit_ordinal = 1;
    records.push(second);
    assert_eq!(
        totals(&replay_settlements(&records, &rates).unwrap(), "1100"),
        (4, 2)
    );
    records[7] = payment(
        7,
        20,
        b"two",
        &component(&source, 0, "1100", true, 1, 0, 1),
        &rates[1],
    );
    records[7].envelope.within_commit_ordinal = 1;
    assert!(replay_settlements(&records, &rates).is_err());
}

#[test]
fn same_commit_recorded_undos_commute_but_undo_and_new_relief_do_not() {
    let (mut records, rates, source) = history(3, 2, (2, 3), (1, 1));
    let first_effects = component(&source, 0, "1100", true, 1, 1, 1);
    let second_effects = component(&source, 0, "1100", true, 1, 0, 1);
    let first = payment(6, 20, b"first", &first_effects, &rates[1]);
    let second = payment(7, 21, b"second", &second_effects, &rates[1]);
    let undo_first = application_entry(
        8,
        4,
        22,
        b"undo-first",
        &swapped(&first_effects),
        (4, &rates[1], None),
        Some(&first),
    );
    let mut undo_second = application_entry(
        8,
        4,
        22,
        b"undo-second",
        &swapped(&second_effects),
        (4, &rates[1], None),
        Some(&second),
    );
    undo_second.envelope.within_commit_ordinal = 1;
    records.extend([first, second, undo_first, undo_second]);
    records.push(payment(
        9,
        23,
        b"final",
        &component(&source, 0, "1100", true, 3, 2, 3),
        &rates[1],
    ));
    assert_eq!(
        totals(&replay_settlements(&records, &rates).unwrap(), "1100"),
        (3, 3)
    );
    records[8] = payment(
        8,
        22,
        b"unordered-new",
        &component(&source, 0, "1100", true, 1, 1, 1),
        &rates[1],
    );
    records[8].envelope.within_commit_ordinal = 1;
    assert!(replay_settlements(&records[..9], &rates).is_err());
}

/// fa-7jga: a batch may record an entry, its reversal and the reversal of
/// that. The envelopes of one publication stand in identity order, whatever
/// the batch did first, so each order must come out among these keys.
#[test]
fn a_reversal_may_share_the_sequence_of_its_target_but_not_precede_it() {
    let (mut settled, rates, source) = history(10, 15, (3, 2), (2, 1));
    let effects = component(&source, 0, "1100", true, 4, 6, 8);
    settled.push(payment(6, 20, b"receipt", &effects, &rates[1]));
    let replay = |members: &[&Record]| {
        let mut records = settled.clone();
        records.extend(members.iter().copied().cloned());
        order_publications(&mut records);
        replay_settlements(&records, &rates)
    };
    let paid = replay(&[]).unwrap();
    let bill: Vec<_> = [("5000", true), ("2000", false)]
        .into_iter()
        .map(|(code, debit)| TestLeg {
            code,
            debit,
            unit: 0,
            native: 7,
            base: None,
            entity: None,
        })
        .collect();
    let paid_back = taken_back(&bill);
    let mut first_by_identity = BTreeSet::new();
    for number in 0..8_u8 {
        let publish = |seq, class, name: &[u8], legs: &[TestLeg], target: Option<&Record>| {
            let key = [name, &[number]].concat();
            entry(seq, class, 21, &key, legs, None, target, None)
        };
        let wrong = publish(7, 1, b"wrong", &bill, None);
        let back = publish(7, 4, b"back", &paid_back, Some(&wrong));
        let again = publish(7, 4, b"again", &bill, Some(&back));
        first_by_identity.insert(handle(&wrong).0 < handle(&back).0);

        let undone = replay(&[&wrong, &back]).unwrap();
        for account in ["1000", "1100", "4000"] {
            assert_eq!(totals(&undone, account), totals(&paid, account));
        }
        assert_eq!(totals(&undone, "5000"), (7, 7));
        let restored = replay(&[&wrong, &back, &again]).unwrap();
        assert_eq!(totals(&restored, "5000"), (14, 7));

        // Taken back twice, or before it was recorded.
        let twice = publish(7, 4, b"twice", &paid_back, Some(&wrong));
        assert!(replay(&[&wrong, &back, &twice]).is_err());
        let late = publish(8, 1, b"wrong", &bill, None);
        assert!(replay(&[&back, &late]).is_err());
    }
    assert_eq!(first_by_identity.len(), 2, "both orders came out");
}

/// The kernel gives a settlement and its undo publications of their own, so a
/// history that shows them in one is not one it wrote (fa-7jga).
#[test]
fn a_settlement_and_its_reversal_in_one_batch_are_refused() {
    let (mut records, rates, source) = history(10, 15, (3, 2), (2, 1));
    let effects = component(&source, 0, "1100", true, 4, 6, 8);
    let receipt = payment(6, 20, b"receipt", &effects, &rates[1]);
    records.push(receipt.clone());
    let with_undo = |seq| {
        let claim = (4, &rates[1], None);
        let legs = swapped(&effects);
        let mut records = records.clone();
        records.push(application_entry(
            seq,
            4,
            21,
            b"undo",
            &legs,
            claim,
            Some(&receipt),
        ));
        order_publications(&mut records);
        replay_settlements(&records, &rates)
    };
    assert!(with_undo(7).is_ok());
    let refused = with_undo(6).unwrap_err();
    assert!(
        refused.detail.contains("share a publication"),
        "{}",
        refused.detail
    );
}

#[test]
fn duplicate_group_targets_and_backdated_relief_are_refused() {
    let (records, rates, source) = history(10, 15, (3, 2), (2, 1));
    let component = component(&source, 0, "1100", true, 2, 3, 4);
    let mut group = component.clone();
    group.extend(component.clone());
    let mut duplicate = records.clone();
    duplicate.push(payment(6, 20, b"duplicate-group", &group, &rates[1]));
    assert!(replay_settlements(&duplicate, &rates).is_err());
    let mut backdated = records;
    backdated.push(payment(6, 25, b"first", &component, &rates[1]));
    backdated.push(payment(7, 24, b"backdated", &component, &rates[1]));
    assert!(replay_settlements(&backdated, &rates).is_err());
}

#[test]
fn settlement_quote_purpose_date_and_prior_custody_are_authenticated() {
    for (purpose, date) in [(1, 20), (3, 20), (4, 21)] {
        let (mut records, mut rates, source) = history(10, 15, (3, 2), (2, 1));
        rates[1] = rate_fixture(2, 1, purpose, date);
        records[4] = intake(&rates[1], 5);
        records.push(payment(
            6,
            20,
            b"payment",
            &component(&source, 0, "1100", true, 4, 6, 8),
            &rates[1],
        ));
        assert!(
            replay_settlements(&records, &rates).is_err(),
            "purpose {purpose}, date {date}"
        );
    }
    for receipt_at in [6, 7] {
        let (mut records, rates, source) = history(10, 15, (3, 2), (2, 1));
        records[4] = intake(&rates[1], receipt_at);
        records.push(payment(
            6,
            20,
            b"payment",
            &component(&source, 0, "1100", true, 4, 6, 8),
            &rates[1],
        ));
        records.sort_by_key(|record| record.envelope.commit_seq);
        assert!(
            replay_settlements(&records, &rates).is_err(),
            "receipt at {receipt_at}"
        );
    }
    let (mut records, mut rates, source) = history(10, 15, (3, 2), (2, 1));
    let mut reader = Reader::new(&rates[1].document);
    reader.u16("version").unwrap();
    reader.fixed::<16>("book").unwrap();
    reader.u8("kind").unwrap();
    reader.bytes(1024, "mime").unwrap();
    reader.u64("size").unwrap();
    reader.fixed::<32>("commitment").unwrap();
    reader.u8("grade").unwrap();
    let at = rates[1].document.len() - reader.remaining();
    rates[1].document[at..at + 16].copy_from_slice(&999u128.to_le_bytes());
    records.push(payment(
        6,
        20,
        b"payment",
        &component(&source, 0, "1100", true, 4, 6, 8),
        &rates[1],
    ));
    assert!(replay_settlements(&records, &rates).is_err());
}

#[test]
fn source_and_component_must_preserve_exact_legal_entity_dimensions() {
    let (mut records, rates, _) = history(10, 15, (3, 2), (2, 1));
    let mut invoice_legs = pair(10, 15);
    invoice_legs[0].code = "1100";
    invoice_legs[1].code = "4000";
    for leg in &mut invoice_legs {
        leg.entity = Some("alpha");
    }
    let source = entry(
        4,
        1,
        10,
        b"invoice",
        &invoice_legs,
        Some((1, &rates[0], None)),
        None,
        None,
    );
    records[3] = source.clone();
    let mut effects = component(&source, 0, "1100", true, 4, 6, 8);
    for applied in &mut effects {
        applied.leg.entity = Some("alpha");
    }
    records.push(payment(6, 20, b"payment", &effects, &rates[1]));
    let spec = book(&["alpha", "beta"]);
    assert!(replay_fixture(&records, Selection::AsOf(58), 6, &spec, &rates).is_ok());
    for applied in &mut effects {
        applied.leg.entity = Some("beta");
    }
    records[5] = payment(6, 20, b"payment", &effects, &rates[1]);
    // Both sides still balance within beta. They cannot relieve alpha's item.
    assert!(replay_fixture(&records, Selection::AsOf(58), 6, &spec, &rates).is_err());
}

#[test]
fn only_cash_can_name_its_own_dimensions_within_the_item_entity() {
    let spec = book(&["alpha"]);
    for (native, base, source_rate, applied, relief, cash) in
        [(10, 15, (3, 2), 4, 6, 8), (3, 1, (1, 3), 1, 0, 2)]
    {
        let (mut records, rates, source) = history(native, base, source_rate, (2, 1));
        let mut effects = component(&source, 0, "1100", true, applied, relief, cash);
        let cash_ordinal = 2;
        // An omitted entity resolves to the sole declared entity. Recording it
        // explicitly on cash changes the signed tag set but no entity footing.
        effects[cash_ordinal].leg.entity = Some("alpha");
        records.push(payment(6, 20, b"payment", &effects, &rates[1]));
        let (report, _) = replay_fixture(&records, Selection::AsOf(58), 6, &spec, &rates).unwrap();
        assert_eq!(totals(&report, "1000"), (cash, 0));

        for ordinal in 0..effects.len() {
            let mut changed = effects.clone();
            changed[ordinal].leg.entity = if ordinal == cash_ordinal {
                Some("undeclared")
            } else {
                Some("alpha")
            };
            records[5] = payment(6, 20, b"payment", &changed, &rates[1]);
            let error =
                replay_fixture(&records, Selection::AsOf(58), 6, &spec, &rates).unwrap_err();
            let predicate = if ordinal == cash_ordinal {
                "functional_entity"
            } else {
                "functional_carrying"
            };
            assert_eq!(error.predicate, predicate, "leg {ordinal}, relief {relief}");
        }
    }
}

#[test]
fn historic_prefix_ignores_future_applications_but_checks_all_known_valuation_claims() {
    let (mut records, rates, source) = history(10, 15, (3, 2), (2, 1));
    records.push(payment(
        6,
        20,
        b"valid",
        &component(&source, 0, "1100", true, 4, 6, 8),
        &rates[1],
    ));
    // Wrong relief is recorded after the trusted historical selection and
    // effective outside P1. Neither fact hides it when it becomes known.
    records.push(payment(
        7,
        40,
        b"bad-future",
        &component(&source, 0, "1100", true, 4, 7, 8),
        &rates[1],
    ));
    assert!(
        replay_fixture(
            &records,
            Selection::Periods(vec!["P1".into()]),
            6,
            &book(&[]),
            &rates
        )
        .is_ok()
    );
    assert!(
        replay_fixture(
            &records,
            Selection::Periods(vec!["P1".into()]),
            7,
            &book(&[]),
            &rates
        )
        .is_err()
    );
}

#[test]
fn full_portable_settlement_bundle_recomputes_and_rejects_a_resealed_wrong_result() {
    let (mut records, rates, source) = history(100, 110, (11, 10), (3, 2));
    records.push(payment(
        6,
        20,
        b"payment",
        &component(&source, 0, "1100", true, 100, 110, 150),
        &rates[1],
    ));
    let selected = Selection::AsOf(58);
    let spec = book(&[]);
    let (expected, output) = replay_fixture(&records, selected.clone(), 6, &spec, &rates).unwrap();
    assert_eq!(totals(&expected, "1100"), (110, 110));
    assert_eq!(totals(&expected, "1000"), (150, 0));
    assert_eq!(totals(&expected, "7000"), (0, 40));
    let (bundle, signed, pin) = pack(&records, &selected, 6, &spec, &rates, &output);
    let verified = verify_report_with_inputs(&bundle, &[], None, None, Some(&pin), None, |_, _| {
        Ok(signed.clone())
    })
    .unwrap();
    assert_eq!(verified.functional_trial_balance, Some(expected));
    let mut forged = output;
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let (bundle, signed, pin) = pack(&records, &selected, 6, &spec, &rates, &forged);
    assert_eq!(
        verify_report_with_inputs(&bundle, &[], None, None, Some(&pin), None, |_, _| Ok(
            signed.clone()
        ))
        .unwrap_err()
        .predicate,
        "report_recomputation"
    );
}

#[test]
fn resealed_settlement_registry_cannot_redefine_the_interpreted_law() {
    let (mut records, rates, source) = history(100, 110, (11, 10), (3, 2));
    records.push(payment(
        6,
        20,
        b"registry-payment",
        &component(&source, 0, "1100", true, 100, 110, 150),
        &rates[1],
    ));
    let selected = Selection::AsOf(58);
    let spec = book(&[]);
    let (expected, output) = replay_fixture(&records, selected.clone(), 6, &spec, &rates).unwrap();
    let original_docs = registries();
    let (bundle, signed, pin) = pack_with_registries(
        &records,
        &selected,
        6,
        &spec,
        &rates,
        &output,
        &original_docs,
    );
    let valid = verify_report_with_inputs(&bundle, &[], None, None, Some(&pin), None, |_, _| {
        Ok(signed.clone())
    })
    .unwrap();
    assert_eq!(valid.functional_trial_balance, Some(expected));

    // Independently encode canonical registry fields. Changing their lengths
    // rewrites the length prefixes too: these are valid canonical documents,
    // with changed accounting semantics rather than damaged framing.
    let text_field = |key: &str, value: &str| {
        let mut w = Writer::default();
        w.u64(key.len() as u64)
            .fixed(key.as_bytes())
            .u8(1)
            .u64(value.len() as u64)
            .fixed(value.as_bytes());
        w.buf
    };
    let int_field = |key: &str, value: i128| {
        let mut w = Writer::default();
        w.u64(key.len() as u64)
            .fixed(key.as_bytes())
            .u8(2)
            .i128(value);
        w.buf
    };
    let class_field = |classes: &[&str]| {
        let mut w = Writer::default();
        w.u64(16)
            .fixed(b"admitted_classes")
            .u8(4)
            .u64(classes.len() as u64);
        for class in classes {
            w.u8(1).u64(class.len() as u64).fixed(class.as_bytes());
        }
        w.buf
    };
    let original_classes = class_field(&["Original", "Adjusting", "Reversal", "Resolution"]);
    let code = text_field("code", "settlement_carrying_basis");
    let mut start_marker = 12_u64.to_le_bytes().to_vec();
    start_marker.extend_from_slice(&original_classes);
    start_marker.extend_from_slice(&code);
    let fx = &original_docs[4].1;
    let start = fx
        .windows(start_marker.len())
        .position(|window| window == start_marker)
        .unwrap();
    let version = int_field("version", 1);
    let end = start
        + fx[start..]
            .windows(version.len())
            .position(|window| window == version)
            .unwrap()
        + version.len();
    let original_row = &fx[start..end];
    let semantics = "FX law semantics differ from this verifier's supported version";
    let missing = "missing supported FX law version";
    for (field, original, replacement, expected_detail) in [
        (
            "code",
            code,
            text_field("code", "different_carrying_basis"),
            semantics,
        ),
        (
            "name",
            text_field("name", "SettlementCarryingBasis"),
            text_field("name", "DifferentCarryingBasis"),
            semantics,
        ),
        (
            "purpose",
            text_field("rate_purpose", "Settlement"),
            text_field("rate_purpose", "SpotClose"),
            semantics,
        ),
        (
            "date",
            text_field("date_selector", "settlement_and_settled_item_dates"),
            text_field("date_selector", "entry_effective_date"),
            semantics,
        ),
        (
            "rounding",
            text_field("rounding_law", "HalfEven"),
            text_field("rounding_law", "HalfUp"),
            semantics,
        ),
        (
            "residual",
            text_field("residual_mode", "designated_leg"),
            text_field("residual_mode", "none"),
            semantics,
        ),
        (
            "classes",
            original_classes,
            class_field(&["Original", "Adjusting", "Reversal", "Pending"]),
            semantics,
        ),
        (
            "status",
            text_field("status", "live"),
            text_field("status", "reserved"),
            semantics,
        ),
        ("id", int_field("id", 4), int_field("id", 404), missing),
        ("version", version, int_field("version", 2), missing),
    ] {
        let matches: Vec<_> = original_row
            .windows(original.len())
            .enumerate()
            .filter_map(|(at, bytes)| (bytes == original).then_some(at))
            .collect();
        let [at] = matches.as_slice() else {
            panic!("{field} must name exactly one field in the original law-4 row");
        };
        let mut changed_row = original_row.to_vec();
        changed_row.splice(*at..*at + original.len(), replacement);
        let mut docs = original_docs.clone();
        docs[4].1.splice(start..end, changed_row);
        assert_ne!(closure(&docs), closure(&original_docs), "{field}");
        // Rebind the canonical registry closure, certificate digest and
        // recipient pin together. The unchanged checkpoint still authenticates
        // every journal record; no stale hash or wrong pin can cause refusal.
        let (bundle, signed, changed_pin) =
            pack_with_registries(&records, &selected, 6, &spec, &rates, &output, &docs);
        assert_ne!(changed_pin, pin, "{field}");
        let error = verify_report_with_inputs(
            &bundle,
            &[],
            None,
            None,
            Some(&changed_pin),
            None,
            |_, _| Ok(signed.clone()),
        )
        .unwrap_err();
        assert_eq!(error.predicate, "registry_closure", "{field}: {error}");
        assert_eq!(error.detail, expected_detail, "{field}");
    }
}

#[test]
fn a_prior_settlement_quote_and_period_average_source_are_supported() {
    let (mut records, mut rates, _) = history(10, 15, (3, 2), (2, 1));
    rates[0] = rate_fixture(3, 2, 3, 30);
    rates[1] = rate_fixture(2, 1, 4, 10);
    records[2] = intake(&rates[0], 3);
    let mut source_legs = pair(10, 15);
    source_legs[0].code = "1100";
    source_legs[1].code = "4000";
    let source = entry(
        4,
        1,
        10,
        b"average-invoice",
        &source_legs,
        Some((3, &rates[0], None)),
        None,
        None,
    );
    records[3] = source.clone();
    records[4] = intake(&rates[1], 5);
    records.push(payment(
        6,
        20,
        b"payment",
        &component(&source, 0, "1100", true, 10, 15, 20),
        &rates[1],
    ));
    let report = replay_settlements(&records, &rates).unwrap();
    assert_eq!(totals(&report, "1100"), (15, 15));
    assert_eq!(totals(&report, "1000"), (20, 0));
    assert_eq!(totals(&report, "7000"), (0, 5));
}

#[test]
fn a_pending_reservation_is_not_a_carrying_open_item() {
    let (mut records, rates, _) = history(10, 15, (3, 2), (2, 1));
    let mut source_legs = pair(10, 15);
    source_legs[0].code = "1100";
    source_legs[1].code = "4000";
    let pending = entry(
        4,
        2,
        10,
        b"pending",
        &source_legs,
        Some((1, &rates[0], None)),
        None,
        None,
    );
    records[3] = pending.clone();
    records.push(payment(
        6,
        20,
        b"payment",
        &component(&pending, 0, "1100", true, 4, 6, 8),
        &rates[1],
    ));
    assert!(replay_settlements(&records, &rates).is_err());
}

#[test]
fn reinstating_an_undone_payment_cannot_spend_capacity_used_by_another_payment() {
    let (mut records, rates, source) = history(10, 15, (3, 2), (2, 1));
    let effects = component(&source, 0, "1100", true, 4, 6, 8);
    let first = payment(6, 20, b"first", &effects, &rates[1]);
    let undo_effects = swapped(&effects);
    let undo = application_entry(
        7,
        4,
        21,
        b"undo",
        &undo_effects,
        (4, &rates[1], None),
        Some(&first),
    );
    records.extend([first, undo.clone()]);
    records.push(payment(
        8,
        22,
        b"all",
        &component(&source, 0, "1100", true, 10, 15, 20),
        &rates[1],
    ));
    records.push(application_entry(
        9,
        4,
        23,
        b"restore",
        &swapped(&undo_effects),
        (4, &rates[1], None),
        Some(&undo),
    ));
    assert!(replay_settlements(&records, &rates).is_err());
}

/// Goods sold out of a purchase are applied to it: the quantity leg to the
/// quantity bought, the cost leg to what was paid. Only the cost has an amount
/// in the book's currency, so the sale needs no carrying law, whether or not
/// the book also settles a foreign invoice.
#[test]
fn goods_sold_out_of_a_purchase_keep_the_book_verifiable() {
    const SHARE: u32 = 10;
    let plain = |code, debit, unit, native| AppliedLeg {
        leg: TestLeg {
            code,
            debit,
            unit,
            native,
            base: None,
            entity: None,
        },
        applications: Vec::new(),
    };
    // 1900 holds the goods, 2000 is their quantity offset.
    let trade = |seq: u64| {
        let bought = [
            plain("1900", true, SHARE, 10),
            plain("2000", false, SHARE, 10),
            plain("1900", true, 0, 100),
            plain("1000", false, 0, 100),
        ];
        let purchase = applied_entry(seq, 1, 11, b"purchase", &bought, None, None);
        let (identity, digest) = handle(&purchase);
        let mut sold = vec![
            plain("1900", false, SHARE, 4),
            plain("2000", true, SHARE, 4),
            plain("1900", false, 0, 40),
            plain("5000", true, 0, 40),
        ];
        for ordinal in [0u16, 2] {
            let leg = &mut sold[usize::from(ordinal)];
            leg.applications.push(Application {
                identity,
                digest,
                ordinal,
                unit: leg.leg.unit,
                amount: leg.leg.native,
            });
        }
        let sale = applied_entry(seq + 1, 1, 21, b"sale", &sold, None, None);
        (purchase, sale, sold)
    };

    let (mut carried, rates, source) = history(100, 150, (3, 2), (6, 5));
    carried.push(payment(
        6,
        20,
        b"payment",
        &component(&source, 0, "1100", true, 100, 150, 120),
        &rates[1],
    ));
    for (name, mut records, rates) in [
        ("a book in one currency", settlement_schema(), Vec::new()),
        ("a book that settled a foreign invoice", carried, rates),
    ] {
        let net = |records: &[Record], code: &str| {
            let (debits, credits) = totals(&replay_settlements(records, &rates).unwrap(), code);
            debits - credits
        };
        let seq = records.last().unwrap().envelope.commit_seq + 1;
        let (purchase, sale, sold) = trade(seq);
        records.push(purchase);
        let held = net(&records, "1900");
        records.push(sale.clone());
        assert_eq!(held - net(&records, "1900"), 40, "{name}");
        assert_eq!(net(&records, "5000"), 40, "{name}");
        assert_eq!(net(&records, "2000"), 0, "{name}: goods are not money");

        // The exact reversal puts the cost back. One that applies its legs
        // again claims the purchase a second time.
        let back = swapped(&sold);
        let mut reapplied = back.clone();
        for (leg, original) in reapplied.iter_mut().zip(&sold) {
            leg.applications.clone_from(&original.applications);
        }
        let undo = |legs: &[AppliedLeg]| {
            let undo = applied_entry(seq + 2, 4, 22, b"undo", legs, None, Some(&sale));
            [records.clone(), vec![undo]].concat()
        };
        assert_eq!(net(&undo(&back), "1900"), held, "{name}");
        assert_eq!(net(&undo(&back), "5000"), 0, "{name}");
        assert_eq!(
            replay_settlements(&undo(&reapplied), &rates)
                .unwrap_err()
                .predicate,
            "supported_report",
            "{name}"
        );
    }
}

#[test]
fn a_foreign_application_is_refused_even_without_a_carrying_entry() {
    // No entry claims SettlementCarryingBasis or SettlementSpotCarrying, so
    // nothing in the prefix starts a carrying replay. A SpotClose payment
    // that records an application against the invoice's EUR leg still has
    // no source-bound relief and must not pass for want of one.
    let (mut records, mut rates, source) = history(100, 110, (11, 10), (6, 5));
    // The payment date's spot quote takes the settlement quote's slot: the
    // rate closure must be exactly the referenced set.
    rates[1] = rate_fixture(11, 10, 1, 20);
    records[4] = intake(&rates[1], 5);
    let spot = &rates[1];
    // EUR cash received for the whole EUR receivable, both legs valued at
    // the payment date's spot quote (100 EUR at 11/10 is 110).
    let applied = spot_legs(&source, 100, 100, 110);
    let unapplied: Vec<_> = applied
        .iter()
        .cloned()
        .map(|mut leg| {
            leg.applications.clear();
            leg
        })
        .collect();
    let mut plain = records.clone();
    plain.push(application_entry(
        6,
        1,
        20,
        b"spot-payment",
        &unapplied,
        (1, spot, None),
        None,
    ));
    records.push(application_entry(
        6,
        1,
        20,
        b"spot-payment",
        &applied,
        (1, spot, None),
        None,
    ));
    let control = replay_settlements(&plain, &rates);
    assert!(
        control.is_ok(),
        "the same SpotClose payment without an application verifies: {:?}",
        control.err()
    );
    assert_eq!(
        replay_settlements(&records, &rates).unwrap_err().predicate,
        "supported_report"
    );
}

fn route_record(seq: u64) -> Record {
    let mut body = Writer::default();
    body.fixed(b"FA-FX-ROUTES\0")
        .u16(1)
        .i32(0)
        .u32(0)
        .count(1)
        .u128(id("1100"))
        .u128(id("1110"))
        .u128(id("7001"));
    let mut w = prefix(17, 0);
    w.count(0)
        .u8(1)
        .u8(1)
        .u16(14)
        .bytes(&body.buf)
        .count(0)
        .u8(0)
        .bytes(b"fx-routes")
        .u8(3)
        .u16(1)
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

fn route_chart() -> Record {
    let mut chart = Writer::default();
    chart.count(9);
    for (code, typ, unit) in [
        ("1000", 1, 0i64),
        ("1100", 1, 1),
        ("1110", 1, 0),
        ("1900", 1, -1),
        ("2000", 2, 1),
        ("4000", 4, -1),
        ("5000", 5, -1),
        ("7000", 4, 0),
        ("7001", 4, 0),
    ] {
        chart
            .bytes(code.as_bytes())
            .bytes(code.as_bytes())
            .u8(typ)
            .u8(u8::from(matches!(typ, 2..=4)))
            .u8(1)
            .fixed(&unit.to_le_bytes())
            .u8(0);
    }
    schema_record(1, 1, &chart.buf)
}

fn base_adjustment(seq: u64) -> (Record, Vec<TestLeg>) {
    let legs = vec![
        TestLeg {
            code: "1110",
            debit: true,
            unit: 0,
            native: 1,
            base: None,
            entity: None,
        },
        TestLeg {
            code: "7001",
            debit: false,
            unit: 0,
            native: 1,
            base: None,
            entity: None,
        },
    ];
    (
        entry(seq, 7, 20, b"aggregate-adjustment", &legs, None, None, None),
        legs,
    )
}

#[test]
fn dormant_routes_do_not_block_settlement_but_live_aggregate_adjustments_do() {
    let (mut records, rates, source) = history(10, 15, (3, 2), (2, 1));
    records[0] = route_chart();
    records.push(route_record(6));
    let paid = payment(
        7,
        21,
        b"payment",
        &component(&source, 0, "1100", true, 4, 6, 8),
        &rates[1],
    );
    let mut dormant = records.clone();
    dormant.push(paid);
    assert!(replay_settlements(&dormant, &rates).is_ok());
    let (adjustment, legs) = base_adjustment(7);
    records.push(adjustment.clone());
    let paid = payment(
        8,
        21,
        b"payment",
        &component(&source, 0, "1100", true, 4, 6, 8),
        &rates[1],
    );
    let mut live = records.clone();
    live.push(paid);
    assert_eq!(
        replay_settlements(&live, &rates).unwrap_err().predicate,
        "supported_report"
    );
    let reversed: Vec<_> = legs
        .into_iter()
        .map(|mut leg| {
            leg.debit = !leg.debit;
            leg
        })
        .collect();
    records.push(entry(
        8,
        4,
        21,
        b"undo-aggregate",
        &reversed,
        None,
        Some(&adjustment),
        None,
    ));
    records.push(payment(
        9,
        22,
        b"payment",
        &component(&source, 0, "1100", true, 4, 6, 8),
        &rates[1],
    ));
    // A fully undone adjustment restores the source's admissible carrying
    // basis. Its old accounting legs remain in the complete report prefix.
    assert!(replay_settlements(&records, &rates).is_ok());
}

fn with_revaluation_basis(record: &Record, rate: &RateFixture) -> Record {
    let mut basis = Writer::default();
    basis
        .fixed(b"FA-FX-REVALUE\0")
        .u16(1)
        .bytes(b"P1")
        .i32(30)
        .u64(5)
        .u128(id("1100"))
        .u8(0)
        .u128(123)
        .fixed(&[4; 32])
        .fixed(&rate.oid)
        .fixed(&rate.commitment)
        .fixed(&[5; 32]);
    let mut proposal = record.bytes[..record.len].to_vec();
    proposal[2..4].copy_from_slice(&1u16.to_le_bytes());
    let mut w = Writer::default();
    w.fixed(&proposal).count(1).u16(16).bytes(&basis.buf);
    finish(w, record.envelope.commit_seq)
}

#[test]
fn tagged_revaluation_cannot_hide_in_an_at_par_claim_without_declared_routes() {
    let (mut records, rates, source) = history(10, 15, (3, 2), (2, 1));
    records[0] = route_chart();
    let (adjustment, _) = base_adjustment(6);
    let tagged = with_revaluation_basis(&adjustment, &rates[1]);
    records.push(tagged);
    records.push(payment(
        7,
        21,
        b"payment",
        &component(&source, 0, "1100", true, 4, 6, 8),
        &rates[1],
    ));
    // All native and functional totals balance and no route declaration or
    // law2 BaseTotals is present. The authenticated source-basis extension
    // still requires the separate revaluation proof that this format refuses.
    assert_eq!(
        replay_settlements(&records, &rates).unwrap_err().predicate,
        "supported_report"
    );
}

#[test]
fn migrated_receivables_supply_carrying_value_only_after_finalization() {
    let spot = rate_fixture(11, 10, 1, 10);
    let settlement = rate_fixture(3, 2, 4, 20);
    let body = super::migration::body(0, false);
    let run = super::migration::run();
    let mut source_legs = pair(100, 110);
    source_legs[0].code = "1100";
    source_legs[1].code = "4000";
    let source = entry_with_migration(
        5,
        12,
        10,
        b"imported-invoice",
        &source_legs,
        Some((1, &spot, None)),
        None,
        None,
        Some(run),
    );
    let mut records = settlement_schema();
    records.extend([
        intake(&spot, 3),
        super::migration::control(4, 0, run, &body),
        source.clone(),
        super::migration::control(6, 1, run, &body),
        intake(&settlement, 7),
        payment(
            8,
            20,
            b"settle-import",
            &component(&source, 0, "1100", true, 100, 110, 150),
            &settlement,
        ),
    ]);
    let rates = [spot, settlement];
    let bodies = [(3, body.as_slice())];
    let (report, output) = replay_migration_fixture(
        &records,
        Selection::AsOf(30),
        8,
        &book(&[]),
        &rates,
        &bodies,
    )
    .unwrap();
    // Full relief takes the retained 110, while 100 at 3/2 collects 150.
    // The 40 gain is independently determined; no current-rate repricing of
    // the imported carrying amount is allowed.
    assert_eq!(totals(&report, "1100"), (110, 110));
    assert_eq!(totals(&report, "1000"), (150, 0));
    assert_eq!(totals(&report, "1900"), (150, 150));
    assert_eq!(totals(&report, "7000"), (0, 40));
    assert_eq!(totals(&report, "4000"), (0, 110));
    assert_eq!(report.entries, 2);
    assert_eq!(report.watermark, Some(8));
    let verified = super::migration::verify_packed(&records, 8, &rates, &output, &bodies).unwrap();
    assert_eq!(verified.functional_trial_balance, Some(report));
    for mutation in 0..4 {
        let mut altered = records.clone();
        altered.remove(5);
        let known_at = match mutation {
            0 => 8,
            1 => {
                altered.insert(5, super::migration::control(6, 2, run, &body));
                8
            }
            2 => {
                let mut finalization = super::migration::control(8, 1, run, &body);
                finalization.envelope.within_commit_ordinal = 1;
                altered.push(finalization);
                8
            }
            _ => {
                altered.push(super::migration::control(9, 1, run, &body));
                9
            }
        };
        let error = super::migration::verify_packed(&altered, known_at, &rates, &output, &bodies)
            .unwrap_err();
        assert_eq!(
            error.predicate, "functional_carrying",
            "mutation {mutation}: {error}"
        );
    }
}

#[test]
fn carrying_transfer_refuses_forged_base_and_native_amounts_and_accepts_exact_transfer() {
    use crate::report::{CARRYING_TRANSFER_FORMAT, half_even_carrying_relief};

    #[allow(clippy::too_many_arguments)]
    fn encode_ct_basis(
        source: &Record,
        source_ordinal: u16,
        known_at: u64,
        basis_digest: [u8; 32],
        rem_native: i128,
        rem_base: i128,
        moved_native: i128,
        moved_hist: i128,
        moved_val: i128,
        src_val_acct: Option<u128>,
        dst_val_acct: Option<u128>,
    ) -> Vec<u8> {
        let (src_id, src_digest) = handle(source);
        let moved_base = moved_hist + moved_val;
        let mut w = Writer::default();
        w.fixed(CARRYING_TRANSFER_FORMAT)
            .u128(src_id)
            .fixed(&src_digest)
            .u16(source_ordinal)
            .u64(known_at)
            .fixed(&basis_digest)
            .i128(rem_native)
            .i128(rem_base)
            .i128(moved_native)
            .i128(moved_hist)
            .i128(moved_val)
            .i128(moved_base)
            .i128(rem_native - moved_native)
            .i128(rem_base - moved_base);
        match src_val_acct {
            Some(v) => {
                w.u8(1).u128(v);
            }
            None => {
                w.u8(0);
            }
        }
        match dst_val_acct {
            Some(v) => {
                w.u8(1).u128(v);
            }
            None => {
                w.u8(0);
            }
        }
        w.buf
    }

    fn source_carrying_digest(source: &Record, ordinal: u16, effects: &[&Record]) -> [u8; 32] {
        let (src_id, src_digest) = handle(source);
        let mut h = crate::blake3::Hasher::new();
        h.update(b"fa:allocated-carrying-source:v1");
        h.update(&src_id.to_le_bytes());
        h.update(&src_digest);
        h.update(&ordinal.to_le_bytes());
        for eff in effects {
            let (eid, edigest) = handle(eff);
            h.update(&eff.envelope.commit_seq.to_le_bytes());
            h.update(&eid.to_le_bytes());
            h.update(&edigest);
        }
        h.finalize()
    }

    #[allow(clippy::too_many_arguments)]
    fn carrying_transfer_entry(
        seq: u64,
        day: i32,
        key: &[u8],
        source: &Record,
        src_code: &'static str,
        dst_code: &'static str,
        leg_native: i128,
        leg_hist_base: i128,
        val_pair: Option<(&'static str, &'static str, i128)>,
        ext45: Option<&[u8]>,
    ) -> Record {
        let (src_id, src_digest) = handle(source);
        let mut legs = vec![
            TestLeg {
                code: src_code,
                debit: false,
                unit: 1,
                native: leg_native,
                base: Some(leg_hist_base),
                entity: None,
            },
            TestLeg {
                code: dst_code,
                debit: true,
                unit: 1,
                native: leg_native,
                base: Some(leg_hist_base),
                entity: None,
            },
        ];
        let mut base_gross = leg_hist_base;
        let mut unit_totals = vec![(1u32, leg_native)];
        if let Some((src_val, dst_val, moved_val)) = val_pair {
            let val_mag = moved_val.abs();
            let est_debit = moved_val > 0;
            legs.push(TestLeg {
                code: src_val,
                debit: !est_debit,
                unit: 0,
                native: val_mag,
                base: Some(val_mag),
                entity: None,
            });
            legs.push(TestLeg {
                code: dst_val,
                debit: est_debit,
                unit: 0,
                native: val_mag,
                base: Some(val_mag),
                entity: None,
            });
            base_gross += val_mag;
            unit_totals.insert(0, (0u32, val_mag));
        }
        let mut w = prefix_minor(1, 6, day); // schema_minor 1, class 6 Reclassification
        w.count(legs.len());
        for leg in &legs {
            w.u8(u8::from(!leg.debit))
                .u128(id(leg.code))
                .u32(leg.unit)
                .i128(leg.native)
                .u8(1)
                .u32(0)
                .i128(leg.base.unwrap())
                .count(0)
                .u8(0)
                .count(0);
        }
        w.u8(0).count(unit_totals.len());
        for (unit, tot) in unit_totals {
            w.u32(unit).i128(tot).i128(tot);
        }
        w.u8(1)
            .u32(0)
            .i128(base_gross)
            .i128(base_gross)
            .fixed(&valuation::law_oid(12))
            .count(0)
            .u8(0)
            .bytes(key)
            .u8(0)
            .fixed(&[0; 32])
            .u16(1)
            .u128(PRINCIPAL)
            .u8(0)
            .count(0)
            .count(1)
            .u128(src_id)
            .fixed(&src_digest)
            .u8(3) // Reclassifies
            .u16(0)
            .u8(0)
            .count(0)
            .count(0);
        match ext45 {
            Some(bytes) => {
                w.count(1).u16(45).bytes(bytes);
            }
            None => {
                w.count(0);
            }
        }
        finish(w, seq)
    }

    // EUR 100.00 (10_000) invoice carried at 110.00 USD (11_000) via SpotClose 11/10.
    let (mut base_records, rates, source) = history(10_000, 11_000, (11, 10), (6, 5));
    let mut ct_chart = Writer::default();
    ct_chart.count(8);
    for (code, name, typ, normal) in [
        ("1000", "Cash", 1, 0),
        ("1100", "Receivables", 1, 0),
        ("1110", "Receivables B", 1, 0),
        ("1900", "FX conversion", 1, 0),
        ("2000", "Payables", 2, 1),
        ("4000", "Revenue", 4, 1),
        ("5000", "Expense", 5, 0),
        ("7000", "Realized FX", 4, 1),
    ] {
        ct_chart
            .bytes(code.as_bytes())
            .bytes(name.as_bytes())
            .u8(typ)
            .u8(normal)
            .u8(1)
            .fixed(&(-1i64).to_le_bytes())
            .u8(0);
    }
    base_records[0] = schema_record(1, 1, &ct_chart.buf);
    let d0 = source_carrying_digest(&source, 0, &[]);

    let replay_ct = |records: &[Record], rates: &[RateFixture]| {
        let mut reg = spot_definitions();
        reg.carrying_transfer = true;
        replay_registry_fixture(
            records,
            Selection::AsOf(58),
            records.iter().map(|r| r.envelope.commit_seq).max().unwrap(),
            &book(&[]),
            rates,
            &[],
            &reg,
        )
        .map(|(report, _)| report)
    };

    // 1. ProudPond's exact exploit: EUR 100 carried at 110.00 USD moved with 1.00 USD on both legs
    //    (both with forged moved_base=100 AND with honest moved_base=11_000 but leg_base=100).
    let forged_basis = encode_ct_basis(
        &source, 0, 5, d0, 10_000, 11_000, 10_000, 100, 0, None, None,
    );
    let mut rec_forged_basis = base_records.clone();
    rec_forged_basis.push(carrying_transfer_entry(
        6,
        20,
        b"ct-forged-basis",
        &source,
        "1100",
        "1110",
        10_000,
        100,
        None,
        Some(&forged_basis),
    ));
    let err1 = replay_ct(&rec_forged_basis, &rates[..1]).unwrap_err();
    assert_eq!(err1.predicate, "functional_carrying", "{err1}");

    let honest_full_basis = encode_ct_basis(
        &source, 0, 5, d0, 10_000, 11_000, 10_000, 11_000, 0, None, None,
    );
    let mut rec_forged_legs = base_records.clone();
    rec_forged_legs.push(carrying_transfer_entry(
        6,
        20,
        b"ct-forged-legs",
        &source,
        "1100",
        "1110",
        10_000,
        100,
        None,
        Some(&honest_full_basis),
    ));
    let err2 = replay_ct(&rec_forged_legs, &rates[..1]).unwrap_err();
    assert_eq!(err2.predicate, "functional_carrying", "{err2}");

    // 2. Native mismatch: basis says moved_native=5_000 (5_500 USD), legs move 10_000 EUR.
    let half_basis = encode_ct_basis(
        &source, 0, 5, d0, 10_000, 11_000, 5_000, 5_500, 0, None, None,
    );
    let mut rec_bad_native = base_records.clone();
    rec_bad_native.push(carrying_transfer_entry(
        6,
        20,
        b"ct-bad-native",
        &source,
        "1100",
        "1110",
        10_000,
        5_500,
        None,
        Some(&half_basis),
    ));
    let err3 = replay_ct(&rec_bad_native, &rates[..1]).unwrap_err();
    assert_eq!(err3.predicate, "functional_carrying", "{err3}");

    // 3. Missing extension 45 on Law 12 entry is refused.
    let mut rec_no_ext = base_records.clone();
    rec_no_ext.push(carrying_transfer_entry(
        6,
        20,
        b"ct-no-ext",
        &source,
        "1100",
        "1110",
        10_000,
        11_000,
        None,
        None,
    ));
    let err4 = replay_ct(&rec_no_ext, &rates[..1]).unwrap_err();
    assert_eq!(err4.predicate, "functional_carrying", "{err4}");

    // 4. Honest partial (33.33 EUR -> 36.66 USD) + final (66.67 EUR -> 73.34 USD) transfer passes,
    //    and a subsequent settlement on the exhausted source fails!
    let moved1_base = half_even_carrying_relief(11_000, 3_333, 10_000).unwrap();
    assert_eq!(moved1_base, 3_666);
    let b1 = encode_ct_basis(
        &source,
        0,
        5,
        d0,
        10_000,
        11_000,
        3_333,
        moved1_base,
        0,
        None,
        None,
    );
    let ct1 = carrying_transfer_entry(
        6,
        20,
        b"ct-1",
        &source,
        "1100",
        "1110",
        3_333,
        moved1_base,
        None,
        Some(&b1),
    );
    let d1 = source_carrying_digest(&source, 0, &[&ct1]);
    let moved2_base = 11_000 - moved1_base;
    assert_eq!(moved2_base, 7_334);
    let b2 = encode_ct_basis(
        &source,
        0,
        6,
        d1,
        6_667,
        moved2_base,
        6_667,
        moved2_base,
        0,
        None,
        None,
    );
    let ct2 = carrying_transfer_entry(
        7,
        21,
        b"ct-2",
        &source,
        "1100",
        "1110",
        6_667,
        moved2_base,
        None,
        Some(&b2),
    );

    let mut honest = base_records;
    honest.push(ct1);
    honest.push(ct2);
    let report = replay_ct(&honest, &rates[..1]).unwrap();
    assert_eq!(totals(&report, "1100"), (11_000, 11_000));
    assert_eq!(totals(&report, "1110"), (11_000, 0));

    // Trying to settle 1 EUR on the exhausted source after full CarryingTransfer MUST fail.
    let mut double_spend = honest.clone();
    double_spend.push(payment(
        8,
        22,
        b"over-settle",
        &component(&source, 0, "1100", true, 100, 0, 120),
        &rates[1],
    ));
    let err5 = replay_ct(&double_spend, &rates).unwrap_err();
    assert_eq!(err5.predicate, "functional_carrying", "{err5}");

    // 5. Settling the destination item `(ct2, 1)` (66.67 EUR -> 73.34 USD) on "1110" succeeds!
    let ct2_ref = honest.last().unwrap().clone();
    let mut settle_dest = honest;
    settle_dest.push(payment(
        8,
        22,
        b"settle-dest-ct2",
        &component(&ct2_ref, 1, "1110", true, 6_667, 7_334, 8_000),
        &rates[1],
    ));
    let report_after = replay_ct(&settle_dest, &rates).unwrap();
    assert_eq!(totals(&report_after, "1110"), (11_000, 7_334));
}
