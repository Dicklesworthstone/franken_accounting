use super::super::{TraceContext, TraceEntryFacts, VerifiedProcedureParameters};
use super::*;

const BOOK: [u8; 16] = [7; 16];

fn posting(identity: u128, legs: &[(u128, bool, i128)]) -> Entry {
    Entry {
        identity,
        digest: [identity as u8; 32],
        recorded_at: 1,
        effective: Some(30),
        class: 1,
        legs: legs.iter().map(|&(_, _, amount)| (1, amount)).collect(),
        leg_accounts: legs
            .iter()
            .map(|&(account, debit, _)| (account, debit))
            .collect(),
        supersession: Vec::new(),
        settlements: Vec::new(),
        period: None,
        transition: None,
    }
}

fn terms(version: u16, ordinal: u16, status: u8, installments: &[(i32, i128)]) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16(version).u32(1).u16(ordinal).u8(status);
    if status == 2 {
        w.u16(0); // Disputed reason zero is valid in the native model.
    }
    w.count(installments.len());
    for &(due, amount) in installments {
        w.i32(due).i128(amount);
    }
    w.buf
}

fn add_terms(registry: &mut Registry, entry: u128, bytes: Vec<u8>) -> [u8; 32] {
    let context = registry.trace.as_mut().unwrap().cash_flow.as_mut().unwrap();
    let commitment = [entry as u8; 32];
    let oid = document_oid(&BOOK, &commitment);
    context.terms.insert(entry, bytes);
    context.evidence.insert(entry, vec![(oid, commitment, 1)]);
    context.receipts.insert(oid, commitment);
    oid
}

fn registry(entries: &[Entry]) -> Registry {
    let mut context = Context {
        book: BOOK,
        ..Context::default()
    };
    let mut trace = TraceContext::default();
    for entry in entries {
        context
            .settlements
            .insert(entry.identity, vec![Vec::new(); entry.legs.len()]);
        trace.entries.insert(
            entry.identity,
            TraceEntryFacts {
                entities: vec![Vec::new(); entry.legs.len()],
                evidence: BTreeSet::new(),
            },
        );
    }
    trace.cash_flow = Some(context);
    Registry {
        unit_scales: BTreeMap::from([(1, 2)]),
        unit_currencies: BTreeMap::from([(1, 840)]),
        account_types: BTreeMap::from([
            (10, 1),
            (11, 1),
            (12, 1),
            (20, 2),
            (21, 2),
            (30, 3),
            (50, 5),
        ]),
        account_codes: BTreeMap::new(),
        account_roles: BTreeMap::from([
            (10, BTreeSet::from(["cash".into()])),
            (11, BTreeSet::from(["cash".into()])),
        ]),
        leg_parties: BTreeMap::new(),
        entry_facts: BTreeMap::new(),
        trace: Some(trace),
        open_items: None,
        policy_oid: [1; 32],
    }
}

fn fixture() -> (Vec<Entry>, Registry) {
    let entries = vec![
        posting(1, &[(10, true, 1_000), (30, false, 1_000)]),
        posting(2, &[(50, true, 200), (11, false, 200)]),
        posting(3, &[(50, true, 2_000), (20, false, 2_000)]),
        posting(4, &[(20, true, 500), (10, false, 500)]),
        posting(5, &[(50, true, 900), (21, false, 900)]),
    ];
    let mut registry = registry(&entries);
    add_terms(
        &mut registry,
        3,
        terms(1, 1, 1, &[(40, 700), (60, 600), (61, 700)]),
    );
    add_terms(&mut registry, 5, terms(1, 1, 2, &[]));
    registry
        .trace
        .as_mut()
        .unwrap()
        .cash_flow
        .as_mut()
        .unwrap()
        .settlements
        .get_mut(&4)
        .unwrap()[0]
        .push(SettlementRef {
            target: 3,
            digest: [3; 32],
            ordinal: 1,
            unit: 1,
            amount: 500,
        });
    (entries, registry)
}

fn replay(entries: &[Entry], registry: &Registry, horizon: u32) -> Result<Replay, ReportError> {
    replay_if_scheduled(
        &entries.iter().collect::<Vec<_>>(),
        Some(30),
        horizon,
        SameDayOrder::ConservativeOutflowsFirst,
        registry,
    )
    .and_then(|result| result.ok_or_else(|| invalid("fixture did not select scheduled method")))
    .map(|(run, _)| run)
}

#[test]
fn scheduled_liquidity_replays_the_first_unfunded_installment_in_canonical_order() {
    let (entries, registry) = fixture();
    let replay_at = |days| {
        replay_if_scheduled(
            &entries.iter().rev().collect::<Vec<_>>(),
            Some(30),
            days,
            SameDayOrder::ConservativeOutflowsFirst,
            &registry,
        )
        .unwrap()
        .unwrap()
        .1
        .remove(&(1, None))
        .unwrap()
        .envelope
    };
    let earlier = replay_at(29);
    assert_eq!(earlier.first_breach_date, None);
    assert_eq!(earlier.min_headroom_mantissa, 100);
    assert_eq!(earlier.points[1].outflows, 200);
    let path = replay_at(30);
    assert_eq!(path.first_breach_date, Some(60));
    assert_eq!(path.peak_deficit_mantissa, 500);
    assert_eq!(path.points[2].opening_cash, 100);
    assert_eq!(path.points[2].outflows, 600);
    let oid = hash_parts(
        b"fa:solvency-obligation-oid:v1",
        &[
            &3u128.to_le_bytes(),
            &1u16.to_le_bytes(),
            &60i32.to_le_bytes(),
        ],
    );
    assert_eq!(path.triggering_obligation_oid, Some(oid));
    assert_ne!(path.certificate_digest, earlier.certificate_digest);
    let extended = replay_at(31);
    assert_eq!(extended.triggering_obligation_oid, Some(oid));
    assert_eq!(extended.peak_deficit_mantissa, 1_200);
}

#[test]
fn report_maturity_pins_require_every_selected_installment_and_use_unpaid_amounts() {
    use crate::solvency::{InstallmentExpectation, ReportMaturityPin, check_report_maturities};
    let (entries, registry) = fixture();
    let mut scopes = replay_if_scheduled(
        &entries.iter().collect::<Vec<_>>(),
        Some(30),
        30,
        SameDayOrder::EndOfDayNet,
        &registry,
    )
    .unwrap()
    .unwrap()
    .1;
    let oid = |day: i32| {
        hash_parts(
            b"fa:solvency-obligation-oid:v1",
            &[
                &3u128.to_le_bytes(),
                &1u16.to_le_bytes(),
                &day.to_le_bytes(),
            ],
        )
    };
    let maturity = |day| ReportMaturityPin {
        day,
        installment: None,
    };
    let mut pins = BTreeMap::from([(oid(40), maturity(40)), (oid(60), maturity(60))]);
    check_report_maturities(Some(&scopes), &pins).unwrap();
    assert!(check_report_maturities(None, &pins).is_err());
    // A 500 settlement has already reduced the funded 700 installment to 200.
    let installment = |unit, entity, unpaid| ReportMaturityPin {
        day: 40,
        installment: Some(InstallmentExpectation {
            unit,
            entity,
            unpaid,
        }),
    };
    pins.insert(oid(40), installment(1, None, 200));
    check_report_maturities(Some(&scopes), &pins).unwrap();
    for (unpaid, delta) in [(700, 500), (199, -1)] {
        pins.insert(oid(40), installment(1, None, unpaid));
        let error = check_report_maturities(Some(&scopes), &pins).unwrap_err();
        assert_eq!(error.predicate, "solvency_installment_amount");
        assert!(error.message.contains(&format!(
            "observed_unpaid=200 headroom_delta={delta} headroom_from_day=40 headroom_through_day=60"
        )));
    }
    for wrong in [installment(2, None, 200), installment(1, Some(3), 700)] {
        pins.insert(oid(40), wrong);
        let error = check_report_maturities(Some(&scopes), &pins).unwrap_err();
        assert_eq!(error.predicate, "solvency_installment_scope");
        assert!(!error.message.contains("headroom_delta"));
    }
    pins.insert(oid(40), maturity(41));
    let error = check_report_maturities(Some(&scopes), &pins).unwrap_err();
    assert_eq!(error.predicate, "solvency_maturity_tamper");
    assert!(
        error
            .message
            .contains("headroom_delta=-200 headroom_from_day=40 headroom_through_day=40")
    );
    pins.insert(oid(40), maturity(40));
    pins.insert(oid(61), maturity(61));
    assert!(
        check_report_maturities(Some(&scopes), &pins)
            .unwrap_err()
            .message
            .contains("absent")
    );
    pins.remove(&oid(61));
    scopes.insert((2, None), scopes[&(1, None)].clone());
    assert!(
        check_report_maturities(Some(&scopes), &pins)
            .unwrap_err()
            .message
            .contains("ambiguous")
    );
}

#[test]
fn installment_relief_overdrafts_disputes_and_horizon_are_recomputed_exactly() {
    let (mut entries, registry) = fixture();
    let (findings, entry_work, leg_work, comparisons) = replay(&entries, &registry, 30).unwrap();
    assert_eq!((entry_work, leg_work, comparisons), (5, 10, 6));
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    let mut docs = vec![document_oid(&BOOK, &[3; 32]), document_oid(&BOOK, &[5; 32])];
    docs.sort();
    assert_eq!(
        finding.statistic,
        VerifiedProcedureStatistic::ScheduledCashFlowShortfall {
            unit: 1,
            entity: None,
            amount: 500,
            scale: 2,
            accounts: vec![10, 11, 20, 21],
            entries: vec![1, 2, 3, 4, 5],
            documents: docs.clone(),
        }
    );
    assert_eq!(
        (finding.entry, finding.severity, finding.population),
        (None, 3, 5)
    );
    assert_eq!(
        finding.narrative,
        "unit 1 cash-flow insolvent over 30-day horizon (1970-01-31..=1970-03-02): liquid_cash=300, expected_inflows=0, maturing_obligations=800, maturing_commitments=0, deferred_obligations=700, disputed_obligations=900, shortfall=500 (maturity_basis=authenticated_schedule)"
    );
    assert!(replay(&entries, &registry, 9).unwrap().0.is_empty());
    assert_eq!(
        replay(&entries, &registry, 31).unwrap().0[0]
            .statistic
            .value(),
        1_200
    );
    entries.reverse();
    assert_eq!(replay(&entries, &registry, 30).unwrap().0, findings);

    // Citation tags and document widths are native wire facts, not JSON decoration.
    let cites = finding.citation_order();
    assert_eq!(cites.len(), 11);
    assert_eq!(cites[0][0], 3);
    assert_eq!(cites[4][0], 1);
    assert_eq!(cites[9], [&[5][..], &docs[0]].concat());
    assert_eq!(cites[10].len(), 33);
    let mut encoded = Writer::default();
    super::super::finding(
        &mut encoded,
        finding,
        VerifiedProcedureParameters::CashFlowSolvency {
            horizon_days: 30,
            same_day_order: None,
        },
        6,
    )
    .unwrap();
    let mut reader = Reader::new(&encoded.buf);
    assert_eq!(reader.bytes(128, "id").unwrap(), b"solvency.cash_flow_test");
    assert_eq!(reader.u16("version").unwrap(), 6);
    assert_eq!(reader.u8("severity").unwrap(), 3);
    assert_eq!(
        reader.bytes(128, "statistic").unwrap(),
        b"cash_flow_shortfall"
    );
    assert_eq!(reader.i128("amount").unwrap(), 500);
    assert_eq!(reader.u8("scale").unwrap(), 2);
    assert_eq!(reader.u64("population").unwrap(), 5);
    assert_eq!(reader.u32("citations").unwrap(), 11);
}

#[test]
fn legal_entities_never_pool_cash_and_population_remains_global() {
    let (mut entries, mut registry) = fixture();
    for facts in registry.trace.as_mut().unwrap().entries.values_mut() {
        facts.entities = vec![vec![100]; facts.entities.len()];
    }
    let other = posting(6, &[(10, true, 10_000), (30, false, 10_000)]);
    let trace = registry.trace.as_mut().unwrap();
    trace.entries.insert(
        6,
        TraceEntryFacts {
            entities: vec![vec![200]; 2],
            evidence: BTreeSet::new(),
        },
    );
    trace
        .cash_flow
        .as_mut()
        .unwrap()
        .settlements
        .insert(6, vec![Vec::new(); 2]);
    entries.push(other);
    let (findings, entry_work, leg_work, comparisons) = replay(&entries, &registry, 30).unwrap();
    assert_eq!((entry_work, leg_work, comparisons), (6, 12, 7));
    assert_eq!(findings[0].population, 6);
    assert!(matches!(
        findings[0].statistic,
        VerifiedProcedureStatistic::ScheduledCashFlowShortfall {
            entity: Some(100),
            amount: 500,
            ..
        }
    ));
    registry
        .trace
        .as_mut()
        .unwrap()
        .entries
        .get_mut(&1)
        .unwrap()
        .entities[0]
        .clear();
    assert_eq!(
        replay(&entries, &registry, 30).unwrap_err().predicate,
        "procedure_maturity"
    );
}

#[test]
fn missing_schedule_is_refused_until_explicitly_paid_and_still_requires_evidence() {
    let entries = vec![
        posting(1, &[(50, true, 100), (20, false, 100)]),
        posting(2, &[(20, true, 100), (10, false, 100)]),
    ];
    let mut registry = registry(&entries);
    add_terms(&mut registry, 1, terms(1, 1, 3, &[]));
    assert!(
        replay(&entries, &registry, 30).is_err(),
        "a debit alone does not pay a particular obligation"
    );
    registry
        .trace
        .as_mut()
        .unwrap()
        .cash_flow
        .as_mut()
        .unwrap()
        .settlements
        .get_mut(&2)
        .unwrap()[0]
        .push(SettlementRef {
            target: 1,
            digest: [1; 32],
            ordinal: 1,
            unit: 1,
            amount: 100,
        });
    assert!(replay(&entries, &registry, 30).unwrap().0.is_empty());
    registry
        .trace
        .as_mut()
        .unwrap()
        .cash_flow
        .as_mut()
        .unwrap()
        .evidence
        .clear();
    assert_eq!(
        replay(&entries, &registry, 30).unwrap_err().predicate,
        "procedure_maturity"
    );
}

#[test]
fn debit_terms_choose_schedule_without_becoming_inflows_and_unselected_terms_do_not() {
    let entries = vec![
        posting(1, &[(12, true, 1_000), (30, false, 1_000)]),
        posting(2, &[(50, true, 500), (20, false, 500)]),
    ];
    let mut registry = registry(&entries);
    add_terms(&mut registry, 1, terms(2, 0, 1, &[(40, 1_000)]));
    assert!(replay(&entries[..1], &registry, 30).unwrap().0.is_empty());
    assert!(
        replay(&entries, &registry, 30).is_err(),
        "receivable terms cannot cover an unscheduled liability"
    );
    add_terms(&mut registry, 2, terms(1, 1, 1, &[(40, 500)]));
    assert_eq!(
        replay(&entries, &registry, 30).unwrap().0[0]
            .statistic
            .value(),
        500
    );
    let context = registry.trace.as_mut().unwrap().cash_flow.as_mut().unwrap();
    context.terms.remove(&2);
    context.terms.insert(99, vec![255]); // A future/cancelled declaration is never decoded.
    let selected = [&entries[1]];
    assert!(
        replay_if_scheduled(
            &selected,
            Some(30),
            30,
            SameDayOrder::ConservativeOutflowsFirst,
            &registry
        )
        .unwrap()
        .is_none()
    );
}

fn intake(commit_seq: u64, oid: [u8; 32], commitment: [u8; 32]) -> (LeafEnvelope, Vec<u8>) {
    // The envelope layer independently validates complete canonical receipt bodies.
    // This fixture isolates the already-validated fields consumed at this boundary.
    let mut w = Writer::default();
    w.u16(1)
        .fixed(&BOOK)
        .fixed(&oid)
        .u32(0)
        .fixed(&[0; 32])
        .u8(1)
        .u8(1)
        .u128(8)
        .u128(9)
        .fixed(&commitment);
    (
        LeafEnvelope {
            kind: KIND_IMPORT_RECEIPT,
            book_id: BOOK,
            branch_id: [0; 16],
            commit_seq,
            within_commit_ordinal: 0,
            record_digest: [0; 32],
            class: 0,
            effective_day: None,
            account_vids: Vec::new(),
            unit_ids: Vec::new(),
        },
        w.buf,
    )
}

#[test]
fn document_evidence_requires_one_exact_intake_at_original_frontier() {
    let commitment = [4; 32];
    let oid = document_oid(&BOOK, &commitment);
    let (first, bytes) = intake(3, oid, commitment);
    let (later, later_bytes) = intake(9, oid, commitment);
    let envelopes = [first.clone(), later];
    let records = [
        (bytes.len(), bytes.as_slice()),
        (later_bytes.len(), later_bytes.as_slice()),
    ];
    let attach = |mut context: Context| {
        context.evidence.insert(1, vec![(oid, commitment, 1)]);
        context
    };
    assert_eq!(
        attach(Context::from_source(BOOK, 3, &envelopes, &records).unwrap())
            .documents(1)
            .unwrap(),
        [oid]
    );
    assert!(
        attach(Context::from_source(BOOK, 2, &envelopes, &records).unwrap())
            .documents(1)
            .is_err()
    );
    assert!(
        attach(Context::from_source(BOOK, 9, &envelopes, &records).unwrap())
            .documents(1)
            .is_err()
    );
    let mut wrong = attach(Context::from_source(BOOK, 3, &envelopes, &records).unwrap());
    wrong.evidence.get_mut(&1).unwrap()[0].1[0] ^= 1;
    assert!(wrong.documents(1).is_err());
    let (wrong_receipt, wrong_bytes) = intake(3, oid, [5; 32]);
    assert!(
        attach(
            Context::from_source(
                BOOK,
                3,
                &[wrong_receipt],
                &[(wrong_bytes.len(), wrong_bytes.as_slice())]
            )
            .unwrap()
        )
        .documents(1)
        .is_err()
    );
    let mut foreign = first;
    foreign.book_id = [8; 16];
    assert!(Context::from_source(BOOK, 3, &[foreign], &records[..1]).is_err());
}

#[test]
fn malformed_terms_overapplied_settlements_overflow_and_large_citations_refuse() {
    let (entries, mut registry) = fixture();
    let original = registry.trace.as_ref().unwrap().cash_flow.clone().unwrap();
    let context = registry.trace.as_mut().unwrap().cash_flow.as_mut().unwrap();
    context.settlements.get_mut(&4).unwrap()[0][0].amount = 2_001;
    assert!(replay(&entries, &registry, 30).is_err());
    registry.trace.as_mut().unwrap().cash_flow = Some(original.clone());
    registry
        .trace
        .as_mut()
        .unwrap()
        .cash_flow
        .as_mut()
        .unwrap()
        .terms
        .insert(3, terms(1, 1, 1, &[(40, 1_999)]));
    assert!(replay(&entries, &registry, 30).is_err());
    registry.trace.as_mut().unwrap().cash_flow = Some(original);
    assert!(replay(&entries, &registry, 0).is_err());
    assert!(replay(&entries, &registry, u32::MAX).is_err());
    let mut large = entries.clone();
    large[0].legs[0].1 = i128::MAX;
    large[0].legs[1].1 = i128::MAX;
    large[1].leg_accounts[0] = (30, false);
    large[1].leg_accounts[1].1 = true;
    assert_eq!(
        replay(&large, &registry, 30).unwrap_err().predicate,
        "procedure_arithmetic"
    );

    let context = registry.trace.as_mut().unwrap().cash_flow.as_mut().unwrap();
    let refs = context.evidence.get_mut(&3).unwrap();
    for n in 0..MAX_CITES {
        let mut commitment = [42; 32];
        commitment[..8].copy_from_slice(&(n as u64).to_le_bytes());
        let oid = document_oid(&BOOK, &commitment);
        context.receipts.insert(oid, commitment);
        refs.push((oid, commitment, 1));
    }
    assert_eq!(
        replay(&entries, &registry, 30).unwrap_err().predicate,
        "bounded_input"
    );
}
