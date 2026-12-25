//! Unit tests for cash-flow and balance-sheet solvency procedures.

use std::collections::BTreeMap;

use fa_journal::AccountRoleSpec;
use fa_journal::genesis::{BookContext, UnitPolicy};
use fa_journal::rows::AccountRow;
use fa_model::{
    ControlPayload, EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable, EvidenceRef, Id128,
    LegPayload, Oid, SealKey, Settlement, SymbolTable, account_vid,
};
use fa_money::{Amount, Side, UnitRegistry};
use fa_time::{DateDay, FiscalCalendar};
use fgdb_types::{CommitSeq, VId};

use super::{
    AuthenticatedObligationSchedule, AuthenticatedValuationSchedule, CashFlowPosition,
    CovenantFloor, CreditLineFacility, DeclaredCommitment, DeclaredValuationInput, ExpectedInflow,
    InlineObligationTerms, InlineValuationTerms, LIQUIDITY_ENVELOPE_FORMAT, ObligationInstallment,
    ObligationStatus, SCHEDULE_SCHEMA_VERSION, SameDayOrder, ScheduledCashInflow,
    ScheduledCashOutflow, ScheduledObligation, ValuationApplicabilityLaw, ValuationBasisLaw,
    ValuationSubject, checked_horizon_end, evaluate_balance_sheet_solvency,
    evaluate_cash_flow_solvency, evaluate_liquidity_envelope, run_unscheduled_book_screen,
    schedule_from_inline_extensions, valuation_schedule_from_inline_extensions,
};
use crate::{
    Cite, Coordinate, LanternError, MAX_CITES, Meter, Params, Snapshot, SnapshotEntry, run_over,
};

fn day(y: i32, m: u8, d: u8) -> DateDay {
    DateDay::from_ymd(y, m, d).unwrap()
}

fn test_fixture(as_of: DateDay) -> (Snapshot, BookContext, VId, VId, Oid) {
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let book_id = Id128([0x5a; 16]);
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([0x44; 32]),
        symbols: SymbolTable::compiled(),
    };
    let cash_vid = account_vid(book_id, "1000");
    let ap_vid = account_vid(book_id, "2000");
    let exp_vid = account_vid(book_id, "6000");

    let mut accounts = BTreeMap::new();
    for (vid, code, name, account_type, normal_balance) in [
        (cash_vid, "1000", "Operating Cash", 1u8, 0u8),
        (ap_vid, "2000", "Accounts Payable", 2u8, 1u8),
        (exp_vid, "6000", "Operating Expense", 5u8, 0u8),
    ] {
        accounts.insert(
            vid,
            AccountRow {
                vid,
                code: code.into(),
                name: name.into(),
                account_type,
                normal_balance,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                created_at: CommitSeq(1),
                limit: None,
            },
        );
    }

    let role_payload = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::SCHEMA_CONTROL,
        effective_date: day(2026, 1, 1),
        document_date: None,
        description: Erasable::seal(
            &"assign cash role".to_string(),
            None,
            &book.seal_key,
            [1; 32],
            [1; 24],
        ),
        effective_period: None,
        unit_totals: Vec::new(),
        legs: Vec::new(),
        control: Some(ControlPayload::SchemaChange {
            kind: fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE,
            canonical_bytes: AccountRoleSpec {
                account: cash_vid,
                role: "cash".into(),
                assigned: true,
            }
            .encode()
            .unwrap(),
        }),
        base_totals: None,
        idempotency_key: b"role-cash".to_vec(),
        origin: EntryOrigin::Control {
            control_kind: fa_model::ControlKind::CHART_INSTALL,
            spec_body_digest: [1; 32],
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
    let role_entry = SnapshotEntry {
        vid: VId(1),
        entry: role_payload.seal(Vec::new(), None).unwrap(),
        recorded_at: CommitSeq(1),
        period: String::new(),
        approvals: Vec::new(),
    };

    let doc_oid = fa_journal::evidence::document_oid(book_id, &[0xaa; 32]);
    let mut documents = BTreeMap::new();
    documents.insert(
        doc_oid,
        crate::snapshot::SnapshotDocument {
            kind: 1,
            grade: 1,
            uploader: VId(7),
            connector_signed: false,
        },
    );

    let mut snapshot = Snapshot {
        coordinate: Coordinate {
            book_id,
            known_at: CommitSeq(50),
            effective_through: Some(as_of),
        },
        entries: vec![role_entry],
        accounts,
        roles: fa_journal::AccountRoles::default(),
        periods: BTreeMap::new(),
        transitions: BTreeMap::new(),
        open_items_as_of: None,
        rea: fa_journal::rea::ReaSnapshot {
            known_at: CommitSeq(50),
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
        documents,
        supplements: BTreeMap::new(),
        bank_reconciliations: None,
        bank_transfers: None,
        time_zone_policy: None,
        inputs_digest: [0x22; 32],
    };
    snapshot.fold_roles().unwrap();
    (snapshot, book, cash_vid, ap_vid, doc_oid)
}

fn make_posting(
    book: &BookContext,
    vid: VId,
    eff: DateDay,
    class: EntryClass,
    legs: Vec<LegPayload>,
    extensions: Vec<(u16, Vec<u8>)>,
    doc_oid: Oid,
) -> SnapshotEntry {
    make_superseding_posting(book, vid, eff, class, legs, extensions, doc_oid, Vec::new())
}

/// A Reversal of `target` effective `eff`: its legs on opposite sides.
fn make_reversal(
    book: &BookContext,
    vid: VId,
    eff: DateDay,
    target: &SnapshotEntry,
    doc_oid: Oid,
) -> SnapshotEntry {
    let legs = target
        .entry
        .proposal
        .legs
        .iter()
        .map(|leg| {
            let side = match leg.side {
                Side::Debit => Side::Credit,
                Side::Credit => Side::Debit,
            };
            LegPayload::simple(side, leg.account_ref, leg.amount)
        })
        .collect();
    make_superseding_posting(
        book,
        vid,
        eff,
        EntryClass::REVERSAL,
        legs,
        Vec::new(),
        doc_oid,
        vec![fa_model::Supersession {
            target: EntryRef {
                vid: target.vid,
                entry_digest: target.entry.entry_digest,
            },
            kind: fa_model::SupersessionKind::Reverses,
            reason_code: 1,
        }],
    )
}

#[allow(clippy::too_many_arguments)]
fn make_superseding_posting(
    book: &BookContext,
    vid: VId,
    eff: DateDay,
    class: EntryClass,
    legs: Vec<LegPayload>,
    extensions: Vec<(u16, Vec<u8>)>,
    doc_oid: Oid,
    supersession: Vec<fa_model::Supersession>,
) -> SnapshotEntry {
    let seq = u64::try_from(vid.0).unwrap();
    let payload = EntryPayload {
        schema_minor: if extensions.is_empty() {
            0
        } else {
            fa_model::entry::EXTENSIONS_MINOR
        },
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class,
        effective_date: eff,
        document_date: Some(eff),
        description: Erasable::seal(
            &"posting".to_string(),
            None,
            &book.seal_key,
            [2; 32],
            [2; 24],
        ),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: seq.to_le_bytes().to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([2; 32]),
            intent_kind: 1,
        },
        principal_ref: VId(7),
        session_ref: None,
        evidence: vec![EvidenceRef {
            document_oid: doc_oid,
            doc_commit: [0xaa; 32],
            role: 1,
        }],
        supersession,
        pending: (class == EntryClass::PENDING).then_some(fa_model::Pending {
            timeout_ns: None,
            resolution_of: None,
            disposition: None,
        }),
        external_ids: Vec::new(),
        extensions,
        tags: Vec::new(),
    };
    SnapshotEntry {
        vid,
        entry: payload.seal(Vec::new(), None).unwrap(),
        recorded_at: CommitSeq(seq),
        period: "2026-01".into(),
        approvals: Vec::new(),
    }
}

#[test]
fn unscheduled_cash_flow_screen_uses_one_as_of_for_cash_and_liabilities() {
    let as_of = day(2026, 4, 30);
    for (payment_day, expected_cash, expected_liabilities, expected_population) in [
        (day(2026, 4, 29), 0, 200, 5),
        (as_of, 0, 200, 5),
        (day(2026, 5, 1), 200, 400, 3),
        (day(2026, 5, 30), 200, 400, 3),
        (day(2026, 6, 1), 200, 400, 3),
    ] {
        let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
        let usd = book.units.lookup("USD").unwrap();
        let expense = account_vid(book.book_id, "6000");
        snapshot.entries.push(make_posting(
            &book,
            VId(10),
            day(2026, 4, 1),
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, cash, Amount::new(usd, 200)),
                LegPayload::simple(Side::Credit, expense, Amount::new(usd, 200)),
            ],
            Vec::new(),
            document,
        ));
        for vid in [VId(20), VId(21)] {
            snapshot.entries.push(make_posting(
                &book,
                vid,
                day(2026, 4, 2),
                EntryClass::ORIGINAL,
                vec![
                    LegPayload::simple(Side::Debit, expense, Amount::new(usd, 200)),
                    LegPayload::simple(Side::Credit, payable, Amount::new(usd, 200)),
                ],
                Vec::new(),
                document,
            ));
        }
        let invoice = &snapshot.entries[2];
        let mut payment = LegPayload::simple(Side::Debit, payable, Amount::new(usd, 200));
        payment.settles.push(Settlement {
            target: EntryRef {
                vid: invoice.vid,
                entry_digest: invoice.entry.entry_digest,
            },
            ordinal: 1,
            amount: Amount::new(usd, 200),
        });
        snapshot.entries.push(make_posting(
            &book,
            VId(30),
            payment_day,
            EntryClass::ORIGINAL,
            vec![
                payment,
                LegPayload::simple(Side::Credit, cash, Amount::new(usd, 200)),
            ],
            Vec::new(),
            document,
        ));

        // Cash 200 against liabilities 400 is short by 200. Paying one debt
        // spends the same 200 of cash: it cannot eliminate that shortfall,
        // whether the payment is already effective or lies after the cutoff.
        let procedure = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
        let report = run_over(&snapshot, &book, &procedure).unwrap();
        assert_eq!(report.findings.len(), 1, "payment on {payment_day}");
        let finding = &report.findings[0];
        assert_eq!(finding.statistic.value, 200);
        assert_eq!(finding.statistic.population, expected_population);
        assert!(
            finding
                .narrative
                .contains(&format!("liquid_cash={expected_cash},"))
        );
        assert!(
            finding
                .narrative
                .contains(&format!("book_liabilities={expected_liabilities},"))
        );
        assert!(
            finding
                .narrative
                .contains("no contractual maturity conclusion")
        );
        assert_eq!(
            finding.cites.contains(&Cite::Entry(VId(30))),
            payment_day <= as_of,
        );
        assert!(
            crate::witness::determinism(&snapshot, &book, &procedure)
                .unwrap()
                .deterministic()
        );
    }
}

#[test]
fn unscheduled_cash_flow_screen_ignores_future_liabilities_and_reversals() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let expense = account_vid(book.book_id, "6000");
    let funding = make_posting(
        &book,
        VId(10),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(usd, 100)),
            LegPayload::simple(Side::Credit, expense, Amount::new(usd, 100)),
        ],
        Vec::new(),
        document,
    );
    let liability = make_posting(
        &book,
        VId(20),
        day(2026, 4, 2),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, expense, Amount::new(usd, 200)),
            LegPayload::simple(Side::Credit, payable, Amount::new(usd, 200)),
        ],
        Vec::new(),
        document,
    );
    snapshot.entries.extend([funding, liability.clone()]);
    let procedure = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
    let original = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(original.findings.len(), 1);
    assert_eq!(original.findings[0].statistic.value, 100);

    snapshot.entries.push(make_reversal(
        &book,
        VId(30),
        day(2026, 5, 1),
        &liability,
        document,
    ));
    let reversed_later = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(reversed_later.findings, original.findings);

    snapshot.entries.push(make_posting(
        &book,
        VId(40),
        day(2026, 5, 2),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, expense, Amount::new(usd, 500)),
            LegPayload::simple(Side::Credit, payable, Amount::new(usd, 500)),
        ],
        Vec::new(),
        document,
    ));
    let new_liability_later = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(new_liability_later.findings, original.findings);

    // Once the coordinate reaches the reversal, the original obligation is
    // gone. Reaching the new borrowing then exposes that debt in the screen.
    snapshot.coordinate.effective_through = Some(day(2026, 5, 1));
    assert!(
        run_over(&snapshot, &book, &procedure)
            .unwrap()
            .findings
            .is_empty()
    );
    snapshot.coordinate.effective_through = Some(day(2026, 5, 2));
    let current = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(current.findings.len(), 1);
    assert_eq!(current.findings[0].statistic.value, 400);
}

#[test]
fn unscheduled_cash_nets_overdrafts_like_a_single_entity_schedule() {
    let as_of = day(2026, 4, 30);
    for (other_side, other_amount, expected_cash, expected_shortfall) in [
        (Side::Credit, 90, 10, 40),
        (Side::Credit, 110, 0, 50),
        (Side::Debit, 20, 120, 0),
    ] {
        let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
        let usd = book.units.lookup("USD").unwrap();
        let expense = account_vid(book.book_id, "6000");
        let other_cash = account_vid(book.book_id, "1010");
        let mut account = snapshot.accounts[&cash].clone();
        account.vid = other_cash;
        account.code = "1010".into();
        account.name = "Second cash account".into();
        snapshot.accounts.insert(other_cash, account);
        let mut role = snapshot.entries[0].entry.proposal.clone();
        role.idempotency_key = b"role-other-cash".to_vec();
        role.control = Some(ControlPayload::SchemaChange {
            kind: fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE,
            canonical_bytes: AccountRoleSpec {
                account: other_cash,
                role: "cash".into(),
                assigned: true,
            }
            .encode()
            .unwrap(),
        });
        snapshot.entries.push(SnapshotEntry {
            vid: VId(2),
            entry: role.seal(Vec::new(), None).unwrap(),
            recorded_at: CommitSeq(2),
            period: String::new(),
            approvals: Vec::new(),
        });
        snapshot.fold_roles().unwrap();
        let opposite = match other_side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
        for (vid, legs) in [
            (
                VId(10),
                vec![
                    LegPayload::simple(Side::Debit, cash, Amount::new(usd, 100)),
                    LegPayload::simple(Side::Credit, expense, Amount::new(usd, 100)),
                ],
            ),
            (
                VId(20),
                vec![
                    LegPayload::simple(other_side, other_cash, Amount::new(usd, other_amount)),
                    LegPayload::simple(opposite, expense, Amount::new(usd, other_amount)),
                ],
            ),
            (
                VId(30),
                vec![
                    LegPayload::simple(Side::Debit, expense, Amount::new(usd, 50)),
                    LegPayload::simple(Side::Credit, payable, Amount::new(usd, 50)),
                ],
            ),
        ] {
            snapshot.entries.push(make_posting(
                &book,
                vid,
                as_of,
                EntryClass::ORIGINAL,
                legs,
                Vec::new(),
                document,
            ));
        }
        let procedure = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
        let screen = run_over(&snapshot, &book, &procedure).unwrap();
        assert_eq!(screen.version, 7);
        assert_eq!(screen.findings.len(), usize::from(expected_shortfall > 0));
        if expected_shortfall > 0 {
            let finding = &screen.findings[0];
            assert_eq!(finding.statistic.value, expected_shortfall);
            assert!(finding.cites.contains(&Cite::Account(other_cash)));
            assert!(finding.cites.contains(&Cite::Entry(VId(20))));
            assert!(
                finding
                    .narrative
                    .contains(&format!("liquid_cash={expected_cash},"))
            );
            assert!(
                finding
                    .narrative
                    .contains("maturity_basis=unscheduled_book_liability_screen")
            );
        }

        let schedule = AuthenticatedObligationSchedule {
            schema_version: SCHEDULE_SCHEMA_VERSION,
            book_id: book.book_id,
            known_at: snapshot.coordinate.known_at,
            as_of,
            unit_filter: None,
            entity_filter: None,
            obligations: vec![ScheduledObligation {
                entry: VId(30),
                ordinal: 1,
                account: payable,
                unit: usd,
                entity: None,
                status: ObligationStatus::Contractual,
                installments: vec![ObligationInstallment {
                    due_date: day(2026, 5, 1),
                    amount: 50,
                }],
                evidence_refs: vec![EvidenceRef {
                    document_oid: document,
                    doc_commit: [0xaa; 32],
                    role: 1,
                }],
            }],
            commitments: Vec::new(),
            expected_inflows: Vec::new(),
        };
        let mut meter = Meter::new(crate::cutoff::SolvencyCashFlowTest::ID, None, None);
        let authenticated = evaluate_cash_flow_solvency(
            crate::cutoff::SolvencyCashFlowTest::ID,
            &snapshot,
            &book,
            30,
            &schedule,
            &mut meter,
        )
        .unwrap();
        let unit = &authenticated.units[&(usd.0, None)];
        assert_eq!(unit.liquid_cash, expected_cash);
        assert_eq!(unit.shortfall, expected_shortfall);
        assert!(
            crate::witness::determinism(&snapshot, &book, &procedure)
                .unwrap()
                .deterministic()
        );
    }
}

#[test]
fn unscheduled_cash_preserves_entity_deficits_and_contributing_citations() {
    let as_of = day(2026, 4, 30);
    let entity_a = VId(70);
    let entity_b = VId(71);
    for other_is_cash in [true, false] {
        let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
        let usd = book.units.lookup("USD").unwrap();
        let expense = account_vid(book.book_id, "6000");
        for (vid, entity, debit, credit, amount) in [
            (VId(10), entity_a, cash, expense, 100),
            (VId(20), entity_a, expense, payable, 400),
            (
                VId(30),
                entity_b,
                if other_is_cash { cash } else { payable },
                expense,
                500,
            ),
        ] {
            let mut legs = vec![
                LegPayload::simple(Side::Debit, debit, Amount::new(usd, amount)),
                LegPayload::simple(Side::Credit, credit, Amount::new(usd, amount)),
            ];
            for leg in &mut legs {
                leg.dimension_set
                    .push((fa_model::LEGAL_ENTITY_DIMENSION, entity));
            }
            snapshot.entries.push(make_posting(
                &book,
                vid,
                as_of,
                EntryClass::ORIGINAL,
                legs,
                Vec::new(),
                document,
            ));
        }
        let procedure = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
        let current = run_over(&snapshot, &book, &procedure).unwrap();
        assert_eq!(current.version, 7);
        assert_eq!(current.findings.len(), 1);
        let finding = &current.findings[0];
        assert_eq!(finding.statistic.value, 300);
        assert_eq!(finding.statistic.population, 2);
        assert!(
            finding
                .narrative
                .contains(&format!("legal_entity={:032x}", entity_a.0))
        );
        assert!(
            finding
                .narrative
                .contains("liquid_cash=100, book_liabilities=400")
        );
        assert!(finding.cites.contains(&Cite::Entry(VId(10))));
        assert!(finding.cites.contains(&Cite::Entry(VId(20))));
        assert!(!finding.cites.contains(&Cite::Entry(VId(30))));
        assert!(finding.cites.contains(&Cite::Account(cash)));
        assert!(finding.cites.contains(&Cite::Account(payable)));

        // The published v5 whole-book screen remains executable verbatim.
        // Both B's cash and B's debit balance on the shared payable account
        // could cover A under that deliberately broader interpretation.
        let legacy = crate::cutoff::SolvencyCashFlowTest::retained(
            Params::defaults(crate::cutoff::SolvencyCashFlowTest::ID).unwrap(),
            5,
        )
        .unwrap();
        let old = run_over(&snapshot, &book, &legacy).unwrap();
        assert_eq!(old.version, 5);
        assert!(old.findings.is_empty());

        let schedule = AuthenticatedObligationSchedule {
            schema_version: SCHEDULE_SCHEMA_VERSION,
            book_id: book.book_id,
            known_at: snapshot.coordinate.known_at,
            as_of,
            unit_filter: None,
            entity_filter: None,
            obligations: vec![ScheduledObligation {
                entry: VId(20),
                ordinal: 1,
                account: payable,
                unit: usd,
                entity: Some(entity_a),
                status: ObligationStatus::Contractual,
                installments: vec![ObligationInstallment {
                    due_date: day(2026, 5, 1),
                    amount: 400,
                }],
                evidence_refs: vec![EvidenceRef {
                    document_oid: document,
                    doc_commit: [0xaa; 32],
                    role: 1,
                }],
            }],
            commitments: Vec::new(),
            expected_inflows: Vec::new(),
        };
        let mut meter = Meter::new(crate::cutoff::SolvencyCashFlowTest::ID, None, None);
        let scheduled = evaluate_cash_flow_solvency(
            crate::cutoff::SolvencyCashFlowTest::ID,
            &snapshot,
            &book,
            30,
            &schedule,
            &mut meter,
        )
        .unwrap();
        let unit = &scheduled.units[&(usd.0, Some(entity_a))];
        assert_eq!(unit.liquid_cash, 100);
        assert_eq!(unit.shortfall, finding.statistic.value);
        assert!(
            crate::witness::determinism(&snapshot, &book, &procedure)
                .unwrap()
                .deterministic()
        );
    }
}

#[test]
fn unscheduled_cash_normalizes_only_unambiguous_entity_scopes() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let expense = account_vid(book.book_id, "6000");
    for (vid, debit, credit, amount) in [
        (VId(10), cash, expense, 100),
        (VId(20), expense, payable, 400),
    ] {
        snapshot.entries.push(make_posting(
            &book,
            vid,
            as_of,
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, debit, Amount::new(usd, amount)),
                LegPayload::simple(Side::Credit, credit, Amount::new(usd, amount)),
            ],
            Vec::new(),
            document,
        ));
    }
    let procedure = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
    let unassigned = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(unassigned.findings[0].statistic.value, 300);
    assert!(
        unassigned.findings[0]
            .narrative
            .contains("legal_entity=unassigned")
    );
    let tag = |entry: &mut SnapshotEntry, entity| {
        let mut proposal = entry.entry.proposal.clone();
        for leg in &mut proposal.legs {
            leg.dimension_set
                .push((fa_model::LEGAL_ENTITY_DIMENSION, entity));
        }
        entry.entry = proposal.seal(Vec::new(), None).unwrap();
    };
    let entity_a = VId(70);
    let entity_b = VId(71);
    tag(&mut snapshot.entries[1], entity_a);
    let sole = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(sole.findings[0].statistic, unassigned.findings[0].statistic);
    assert_eq!(sole.findings[0].cites, unassigned.findings[0].cites);
    assert!(
        sole.findings[0]
            .narrative
            .contains(&format!("legal_entity={:032x}", entity_a.0))
    );

    tag(&mut snapshot.entries[2], entity_b);
    let separate = run_over(&snapshot, &book, &procedure).unwrap();
    assert_eq!(separate.findings[0].statistic.value, 400);
    assert!(!separate.findings[0].cites.contains(&Cite::Entry(VId(10))));
    snapshot.entries.push(make_posting(
        &book,
        VId(30),
        as_of,
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(usd, 1)),
            LegPayload::simple(Side::Credit, expense, Amount::new(usd, 1)),
        ],
        Vec::new(),
        document,
    ));
    assert!(matches!(
        run_over(&snapshot, &book, &procedure),
        Err(LanternError::Overflow("missing money-flow legal entity"))
    ));
}

#[test]
fn receivable_maturity_never_becomes_a_debt_or_an_assumed_cash_receipt() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash_vid, ap_vid, doc_oid) = test_fixture(as_of);
    let ar_vid = account_vid(book.book_id, "1100");
    let usd = book.units.lookup("USD").unwrap();
    snapshot.accounts.insert(
        ar_vid,
        AccountRow {
            vid: ar_vid,
            code: "1100".into(),
            name: "Accounts Receivable".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            created_at: CommitSeq(1),
            limit: None,
        },
    );
    // A balanced mixed book has 100 cash, 600 receivable and 700 payable.
    // Both contractual schedules mature inside the same 30-day horizon.
    let legs = vec![
        LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 100)),
        LegPayload::simple(Side::Debit, ar_vid, Amount::new(usd, 600)),
        LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 700)),
    ];
    let terms = vec![
        InlineObligationTerms {
            ordinal: 1,
            status: ObligationStatus::Contractual,
            installments: vec![ObligationInstallment {
                due_date: day(2026, 5, 20),
                amount: 600,
            }],
        },
        InlineObligationTerms {
            ordinal: 2,
            status: ObligationStatus::Contractual,
            installments: vec![ObligationInstallment {
                due_date: day(2026, 5, 20),
                amount: 700,
            }],
        },
    ];
    snapshot.entries.push(make_posting(
        &book,
        VId(10),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        legs.clone(),
        vec![InlineObligationTerms::to_extension_for_legs(&terms, &legs).unwrap()],
        doc_oid,
    ));
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let schedule = schedule_from_inline_extensions(procedure, &snapshot, as_of)
        .unwrap()
        .unwrap();
    assert_eq!(schedule.obligations.len(), 1);
    assert_eq!(schedule.obligations[0].account, ap_vid);
    assert_eq!(schedule.obligations[0].ordinal, 2);
    assert!(schedule.expected_inflows.is_empty());
    let mut meter = Meter::new(procedure, None, None);
    let report =
        evaluate_cash_flow_solvency(procedure, &snapshot, &book, 30, &schedule, &mut meter)
            .unwrap();
    let unit = &report.units[&(usd.0, None)];
    assert_eq!(unit.liquid_cash, 100);
    assert_eq!(unit.maturing_obligations, 700);
    assert_eq!(unit.expected_inflows, 0);
    assert_eq!(unit.shortfall, 600);

    // An independently supplied schedule also cannot classify a receivable
    // as a liability, even when it carries genuine maturity and evidence.
    let mut forged = schedule.clone();
    let mut receivable = forged.obligations[0].clone();
    receivable.ordinal = 1;
    receivable.account = ar_vid;
    receivable.installments[0].amount = 600;
    forged.obligations.push(receivable);
    assert!(matches!(
        evaluate_cash_flow_solvency(
            procedure,
            &snapshot,
            &book,
            30,
            &forged,
            &mut meter,
        ),
        Err(LanternError::Parameter { message, .. })
            if message.contains("does not match any liability leg")
    ));

    // Having an AR schedule does not excuse an omitted AP schedule.
    *snapshot.entries.last_mut().unwrap() = make_posting(
        &book,
        VId(10),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        legs.clone(),
        vec![InlineObligationTerms::to_extension_for_legs(&terms[..1], &legs).unwrap()],
        doc_oid,
    );
    let incomplete = schedule_from_inline_extensions(procedure, &snapshot, as_of)
        .unwrap()
        .unwrap();
    assert!(incomplete.obligations.is_empty());
    assert!(incomplete.expected_inflows.is_empty());
    assert!(matches!(
        evaluate_cash_flow_solvency(
            procedure,
            &snapshot,
            &book,
            30,
            &incomplete,
            &mut meter,
        ),
        Err(LanternError::Parameter { message, .. })
            if message.contains("incomplete obligation schedule")
    ));
}

#[test]
fn debit_maturity_is_neither_a_liability_nor_a_forecast_inflow() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let expense = account_vid(book.book_id, "6000");
    snapshot.entries.push(make_posting(
        &book,
        VId(10),
        day(2026, 3, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(usd, 100)),
            LegPayload::simple(Side::Credit, expense, Amount::new(usd, 100)),
        ],
        vec![
            InlineObligationTerms::to_receivable_extension(&[InlineObligationTerms {
                ordinal: 0,
                status: ObligationStatus::Contractual,
                installments: vec![ObligationInstallment {
                    due_date: day(2026, 3, 31),
                    amount: 100,
                }],
            }])
            .unwrap(),
        ],
        document,
    ));
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    // A debit-only extension is not a liability. The schedule object still
    // exists so a later omitted payable is an incomplete schedule, matching
    // the receivable-only refusal, rather than a missing extension.
    let debit_only = schedule_from_inline_extensions(procedure, &snapshot, as_of)
        .unwrap()
        .unwrap();
    assert!(debit_only.obligations.is_empty());
    assert!(debit_only.expected_inflows.is_empty());
    snapshot.entries.push(make_posting(
        &book,
        VId(11),
        day(2026, 3, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, expense, Amount::new(usd, 200)),
            LegPayload::simple(Side::Credit, payable, Amount::new(usd, 200)),
        ],
        vec![
            InlineObligationTerms::to_extension(&[InlineObligationTerms {
                ordinal: 1,
                status: ObligationStatus::Contractual,
                installments: vec![ObligationInstallment {
                    due_date: day(2026, 5, 1),
                    amount: 200,
                }],
            }])
            .unwrap(),
        ],
        document,
    ));
    let schedule = schedule_from_inline_extensions(procedure, &snapshot, as_of)
        .unwrap()
        .unwrap();
    assert_eq!(schedule.obligations.len(), 1);
    assert_eq!(schedule.obligations[0].entry, VId(11));
    assert_eq!(schedule.obligations[0].installments[0].amount, 200);
    assert!(schedule.expected_inflows.is_empty());
}

pub(super) fn run_cash_flow_horizon_uses_maturity_not_booking_date() {
    let apr30 = day(2026, 4, 30);
    let (mut snapshot, book, cash_vid, ap_vid, doc_oid) = test_fixture(apr30);
    let exp_vid = account_vid(book.book_id, "6000");
    let usd = book.units.lookup("USD").unwrap();

    // Cash = 100 at Apr 30; Jan-recorded debt of 1,000 contractually due Dec 31.
    let e_cash_and_long_debt = make_posting(
        &book,
        VId(10),
        day(2026, 1, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 100)),
            LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 900)),
            LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 1_000)),
        ],
        vec![
            InlineObligationTerms::to_extension(&[InlineObligationTerms {
                ordinal: 2,
                status: ObligationStatus::Contractual,
                installments: vec![ObligationInstallment {
                    due_date: day(2026, 12, 31),
                    amount: 1_000,
                }],
            }])
            .unwrap(),
        ],
        doc_oid,
    );
    snapshot.entries.push(e_cash_and_long_debt);

    // 1. At Apr 30 with horizon 30 (through May 30), Jan-recorded debt 1000 due Dec 31
    // produces 0 obligations within 30 days -> solvent (0 findings).
    let schedule_dec31 =
        schedule_from_inline_extensions(crate::cutoff::SolvencyCashFlowTest::ID, &snapshot, apr30)
            .unwrap()
            .unwrap();
    let mut meter = Meter::new(crate::cutoff::SolvencyCashFlowTest::ID, None, None);
    let rep_dec31 = evaluate_cash_flow_solvency(
        crate::cutoff::SolvencyCashFlowTest::ID,
        &snapshot,
        &book,
        30,
        &schedule_dec31,
        &mut meter,
    )
    .unwrap();
    let u_dec31 = &rep_dec31.units[&(usd.0, None)];
    assert_eq!(u_dec31.liquid_cash, 100);
    assert_eq!(u_dec31.maturing_obligations, 0);
    assert_eq!(u_dec31.deferred_obligations, 1_000);
    assert_eq!(u_dec31.shortfall, 0);
    assert!(rep_dec31.findings.is_empty());

    // Changing only maturity of the 1,000 debt from Dec 31 to May 20 changes both
    // the certificate digest and the solvency conclusion (shortfall = 900).
    let mut schedule_may20 = schedule_dec31.clone();
    schedule_may20.obligations[0].installments[0].due_date = day(2026, 5, 20);
    let rep_may20 = evaluate_cash_flow_solvency(
        crate::cutoff::SolvencyCashFlowTest::ID,
        &snapshot,
        &book,
        30,
        &schedule_may20,
        &mut meter,
    )
    .unwrap();
    let u_may20 = &rep_may20.units[&(usd.0, None)];
    assert_ne!(u_dec31.certificate_digest, u_may20.certificate_digest);
    assert_eq!(u_may20.maturing_obligations, 1_000);
    assert_eq!(u_may20.shortfall, 900);
    assert_eq!(rep_may20.findings.len(), 1);

    // 2. Add debt 40 due May 15, boundary debt 35 due May 30 (inclusive at 30 days),
    // and boundary debt 50 due May 31 (excluded at 30 days, included at 31 days).
    for (vid, due, amt) in [
        (VId(11), day(2026, 5, 15), 40i128),
        (VId(12), day(2026, 5, 30), 35i128),
        (VId(13), day(2026, 5, 31), 50i128),
    ] {
        snapshot.entries.push(make_posting(
            &book,
            vid,
            day(2026, 4, 10),
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, amt)),
                LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, amt)),
            ],
            vec![
                InlineObligationTerms::to_extension(&[InlineObligationTerms {
                    ordinal: 1,
                    status: ObligationStatus::Contractual,
                    installments: vec![ObligationInstallment {
                        due_date: due,
                        amount: amt,
                    }],
                }])
                .unwrap(),
            ],
            doc_oid,
        ));
    }

    // Horizon 30 days (Apr 30 ..= May 30): includes May 15 (40) + May 30 (35) = 75 <= cash 100.
    // May 31 (50) and Dec 31 (1000) are excluded (deferred = 1050).
    let proc_30 = crate::cutoff::SolvencyCashFlowTest::new().unwrap();
    let run_30 = run_over(&snapshot, &book, &proc_30).unwrap();
    assert!(run_30.findings.is_empty(), "75 maturing <= 100 cash");

    let sched =
        schedule_from_inline_extensions(crate::cutoff::SolvencyCashFlowTest::ID, &snapshot, apr30)
            .unwrap()
            .unwrap();
    let rep_30 = evaluate_cash_flow_solvency(
        crate::cutoff::SolvencyCashFlowTest::ID,
        &snapshot,
        &book,
        30,
        &sched,
        &mut meter,
    )
    .unwrap();
    let u_30 = &rep_30.units[&(usd.0, None)];
    assert_eq!(u_30.maturing_obligations, 75);
    assert_eq!(u_30.deferred_obligations, 1_050);
    assert_eq!(u_30.shortfall, 0);

    // Horizon 31 days (Apr 30 ..= May 31): includes May 31 (50) -> maturing = 125 > cash 100 -> shortfall 25.
    let proc_31 = crate::cutoff::SolvencyCashFlowTest::with(
        Params::defaults(crate::cutoff::SolvencyCashFlowTest::ID)
            .unwrap()
            .set("horizon_days", 31)
            .unwrap(),
    );
    let run_31 = run_over(&snapshot, &book, &proc_31).unwrap();
    assert_eq!(run_31.findings.len(), 1);
    assert_eq!(run_31.findings[0].statistic.value, 25);
    assert!(
        run_31.findings[0]
            .narrative
            .contains("maturing_obligations=125")
    );
}

pub(super) fn run_settlements_and_commitments_are_counted_once() {
    let apr30 = day(2026, 4, 30);
    let (mut snapshot, book, cash_vid, ap_vid, doc_oid) = test_fixture(apr30);
    let exp_vid = account_vid(book.book_id, "6000");
    let usd = book.units.lookup("USD").unwrap();

    // Cash = 200 on Jan 1; Invoice of 150 on Apr 1 with two installments: 60 due May 10, 90 due Jun 15.
    let e_inv = make_posting(
        &book,
        VId(20),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 200)),
            LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 150)),
            LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 350)),
        ],
        Vec::new(),
        doc_oid,
    );
    let inv_ref = EntryRef {
        vid: e_inv.vid,
        entry_digest: e_inv.entry.entry_digest,
    };
    snapshot.entries.push(e_inv);

    // Partial settlement of 100 on Apr 20 against (VId(20), 2): reduces cash to 100 and open liability from 350 to 250.
    let mut pay_leg = LegPayload::simple(Side::Debit, ap_vid, Amount::new(usd, 100));
    pay_leg.settles.push(Settlement {
        target: inv_ref,
        ordinal: 2,
        amount: Amount::new(usd, 100),
    });
    let e_pay = make_posting(
        &book,
        VId(21),
        day(2026, 4, 20),
        EntryClass::ORIGINAL,
        vec![
            pay_leg,
            LegPayload::simple(Side::Credit, cash_vid, Amount::new(usd, 100)),
        ],
        Vec::new(),
        doc_oid,
    );
    snapshot.entries.push(e_pay);

    // A PENDING entry attempting to settle another 50 must be ignored (never relieves open liability).
    let mut pending_leg = LegPayload::simple(Side::Debit, ap_vid, Amount::new(usd, 50));
    pending_leg.settles.push(Settlement {
        target: inv_ref,
        ordinal: 2,
        amount: Amount::new(usd, 50),
    });
    let e_pending = make_posting(
        &book,
        VId(22),
        day(2026, 4, 25),
        EntryClass::PENDING,
        vec![
            pending_leg,
            LegPayload::simple(Side::Credit, cash_vid, Amount::new(usd, 50)),
        ],
        Vec::new(),
        doc_oid,
    );
    snapshot.entries.push(e_pending);

    let ev_ref = EvidenceRef {
        document_oid: doc_oid,
        doc_commit: [0xaa; 32],
        role: 1,
    };

    // Original installments: 160 due May 10, 190 due Jun 15 (total 350).
    // After the 100 partial settlement is applied once in chronological order:
    // - May 10 installment has 160 - 100 = 60 remaining (maturing within 30 days);
    // - Jun 15 installment has 190 remaining (deferred outside 30 days).
    // Also include:
    // - A commitment linked via `settles_entry: Some((VId(20), 2))` for 60 (must NOT double-count);
    // - An off-ledger commitment `COMM-RENT` for 70 due May 20 (counted once -> maturing_commitments = 70).
    // Total due within 30 days = 60 + 70 = 130 vs liquid_cash 100 -> shortfall = 30.
    let schedule = AuthenticatedObligationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: CommitSeq(50),
        as_of: apr30,
        unit_filter: None,
        entity_filter: None,
        obligations: vec![ScheduledObligation {
            entry: VId(20),
            ordinal: 2,
            account: ap_vid,
            unit: usd,
            entity: None,
            status: ObligationStatus::Contractual,
            installments: vec![
                ObligationInstallment {
                    due_date: day(2026, 5, 10),
                    amount: 160,
                },
                ObligationInstallment {
                    due_date: day(2026, 6, 15),
                    amount: 190,
                },
            ],
            evidence_refs: vec![ev_ref],
        }],
        commitments: vec![
            DeclaredCommitment {
                commitment_id: "COMM-INV20-INSTALLMENT1".into(),
                due_date: day(2026, 5, 10),
                amount: Amount::new(usd, 60),
                entity: None,
                settles_entry: Some((VId(20), 2)),
                evidence_refs: vec![ev_ref],
            },
            DeclaredCommitment {
                commitment_id: "COMM-LEASE-MAY".into(),
                due_date: day(2026, 5, 20),
                amount: Amount::new(usd, 70),
                entity: None,
                settles_entry: None,
                evidence_refs: vec![ev_ref],
            },
        ],
        expected_inflows: Vec::new(),
    };

    let mut meter = Meter::new(crate::cutoff::SolvencyCashFlowTest::ID, None, None);
    let report = evaluate_cash_flow_solvency(
        crate::cutoff::SolvencyCashFlowTest::ID,
        &snapshot,
        &book,
        30,
        &schedule,
        &mut meter,
    )
    .unwrap();
    let unit_rep = &report.units[&(usd.0, None)];
    assert_eq!(unit_rep.liquid_cash, 100);
    assert_eq!(unit_rep.maturing_obligations, 60);
    assert_eq!(unit_rep.deferred_obligations, 190);
    assert_eq!(unit_rep.maturing_commitments, 70);
    assert_eq!(unit_rep.shortfall, 30);

    // Duplicate commitment_id or missing open liability in schedule is refused.
    let mut dup_comm = schedule.clone();
    dup_comm.commitments.push(schedule.commitments[1].clone());
    assert!(
        evaluate_cash_flow_solvency(
            crate::cutoff::SolvencyCashFlowTest::ID,
            &snapshot,
            &book,
            30,
            &dup_comm,
            &mut meter,
        )
        .is_err()
    );

    let mut omitted = schedule.clone();
    omitted.obligations.clear();
    assert!(
        evaluate_cash_flow_solvency(
            crate::cutoff::SolvencyCashFlowTest::ID,
            &snapshot,
            &book,
            30,
            &omitted,
            &mut meter,
        )
        .is_err()
    );
}

#[test]
fn cash_flow_expected_inflows_respect_the_schedule_scope() {
    let as_of = day(2026, 4, 30);
    let (snapshot, book, _, _, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let eur = book.units.lookup("EUR").unwrap();
    let entity = VId(70);
    let evidence = EvidenceRef {
        document_oid: document,
        doc_commit: [0xaa; 32],
        role: 1,
    };
    let schedule = AuthenticatedObligationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of,
        unit_filter: Some(usd),
        entity_filter: Some(entity),
        obligations: Vec::new(),
        commitments: vec![DeclaredCommitment {
            commitment_id: "RENT".into(),
            due_date: day(2026, 5, 10),
            amount: Amount::new(usd, 100),
            entity: Some(entity),
            settles_entry: None,
            evidence_refs: vec![evidence],
        }],
        expected_inflows: vec![ExpectedInflow {
            inflow_id: "RECEIPT".into(),
            due_date: day(2026, 5, 10),
            amount: Amount::new(usd, 60),
            entity: Some(entity),
            evidence_refs: vec![evidence],
        }],
    };
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let evaluate = |schedule: &AuthenticatedObligationSchedule| {
        let mut meter = Meter::new(procedure, None, None);
        evaluate_cash_flow_solvency(procedure, &snapshot, &book, 30, schedule, &mut meter)
    };
    let report = evaluate(&schedule).unwrap();
    assert_eq!(report.units.len(), 1);
    let unit = &report.units[&(usd.0, Some(entity))];
    assert_eq!(unit.expected_inflows, 60);
    assert_eq!(unit.shortfall, 40);
    assert_eq!(unit.closure_documents, vec![document]);
    assert_eq!(report.findings[0].statistic.value, 100);

    let run = |order, receipt_day| {
        let mut funded = schedule.clone();
        funded.expected_inflows[0].amount = Amount::new(usd, 120);
        funded.expected_inflows[0].due_date = receipt_day;
        let params = crate::Params::defaults(procedure)?.set("same_day_order", order)?;
        let test = crate::cutoff::SolvencyCashFlowTest::with_schedule(params, funded);
        crate::run_over_detailed(&snapshot, &book, &test, None, None)
    };
    let due = day(2026, 5, 10);
    let (first, detail) = run(1, due).unwrap();
    let (net, net_detail) = run(2, due).unwrap();
    assert_eq!(first.findings[0].statistic.value, 100);
    assert!(
        first.findings[0]
            .narrative
            .contains("horizon-end surplus=20")
    );
    assert!(net.findings.is_empty());
    // The book holds no posting, so only the supplied schedule was tested.
    for run in [&first, &net] {
        let coverage = run.coverage.as_ref().unwrap();
        assert!(
            matches!(
                &coverage.outcome,
                crate::CoverageOutcome::PartlyTested { missing, limits }
                    if limits.is_empty() && missing.len() == 1
            ),
            "{coverage:?}"
        );
    }
    assert_ne!(first.parameters_digest, net.parameters_digest);
    let crate::ProcedureDetail::ScheduledCashFlow(first_units) = detail else {
        panic!("missing outflows-first path")
    };
    let crate::ProcedureDetail::ScheduledCashFlow(net_units) = net_detail else {
        panic!("missing net path")
    };
    let key = (usd.0, Some(entity));
    assert_eq!(
        first_units[&key].liquidity_envelope.first_breach_date,
        Some(due)
    );
    assert_eq!(net_units[&key].liquidity_envelope.first_breach_date, None);
    assert_ne!(
        first_units[&key].certificate_digest,
        net_units[&key].certificate_digest
    );
    assert!(first_units[&key].log_line().contains("peak_deficit=100"));
    assert!(net_units[&key].log_line().contains("peak_deficit=0"));
    assert_ne!(
        first_units[&key].liquidity_envelope.certificate_digest,
        net_units[&key].liquidity_envelope.certificate_digest
    );
    for order in [1, 2] {
        let (late, _) = run(order, day(2026, 5, 11)).unwrap();
        assert_eq!(late.findings[0].statistic.value, 100);
        assert!(late.findings[0].narrative.contains("2026-05-10"));
        assert!(run(order, day(2026, 5, 9)).unwrap().0.findings.is_empty());
    }
    for order in [-1, 0, 3, i128::MAX] {
        assert!(
            matches!(run(order, due), Err(LanternError::Parameter { name, .. }) if name == "same_day_order")
        );
    }

    // Neither a different currency nor an unnamed/different entity may add a
    // second result outside the requested scope. Validate even an inflow whose
    // due date lies beyond the horizon, as for commitments and obligations.
    for due_date in [day(2026, 5, 10), day(2026, 6, 10)] {
        let mut wrong_unit = schedule.clone();
        wrong_unit.expected_inflows[0].amount = Amount::new(eur, 60);
        wrong_unit.expected_inflows[0].due_date = due_date;
        assert!(matches!(
            evaluate(&wrong_unit),
            Err(LanternError::Parameter { name, message, .. })
                if name == "expected_inflows" && message.contains("unit_filter")
        ));
        for wrong_entity in [None, Some(VId(71))] {
            let mut wrong_scope = schedule.clone();
            wrong_scope.expected_inflows[0].entity = wrong_entity;
            wrong_scope.expected_inflows[0].due_date = due_date;
            assert!(matches!(
                evaluate(&wrong_scope),
                Err(LanternError::Parameter { name, message, .. })
                    if name == "expected_inflows" && message.contains("entity_filter")
            ));
        }
    }
}

#[test]
fn solvency_schedules_require_retained_documents_even_without_postings() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash, _, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let evidence = EvidenceRef {
        document_oid: document,
        doc_commit: [0xaa; 32],
        role: 1,
    };
    let mut cash_schedule = AuthenticatedObligationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of,
        unit_filter: None,
        entity_filter: None,
        obligations: Vec::new(),
        commitments: vec![DeclaredCommitment {
            commitment_id: "OFF-LEDGER".into(),
            due_date: as_of,
            amount: Amount::new(usd, 100),
            entity: None,
            settles_entry: None,
            evidence_refs: vec![evidence],
        }],
        expected_inflows: Vec::new(),
    };
    let cash_procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let evaluate_cash = |snapshot: &Snapshot, schedule: &AuthenticatedObligationSchedule| {
        let mut meter = Meter::new(cash_procedure, None, None);
        evaluate_cash_flow_solvency(cash_procedure, snapshot, &book, 30, schedule, &mut meter)
    };
    let report = evaluate_cash(&snapshot, &cash_schedule).unwrap();
    assert_eq!(report.units[&(usd.0, None)].shortfall, 100);
    let mut wrong_commitment = cash_schedule.clone();
    wrong_commitment.commitments[0].evidence_refs[0].doc_commit = [0xbb; 32];
    assert!(matches!(
        evaluate_cash(&snapshot, &wrong_commitment),
        Err(LanternError::Parameter { name, message, .. })
            if name == "evidence_refs" && message.contains("commitment")
    ));
    let retained = snapshot.documents.clone();
    snapshot.documents.clear();
    assert!(matches!(
        evaluate_cash(&snapshot, &cash_schedule),
        Err(LanternError::Parameter { name, .. }) if name == "evidence_refs"
    ));

    cash_schedule.commitments.clear();
    cash_schedule.expected_inflows.push(ExpectedInflow {
        inflow_id: "OFF-LEDGER-RECEIPT".into(),
        due_date: as_of,
        amount: Amount::new(usd, 100),
        entity: None,
        evidence_refs: vec![evidence],
    });
    assert!(matches!(
        evaluate_cash(&snapshot, &cash_schedule),
        Err(LanternError::Parameter { name, .. }) if name == "evidence_refs"
    ));
    snapshot.documents = retained;
    let report = evaluate_cash(&snapshot, &cash_schedule).unwrap();
    assert_eq!(report.units[&(usd.0, None)].expected_inflows, 100);

    let valuation_schedule = AuthenticatedValuationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of,
        caller_principal: VId(7),
        unit_filter: None,
        entity_filter: None,
        valuations: vec![DeclaredValuationInput {
            valuation_id: "CASH-VALUATION".into(),
            subject: ValuationSubject::Account(cash),
            entity: None,
            unit: usd,
            basis_law: ValuationBasisLaw::SignedDelta,
            applicability: ValuationApplicabilityLaw::ExactAsOf {
                effective_date: as_of,
            },
            signed_amount: 100,
            recorded_at: CommitSeq(20),
            authority: VId(7),
            supersedes: None,
            evidence_refs: vec![evidence],
        }],
    };
    let balance_procedure = crate::cutoff::SolvencyBalanceSheetTest::ID;
    let evaluate_balance = |snapshot: &Snapshot| {
        let mut meter = Meter::new(balance_procedure, None, None);
        evaluate_balance_sheet_solvency(
            balance_procedure,
            snapshot,
            &book,
            0,
            &valuation_schedule,
            &mut meter,
        )
    };
    let report = evaluate_balance(&snapshot).unwrap();
    assert_eq!(report.units[&(usd.0, None)].valued_asset_basis, 100);
    snapshot.documents.clear();
    assert!(matches!(
        evaluate_balance(&snapshot),
        Err(LanternError::Parameter { name, .. }) if name == "evidence_refs"
    ));
}

#[test]
fn cash_flow_findings_never_truncate_their_accounting_basis() {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, _, payable, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let expense = account_vid(book.book_id, "6000");
    // All generated entries are known at the snapshot and owe one unit. The
    // scheduled finding must cite the payable account, every entry, and the
    // schedule document. The unscheduled screen needs no schedule document.
    snapshot.coordinate.known_at = CommitSeq(u64::try_from(MAX_CITES).unwrap() + 10);
    let mut schedule = AuthenticatedObligationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of,
        unit_filter: None,
        entity_filter: None,
        obligations: Vec::new(),
        commitments: Vec::new(),
        expected_inflows: Vec::new(),
    };
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    for count in 1..=MAX_CITES {
        let vid = VId(u128::try_from(count + 10).unwrap());
        snapshot.entries.push(make_posting(
            &book,
            vid,
            as_of,
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, expense, Amount::new(usd, 1)),
                LegPayload::simple(Side::Credit, payable, Amount::new(usd, 1)),
            ],
            Vec::new(),
            document,
        ));
        schedule.obligations.push(ScheduledObligation {
            entry: vid,
            ordinal: 1,
            account: payable,
            unit: usd,
            entity: None,
            status: ObligationStatus::Contractual,
            installments: vec![ObligationInstallment {
                due_date: as_of,
                amount: 1,
            }],
            evidence_refs: vec![EvidenceRef {
                document_oid: document,
                doc_commit: [0xaa; 32],
                role: 1,
            }],
        });
        if count < MAX_CITES - 3 {
            continue;
        }
        let mut meter = Meter::new(procedure, None, None);
        let scheduled =
            evaluate_cash_flow_solvency(procedure, &snapshot, &book, 30, &schedule, &mut meter)
                .map(|report| report.findings);
        let mut meter = Meter::new(procedure, None, None);
        let position = CashFlowPosition::select(&snapshot, 6).unwrap();
        let unscheduled =
            run_unscheduled_book_screen(procedure, 6, &snapshot, &book, 30, &mut meter, position);
        for (result, needed, has_document) in [
            (scheduled, count + 2, true),
            (unscheduled, count + 1, false),
        ] {
            if needed > MAX_CITES {
                assert!(matches!(
                    result,
                    Err(LanternError::Parameter { name, message, .. })
                        if name == "scope" && message.contains("no contributing")
                ));
                continue;
            }
            let findings = result.unwrap();
            assert_eq!(findings.len(), 1);
            let finding = &findings[0];
            assert_eq!(finding.statistic.value, i128::try_from(count).unwrap());
            assert_eq!(finding.cites.len(), needed);
            assert!(finding.cites.contains(&Cite::Account(payable)));
            assert_eq!(
                finding.cites.contains(&Cite::Document(document)),
                has_document
            );
            for entry in snapshot.entries.iter().filter(|entry| entry.posts()) {
                assert!(finding.cites.contains(&Cite::Entry(entry.vid)));
            }
        }
    }
}

pub(super) fn run_horizon_day_arithmetic_is_checked() {
    let apr30 = day(2026, 4, 30);
    let may30 = day(2026, 5, 30);
    let may31 = day(2026, 5, 31);

    // Valid inclusive horizon endpoints.
    assert_eq!(
        checked_horizon_end("solvency.cash_flow_test", apr30, 30).unwrap(),
        may30
    );
    assert_eq!(
        checked_horizon_end("solvency.cash_flow_test", apr30, 31).unwrap(),
        may31
    );

    // horizon_days == 0 is refused.
    assert!(matches!(
        checked_horizon_end("solvency.cash_flow_test", apr30, 0),
        Err(LanternError::Parameter { name, .. }) if name == "horizon_days"
    ));

    // horizon_days == u32::MAX (> i32::MAX) is refused without narrowing cast to negative.
    assert!(matches!(
        checked_horizon_end("solvency.cash_flow_test", apr30, u32::MAX),
        Err(LanternError::Parameter { name, .. }) if name == "horizon_days"
    ));
    assert!(matches!(
        checked_horizon_end(
            "solvency.cash_flow_test",
            apr30,
            u32::try_from(i32::MAX).unwrap().saturating_add(1),
        ),
        Err(LanternError::Parameter { name, .. }) if name == "horizon_days"
    ));

    // Civil-date extrema overflow (DateDay(i32::MAX) + 1) is refused without saturation.
    assert!(matches!(
        checked_horizon_end("solvency.cash_flow_test", DateDay(i32::MAX), 1),
        Err(LanternError::Parameter { name, .. }) if name == "horizon_days"
    ));
    assert_eq!(
        checked_horizon_end("solvency.cash_flow_test", DateDay(i32::MIN), 10).unwrap(),
        DateDay(i32::MIN.saturating_add(10))
    );
}

fn balance_sheet_fixture(
    as_of: DateDay,
) -> (Snapshot, BookContext, VId, VId, VId, VId, VId, VId, Oid) {
    let (mut snapshot, book, cash_vid, ap_vid, doc_oid) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let equip_vid = account_vid(book.book_id, "1510");
    let accum_dep_vid = account_vid(book.book_id, "1590");
    let eq_vid = account_vid(book.book_id, "3000");
    let exp_vid = account_vid(book.book_id, "6000");

    for (vid, code, name, account_type, normal_balance) in [
        (equip_vid, "1510", "Equipment", 1u8, 0u8),
        (accum_dep_vid, "1590", "Accumulated Depreciation", 1u8, 1u8),
        (eq_vid, "3000", "Retained Earnings", 3u8, 1u8),
    ] {
        snapshot.accounts.insert(
            vid,
            AccountRow {
                vid,
                code: code.into(),
                name: name.into(),
                account_type,
                normal_balance,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                created_at: CommitSeq(1),
                limit: None,
            },
        );
    }

    (
        snapshot,
        book,
        cash_vid,
        equip_vid,
        accum_dep_vid,
        ap_vid,
        eq_vid,
        exp_vid,
        doc_oid,
    )
}

pub(super) fn run_contra_assets_reduce_the_declared_asset_basis() {
    let mar31 = day(2026, 3, 31);
    let (mut snapshot, book, _cash_vid, equip_vid, accum_dep_vid, ap_vid, eq_vid, exp_vid, doc_oid) =
        balance_sheet_fixture(mar31);
    let usd = book.units.lookup("USD").unwrap();

    // Balanced entry 1: Dr Equipment 1510 = 100.00 (10,000) / Cr Liability 2000 = 50.00 (5,000) / Cr Equity 3000 = 50.00 (5,000).
    let e_fund = make_posting(
        &book,
        VId(10),
        day(2026, 3, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, equip_vid, Amount::new(usd, 10_000)),
            LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 5_000)),
            LegPayload::simple(Side::Credit, eq_vid, Amount::new(usd, 5_000)),
        ],
        Vec::new(),
        doc_oid,
    );
    // Balanced entry 2: Dr Expense 6000 = 80.00 (8,000) / Cr Contra-Asset 1590 = 80.00 (8,000).
    let e_dep = make_posting(
        &book,
        VId(11),
        day(2026, 3, 15),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 8_000)),
            LegPayload::simple(Side::Credit, accum_dep_vid, Amount::new(usd, 8_000)),
        ],
        Vec::new(),
        doc_oid,
    );
    snapshot.entries.push(e_fund);
    snapshot.entries.push(e_dep);

    // 1. Unscheduled balance-sheet test preserves signed contra-asset (-8,000):
    // net assets = 10,000 - 8,000 = 2,000 vs liabilities 5,000 -> exact deficit 3,000.
    let proc = crate::cutoff::SolvencyBalanceSheetTest::new().unwrap();
    let run_res = run_over(&snapshot, &book, &proc).unwrap();
    assert_eq!(run_res.findings.len(), 1);
    assert_eq!(run_res.findings[0].statistic.name, "insolvency_deficit");
    assert_eq!(run_res.findings[0].statistic.value, 3_000);
    assert!(
        run_res.findings[0]
            .cites
            .contains(&Cite::Account(equip_vid))
    );
    assert!(
        run_res.findings[0]
            .cites
            .contains(&Cite::Account(accum_dep_vid))
    );
    assert!(run_res.findings[0].cites.contains(&Cite::Account(ap_vid)));
    assert!(run_res.findings[0].cites.contains(&Cite::Entry(VId(10))));
    assert!(run_res.findings[0].cites.contains(&Cite::Entry(VId(11))));

    // 2. Explicit valuation schedule evaluation with empty valuations agrees
    // with the signed book basis (`book_asset_basis = 2_000`, `deficit = 3_000`).
    let mut meter = Meter::new(crate::cutoff::SolvencyBalanceSheetTest::ID, None, None);
    let empty_sched = AuthenticatedValuationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of: mar31,
        caller_principal: VId(7),
        unit_filter: None,
        entity_filter: None,
        valuations: Vec::new(),
    };
    let rep = evaluate_balance_sheet_solvency(
        crate::cutoff::SolvencyBalanceSheetTest::ID,
        &snapshot,
        &book,
        0,
        &empty_sched,
        &mut meter,
    )
    .unwrap();
    let u = &rep.units[&(usd.0, None)];
    assert_eq!(u.book_asset_basis, 2_000);
    assert_eq!(u.valued_asset_basis, 2_000);
    assert_eq!(u.book_liabilities, 5_000);
    assert_eq!(u.valued_liabilities, 5_000);
    assert_eq!(u.deficit, 3_000);

    // 3. Explicit zero and negative absolute valuations on Equipment 1510 are
    // preserved without clamping (`0 - 8,000 = -8,000` -> deficit 13,000;
    // `-1,000 - 8,000 = -9,000` -> deficit 14,000), and haircuts never improve
    // a negative net asset basis.
    let ev_ref = EvidenceRef {
        document_oid: doc_oid,
        doc_commit: [0xaa; 32],
        role: 1,
    };
    for (abs_val, expected_valued_assets, expected_deficit) in [
        (0i128, -8_000i128, 13_000i128),
        (-1_000i128, -9_000i128, 14_000i128),
    ] {
        let sched = AuthenticatedValuationSchedule {
            valuations: vec![DeclaredValuationInput {
                valuation_id: "VAL-EQUIP-ABS".into(),
                subject: ValuationSubject::Account(equip_vid),
                entity: None,
                unit: usd,
                basis_law: ValuationBasisLaw::AbsoluteSignedBasis,
                applicability: ValuationApplicabilityLaw::ExactAsOf {
                    effective_date: mar31,
                },
                signed_amount: abs_val,
                recorded_at: CommitSeq(20),
                authority: VId(7),
                supersedes: None,
                evidence_refs: vec![ev_ref],
            }],
            ..empty_sched.clone()
        };
        for haircut_bps in [0i128, 5_000, 10_000] {
            let r = evaluate_balance_sheet_solvency(
                crate::cutoff::SolvencyBalanceSheetTest::ID,
                &snapshot,
                &book,
                haircut_bps,
                &sched,
                &mut meter,
            )
            .unwrap();
            let unit_res = &r.units[&(usd.0, None)];
            assert_eq!(unit_res.book_asset_basis, 2_000);
            assert_eq!(unit_res.valued_asset_basis, expected_valued_assets);
            assert_eq!(unit_res.adjusted_assets, expected_valued_assets);
            assert_eq!(unit_res.deficit, expected_deficit);
        }
    }
}

pub(super) fn run_historical_register_assertion_is_not_current_fair_value() {
    use fa_journal::attestation::{
        Attestation, AttestationClaim, CapabilityBinding, RegisterEqualsClaim, StoredAttestation,
        Subject,
    };
    use fa_policy::Profile;

    let apr30 = day(2026, 4, 30);
    let (
        mut snapshot,
        book,
        cash_vid,
        _equip_vid,
        _accum_dep_vid,
        ap_vid,
        eq_vid,
        exp_vid,
        doc_oid,
    ) = balance_sheet_fixture(apr30);
    let usd = book.units.lookup("USD").unwrap();

    // At CommitSeq(10) on Apr 1: Cash 1000 = 100.00 (10,000), Debt 2000 = 50.00 (5,000), Equity 3000 = 50.00 (5,000).
    snapshot.entries.push(make_posting(
        &book,
        VId(10),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 10_000)),
            LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 5_000)),
            LegPayload::simple(Side::Credit, eq_vid, Amount::new(usd, 5_000)),
        ],
        Vec::new(),
        doc_oid,
    ));

    // At CommitSeq(11) on Apr 15: spend 80.00 (8,000) of Cash -> remaining Cash = 2,000 vs Debt 5,000 -> deficit = 3,000.
    snapshot.entries.push(make_posting(
        &book,
        VId(11),
        day(2026, 4, 15),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 8_000)),
            LegPayload::simple(Side::Credit, cash_vid, Amount::new(usd, 8_000)),
        ],
        Vec::new(),
        doc_oid,
    ));

    let proc = crate::cutoff::SolvencyBalanceSheetTest::new().unwrap();
    let before_att = run_over(&snapshot, &book, &proc).unwrap();
    assert_eq!(before_att.findings.len(), 1);
    assert_eq!(before_att.findings[0].statistic.value, 3_000);

    // Record a valid historical RegisterEquals attestation evaluated at CommitSeq(10)
    // (where Cash was 10,000) into `snapshot.attestations`.
    let hist_claim = RegisterEqualsClaim {
        account: cash_vid,
        unit_id: usd.0,
        period: "2026-04".into(),
        entity: None,
        mantissa: 10_000,
        as_of_effective: apr30,
        evaluated_known_at: CommitSeq(10),
        fold_digest: [0x11; 32],
    };
    let cell_digest = hist_claim.cell_digest();
    snapshot.attestations.insert(
        VId(900),
        StoredAttestation {
            attestation: Attestation {
                book_id: book.book_id,
                claim: AttestationClaim::RegisterEquals(hist_claim),
                subject: Subject::Cell(cell_digest),
                principal: VId(7),
                evidence_refs: vec![doc_oid],
            },
            signed_digest: [0x22; 32],
            binding: CapabilityBinding {
                profile: Profile::Human,
                capability_commitment: [0x33; 32],
            },
            signature: None,
        },
    );

    // Neither `SolvencyBalanceSheetTest` nor `evaluate_balance_sheet_solvency`
    // may infer valuation authority from the historical `RegisterEquals` claim.
    let after_att = run_over(&snapshot, &book, &proc).unwrap();
    assert_eq!(after_att.findings, before_att.findings);
    assert_eq!(after_att.findings[0].statistic.value, 3_000);

    let mut meter = Meter::new(crate::cutoff::SolvencyBalanceSheetTest::ID, None, None);
    let sched = AuthenticatedValuationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of: apr30,
        caller_principal: VId(7),
        unit_filter: None,
        entity_filter: None,
        valuations: Vec::new(),
    };
    let rep = evaluate_balance_sheet_solvency(
        crate::cutoff::SolvencyBalanceSheetTest::ID,
        &snapshot,
        &book,
        0,
        &sched,
        &mut meter,
    )
    .unwrap();
    let u = &rep.units[&(usd.0, None)];
    assert_eq!(u.book_asset_basis, 2_000);
    assert_eq!(u.valued_asset_basis, 2_000);
    assert_eq!(u.deficit, 3_000);
    assert!(u.applied_valuations.is_empty());
}

pub(super) fn run_explicit_valuation_inputs_are_visible_applicable_and_cited() {
    let apr30 = day(2026, 4, 30);
    let (mut snapshot, book, _cash_vid, equip_vid, accum_dep_vid, ap_vid, eq_vid, exp_vid, doc_oid) =
        balance_sheet_fixture(apr30);
    let usd = book.units.lookup("USD").unwrap();
    let eur = book.units.lookup("EUR").unwrap();

    let doc2_oid = fa_journal::evidence::document_oid(book.book_id, &[0xbb; 32]);
    snapshot.documents.insert(
        doc2_oid,
        crate::snapshot::SnapshotDocument {
            kind: 1,
            grade: 1,
            uploader: VId(7),
            connector_signed: false,
        },
    );

    // Register an instrument carried in `equip_vid` (`1510`) so we can test
    // instrument valuation and double-application prevention.
    let inst_vid = VId(500);
    snapshot.rea.instruments.insert(
        inst_vid,
        fa_journal::rea::InstrumentRow {
            vid: inst_vid,
            code: "INST-EQUIP-1".into(),
            name: "Equipment Lease Contract".into(),
            kind: fa_model::InstrumentKind::Contract,
            unit: usd,
            held_at_party: VId(7),
            mirrors_account: equip_vid,
            external_ids: Vec::new(),
            created_at: CommitSeq(2),
        },
    );

    // Post Equipment 10,000, Contra-Asset -8,000 (net book assets = 2,000), Liability = 5,000 (deficit = 3,000).
    snapshot.entries.push(make_posting(
        &book,
        VId(10),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, equip_vid, Amount::new(usd, 10_000)),
            LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 5_000)),
            LegPayload::simple(Side::Credit, eq_vid, Amount::new(usd, 5_000)),
        ],
        Vec::new(),
        doc_oid,
    ));
    snapshot.entries.push(make_posting(
        &book,
        VId(11),
        day(2026, 4, 15),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 8_000)),
            LegPayload::simple(Side::Credit, accum_dep_vid, Amount::new(usd, 8_000)),
        ],
        Vec::new(),
        doc_oid,
    ));

    let ev1 = EvidenceRef {
        document_oid: doc_oid,
        doc_commit: [0xaa; 32],
        role: 1,
    };
    let ev2 = EvidenceRef {
        document_oid: doc2_oid,
        doc_commit: [0xbb; 32],
        role: 1,
    };

    let base_sched = AuthenticatedValuationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: book.book_id,
        known_at: CommitSeq(50),
        as_of: apr30,
        caller_principal: VId(7),
        unit_filter: None,
        entity_filter: None,
        valuations: Vec::new(),
    };
    let mut meter = Meter::new(crate::cutoff::SolvencyBalanceSheetTest::ID, None, None);

    // 1. Applicable valuation input (`VAL-1` = +1,000 delta on 1510 at CommitSeq(20))
    // superseded by `VAL-2` (+2,200 delta on 1510 at CommitSeq(25)):
    // valued_asset_basis = 2,000 + 2,200 = 4,200 vs liabilities 5,000 -> deficit = 800.
    // Both documents (`doc_oid` and `doc2_oid`) are cited in the finding closure.
    let sched_exact = AuthenticatedValuationSchedule {
        valuations: vec![
            DeclaredValuationInput {
                valuation_id: "VAL-1".into(),
                subject: ValuationSubject::Account(equip_vid),
                entity: None,
                unit: usd,
                basis_law: ValuationBasisLaw::SignedDelta,
                applicability: ValuationApplicabilityLaw::ExactAsOf {
                    effective_date: apr30,
                },
                signed_amount: 1_000,
                recorded_at: CommitSeq(20),
                authority: VId(7),
                supersedes: None,
                evidence_refs: vec![ev1],
            },
            DeclaredValuationInput {
                valuation_id: "VAL-2".into(),
                subject: ValuationSubject::Account(equip_vid),
                entity: None,
                unit: usd,
                basis_law: ValuationBasisLaw::SignedDelta,
                applicability: ValuationApplicabilityLaw::ExactAsOf {
                    effective_date: apr30,
                },
                signed_amount: 2_200,
                recorded_at: CommitSeq(25),
                authority: VId(7),
                supersedes: Some("VAL-1".into()),
                evidence_refs: vec![ev2],
            },
        ],
        ..base_sched.clone()
    };

    let rep_exact = evaluate_balance_sheet_solvency(
        crate::cutoff::SolvencyBalanceSheetTest::ID,
        &snapshot,
        &book,
        0,
        &sched_exact,
        &mut meter,
    )
    .unwrap();
    let u_exact = &rep_exact.units[&(usd.0, None)];
    assert_eq!(u_exact.book_asset_basis, 2_000);
    assert_eq!(u_exact.valued_asset_basis, 4_200);
    assert_eq!(u_exact.deficit, 800);
    assert_eq!(u_exact.applied_valuations.len(), 1);
    assert_eq!(u_exact.applied_valuations[0].valuation_id, "VAL-2");
    assert_eq!(
        u_exact.applied_valuations[0].superseded_ids,
        vec!["VAL-1".to_string()]
    );
    assert_eq!(rep_exact.findings.len(), 1);
    assert_eq!(rep_exact.findings[0].statistic.value, 800);
    assert!(
        rep_exact.findings[0]
            .cites
            .contains(&Cite::Document(doc_oid))
    );
    assert!(
        rep_exact.findings[0]
            .cites
            .contains(&Cite::Document(doc2_oid))
    );
    assert!(
        rep_exact.findings[0]
            .narrative
            .contains("VAL-2:signed_delta:exact_as_of(2026-04-30)")
    );

    // 2. Changing ONLY valuation applicability (`ExactAsOf` -> `EffectiveWindow`)
    // changes the schedule digest and certificate digest even with identical amounts.
    let mut sched_window = sched_exact.clone();
    sched_window.valuations[1].applicability = ValuationApplicabilityLaw::EffectiveWindow {
        effective_from: day(2026, 4, 1),
        effective_through: apr30,
    };
    let rep_window = evaluate_balance_sheet_solvency(
        crate::cutoff::SolvencyBalanceSheetTest::ID,
        &snapshot,
        &book,
        0,
        &sched_window,
        &mut meter,
    )
    .unwrap();
    let u_window = &rep_window.units[&(usd.0, None)];
    assert_eq!(u_window.deficit, 800);
    assert_ne!(rep_exact.schedule_digest, rep_window.schedule_digest);
    assert_ne!(u_exact.certificate_digest, u_window.certificate_digest);

    // 3. Inline valuation terms (`fa:solvency-valuation:v1`) round-trip through
    // `SolvencyBalanceSheetTest` and produce the exact same finding.
    let mut inline_snap = snapshot.clone();
    inline_snap.entries[1].entry = {
        let mut p = inline_snap.entries[1].entry.proposal.clone();
        p.schema_minor = fa_model::entry::EXTENSIONS_MINOR;
        p.extensions = vec![
            InlineValuationTerms::to_extension(&[InlineValuationTerms {
                valuation_id: "VAL-INLINE-2".into(),
                subject: ValuationSubject::Account(equip_vid),
                entity: None,
                unit: usd,
                basis_law: ValuationBasisLaw::SignedDelta,
                applicability: ValuationApplicabilityLaw::ExactAsOf {
                    effective_date: apr30,
                },
                signed_amount: 2_200,
                supersedes: None,
            }])
            .unwrap(),
        ];
        p.seal(Vec::new(), None).unwrap()
    };
    let proc = crate::cutoff::SolvencyBalanceSheetTest::new().unwrap();
    let inline_run = run_over(&inline_snap, &book, &proc).unwrap();
    assert_eq!(inline_run.findings.len(), 1);
    assert_eq!(inline_run.findings[0].statistic.value, 800);
    assert!(
        inline_run.findings[0]
            .cites
            .contains(&Cite::Document(doc_oid))
    );

    // 4. Refusal controls: missing evidence, wrong unit, wrong subject,
    // conflicting unsuperseded inputs, double application to account + instrument,
    // future-effective input, stale input, late-recorded input, unauthenticated caller.
    let single_val = DeclaredValuationInput {
        valuation_id: "VAL-SINGLE".into(),
        subject: ValuationSubject::Account(equip_vid),
        entity: None,
        unit: usd,
        basis_law: ValuationBasisLaw::SignedDelta,
        applicability: ValuationApplicabilityLaw::ExactAsOf {
            effective_date: apr30,
        },
        signed_amount: 1_000,
        recorded_at: CommitSeq(20),
        authority: VId(7),
        supersedes: None,
        evidence_refs: vec![ev1],
    };

    // (a) Missing evidence
    let mut no_ev = base_sched.clone();
    no_ev.valuations = vec![DeclaredValuationInput {
        evidence_refs: Vec::new(),
        ..single_val.clone()
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &no_ev,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, .. }) if name == "evidence_refs"
    ));

    // (b) Wrong unit (EUR valuation on USD-only account 1510)
    let mut wrong_unit = base_sched.clone();
    wrong_unit.valuations = vec![DeclaredValuationInput {
        unit: eur,
        ..single_val.clone()
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &wrong_unit,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, .. }) if name == "unit"
    ));

    // (c) Wrong subject (Expense account 6000 or unknown account/instrument)
    let mut wrong_subj = base_sched.clone();
    wrong_subj.valuations = vec![DeclaredValuationInput {
        subject: ValuationSubject::Account(exp_vid),
        ..single_val.clone()
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &wrong_subj,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, .. }) if name == "subject"
    ));

    // (d) Conflicting unsuperseded valuations on the same account
    let mut conflict_same = base_sched.clone();
    conflict_same.valuations = vec![
        single_val.clone(),
        DeclaredValuationInput {
            valuation_id: "VAL-CONFLICT".into(),
            signed_amount: 2_000,
            ..single_val.clone()
        },
    ];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &conflict_same,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, .. }) if name == "conflict"
    ));

    // (e) Double application to both account (`1510`) and instrument (`inst_vid` carried in `1510`)
    let mut double_app = base_sched.clone();
    double_app.valuations = vec![
        single_val.clone(),
        DeclaredValuationInput {
            valuation_id: "VAL-INST".into(),
            subject: ValuationSubject::Instrument {
                instrument: inst_vid,
                carrying_account: equip_vid,
            },
            signed_amount: 500,
            ..single_val.clone()
        },
    ];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &double_app,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, message, .. })
            if name == "conflict" && message.contains("double application to both account and instrument")
    ));

    // (f) Future-effective valuation (`effective_date > as_of`)
    let mut future_eff = base_sched.clone();
    future_eff.valuations = vec![DeclaredValuationInput {
        applicability: ValuationApplicabilityLaw::ExactAsOf {
            effective_date: day(2026, 5, 1),
        },
        ..single_val.clone()
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &future_eff,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, message, .. })
            if name == "applicability" && message.contains("future-effective")
    ));

    // (g) Stale valuation (`effective_date < as_of`, no blanket re-dating)
    let mut stale_eff = base_sched.clone();
    stale_eff.valuations = vec![DeclaredValuationInput {
        applicability: ValuationApplicabilityLaw::ExactAsOf {
            effective_date: day(2026, 4, 29),
        },
        ..single_val.clone()
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &stale_eff,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, message, .. })
            if name == "applicability" && message.contains("no blanket re-dating")
    ));

    // (h) Late-recorded valuation (`recorded_at > snapshot.coordinate.known_at`)
    let mut late_rec = base_sched.clone();
    late_rec.valuations = vec![DeclaredValuationInput {
        recorded_at: CommitSeq(51),
        ..single_val
    }];
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &late_rec,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, message, .. })
            if name == "recorded_at" && message.contains("late-recorded")
    ));

    // (i) Unauthenticated caller scope (`caller_principal == VId(0)`)
    let mut unauth = base_sched;
    unauth.caller_principal = VId(0);
    assert!(matches!(
        evaluate_balance_sheet_solvency(
            crate::cutoff::SolvencyBalanceSheetTest::ID,
            &snapshot,
            &book,
            0,
            &unauth,
            &mut meter,
        ),
        Err(LanternError::Parameter { name, .. }) if name == "caller_principal"
    ));
}

/// fa-ti99 and fa-gebi: the scheduled cash-flow test judges what was open on
/// the as-of day. Version 2 let a payment dated after it relieve the payable
/// it paid without spending the cash that paid it, and netted a reversal
/// dated after it over the whole snapshot, so the accrual it reversed left
/// the folded book while the as-of schedule still named it (and the run was
/// refused).
pub(super) fn run_cash_flow_solvency_counts_obligations_open_at_the_as_of_day() {
    let apr30 = day(2026, 4, 30);
    let (mut snapshot, book, cash_vid, ap_vid, doc_oid) = test_fixture(apr30);
    let exp_vid = account_vid(book.book_id, "6000");
    let usd = book.units.lookup("USD").unwrap();
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let due = |ordinal: u16, date: DateDay, amount: i128| InlineObligationTerms {
        ordinal,
        status: ObligationStatus::Contractual,
        installments: vec![ObligationInstallment {
            due_date: date,
            amount,
        }],
    };

    // Cash of 200 on Jan 2.
    snapshot.entries.push(make_posting(
        &book,
        VId(30),
        day(2026, 1, 2),
        EntryClass::ORIGINAL,
        vec![
            LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 200)),
            LegPayload::simple(Side::Credit, exp_vid, Amount::new(usd, 200)),
        ],
        Vec::new(),
        doc_oid,
    ));
    // Apr 1: two payables of 200, due May 10 and May 20.
    let legs = vec![
        LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 400)),
        LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 200)),
        LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 200)),
    ];
    let terms = [due(1, day(2026, 5, 10), 200), due(2, day(2026, 5, 20), 200)];
    let invoice = make_posting(
        &book,
        VId(31),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        legs.clone(),
        vec![InlineObligationTerms::to_extension_for_legs(&terms, &legs).unwrap()],
        doc_oid,
    );
    let invoice_ref = EntryRef {
        vid: invoice.vid,
        entry_digest: invoice.entry.entry_digest,
    };
    snapshot.entries.push(invoice);
    // May 10, after the as-of day: the first payable is paid from cash.
    let mut pay = LegPayload::simple(Side::Debit, ap_vid, Amount::new(usd, 200));
    pay.settles.push(Settlement {
        target: invoice_ref,
        ordinal: 1,
        amount: Amount::new(usd, 200),
    });
    snapshot.entries.push(make_posting(
        &book,
        VId(32),
        day(2026, 5, 10),
        EntryClass::ORIGINAL,
        vec![
            pay,
            LegPayload::simple(Side::Credit, cash_vid, Amount::new(usd, 200)),
        ],
        Vec::new(),
        doc_oid,
    ));

    let run = |snapshot: &Snapshot| {
        let schedule = schedule_from_inline_extensions(procedure, snapshot, apr30)
            .unwrap()
            .unwrap();
        let mut meter = Meter::new(procedure, None, None);
        evaluate_cash_flow_solvency(procedure, snapshot, &book, 30, &schedule, &mut meter)
    };
    let report = run(&snapshot).unwrap();
    let unit = &report.units[&(usd.0, None)];
    assert_eq!(unit.liquid_cash, 200);
    assert_eq!(
        unit.maturing_obligations, 400,
        "both payables were open on Apr 30"
    );
    assert_eq!(unit.shortfall, 200);
    assert_eq!(report.findings.len(), 1);

    // Apr 15: an accrual of 100 due May 15, reversed on May 2. It was open on
    // Apr 30, so it is judged there.
    let accrual_legs = vec![
        LegPayload::simple(Side::Debit, exp_vid, Amount::new(usd, 100)),
        LegPayload::simple(Side::Credit, ap_vid, Amount::new(usd, 100)),
    ];
    let accrual = make_posting(
        &book,
        VId(33),
        day(2026, 4, 15),
        EntryClass::ORIGINAL,
        accrual_legs.clone(),
        vec![
            InlineObligationTerms::to_extension_for_legs(
                &[due(1, day(2026, 5, 15), 100)],
                &accrual_legs,
            )
            .unwrap(),
        ],
        doc_oid,
    );
    let reversal = make_reversal(&book, VId(34), day(2026, 5, 2), &accrual, doc_oid);
    snapshot.entries.push(accrual);
    snapshot.entries.push(reversal);
    let report = run(&snapshot).unwrap();
    let unit = &report.units[&(usd.0, None)];
    assert_eq!(unit.maturing_obligations, 500);
    assert_eq!(unit.shortfall, 300);
}

/// fa-gebi: an inline valuation posted after the as-of day did not exist on
/// it. Version 2 read every live entry, so such a valuation was extracted
/// and then refused as future-effective, failing the balance-sheet run.
pub(super) fn run_balance_sheet_reads_no_valuation_posted_after_the_as_of_day() {
    let apr30 = day(2026, 4, 30);
    let (mut snapshot, book, cash_vid, _, doc_oid) = test_fixture(apr30);
    let exp_vid = account_vid(book.book_id, "6000");
    let usd = book.units.lookup("USD").unwrap();
    let valuation = |id: &str, effective_date: DateDay| {
        InlineValuationTerms::to_extension(&[InlineValuationTerms {
            valuation_id: id.into(),
            subject: ValuationSubject::Account(cash_vid),
            entity: None,
            unit: usd,
            basis_law: ValuationBasisLaw::SignedDelta,
            applicability: ValuationApplicabilityLaw::ExactAsOf { effective_date },
            signed_amount: 10,
            supersedes: None,
        }])
        .unwrap()
    };
    for (vid, posted, id) in [
        (VId(40), apr30, "VAL-APR"),
        (VId(41), day(2026, 5, 3), "VAL-MAY"),
    ] {
        snapshot.entries.push(make_posting(
            &book,
            vid,
            posted,
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 50)),
                LegPayload::simple(Side::Credit, exp_vid, Amount::new(usd, 50)),
            ],
            vec![valuation(id, posted)],
            doc_oid,
        ));
    }
    let schedule = valuation_schedule_from_inline_extensions(
        crate::cutoff::SolvencyBalanceSheetTest::ID,
        &snapshot,
    )
    .unwrap()
    .expect("the Apr 30 valuation is inline");
    assert_eq!(schedule.as_of, apr30);
    let ids: Vec<&str> = schedule
        .valuations
        .iter()
        .map(|v| v.valuation_id.as_str())
        .collect();
    assert_eq!(ids, ["VAL-APR"]);
}

fn linked_commitment_fixture() -> (Snapshot, BookContext, AuthenticatedObligationSchedule) {
    let as_of = day(2026, 4, 30);
    let (mut snapshot, book, cash, payable, document) = test_fixture(as_of);
    let usd = book.units.lookup("USD").unwrap();
    let expense = account_vid(book.book_id, "6000");
    let legs = vec![
        LegPayload::simple(Side::Debit, cash, Amount::new(usd, 200)),
        LegPayload::simple(Side::Debit, expense, Amount::new(usd, 150)),
        LegPayload::simple(Side::Credit, payable, Amount::new(usd, 350)),
    ];
    let terms = InlineObligationTerms::to_extension_for_legs(
        &[InlineObligationTerms {
            ordinal: 2,
            status: ObligationStatus::Contractual,
            installments: vec![
                ObligationInstallment {
                    due_date: day(2026, 5, 10),
                    amount: 160,
                },
                ObligationInstallment {
                    due_date: day(2026, 6, 15),
                    amount: 190,
                },
            ],
        }],
        &legs,
    )
    .unwrap();
    let invoice = make_posting(
        &book,
        VId(20),
        day(2026, 4, 1),
        EntryClass::ORIGINAL,
        legs,
        vec![terms],
        document,
    );
    let target = EntryRef {
        vid: invoice.vid,
        entry_digest: invoice.entry.entry_digest,
    };
    snapshot.entries.push(invoice);
    let mut payment = LegPayload::simple(Side::Debit, payable, Amount::new(usd, 100));
    payment.settles.push(Settlement {
        target,
        ordinal: 2,
        amount: Amount::new(usd, 100),
    });
    snapshot.entries.push(make_posting(
        &book,
        VId(21),
        day(2026, 4, 20),
        EntryClass::ORIGINAL,
        vec![
            payment,
            LegPayload::simple(Side::Credit, cash, Amount::new(usd, 100)),
        ],
        Vec::new(),
        document,
    ));
    let mut schedule =
        schedule_from_inline_extensions(crate::cutoff::SolvencyCashFlowTest::ID, &snapshot, as_of)
            .unwrap()
            .unwrap();
    for (id, due_date, amount, settles_entry) in [
        ("INVOICE-MAY", day(2026, 5, 10), 60, Some((VId(20), 2))),
        ("INVOICE-JUNE", day(2026, 6, 15), 190, Some((VId(20), 2))),
        ("RENT", day(2026, 5, 20), 70, None),
    ] {
        schedule.commitments.push(DeclaredCommitment {
            commitment_id: id.into(),
            due_date,
            amount: Amount::new(usd, amount),
            entity: None,
            settles_entry,
            evidence_refs: schedule.obligations[0].evidence_refs.clone(),
        });
    }
    (snapshot, book, schedule)
}

#[test]
fn linked_commitments_match_remaining_installments_across_the_horizon() {
    let (snapshot, book, schedule) = linked_commitment_fixture();
    let usd = book.units.lookup("USD").unwrap();
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let evaluate = |schedule: &AuthenticatedObligationSchedule, horizon_days| {
        let mut meter = Meter::new(procedure, None, None);
        evaluate_cash_flow_solvency(
            procedure,
            &snapshot,
            &book,
            horizon_days,
            schedule,
            &mut meter,
        )
    };

    // The same debt has two distinct payment commitments. May's original
    // 160 installment has 60 left after the payment; June's 190 is deferred.
    // Only the separately declared rent adds another 70 to the amount due.
    for horizon_days in [30, 60] {
        let report = evaluate(&schedule, horizon_days).unwrap();
        assert_eq!(report.units.len(), 1);
        let unit = &report.units[&(usd.0, None)];
        assert_eq!(unit.liquid_cash, 100);
        assert_eq!(unit.maturing_commitments, 70);
        let (maturing, deferred, shortfall) = if horizon_days == 30 {
            (60, 190, 30)
        } else {
            (250, 0, 220)
        };
        assert_eq!(unit.maturing_obligations, maturing);
        assert_eq!(unit.deferred_obligations, deferred);
        assert_eq!(unit.shortfall, shortfall);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].statistic.value, shortfall);
    }

    // Explicit schedules may already state the remaining amounts. Relief
    // must not be applied to May's 60 a second time.
    let mut remaining = schedule.clone();
    remaining.obligations[0].installments[0].amount = 60;
    let report = evaluate(&remaining, 30).unwrap();
    let unit = &report.units[&(usd.0, None)];
    assert_eq!(unit.maturing_obligations, 60);
    assert_eq!(unit.deferred_obligations, 190);
    assert_eq!(unit.maturing_commitments, 70);
    assert_eq!(unit.shortfall, 30);

    // An explicit schedule can split the same due date over several rows.
    // Match the aggregate remaining payment, irrespective of row order.
    let unsplit = &unit.liquidity_envelope;
    for may_amounts in [[110, 50], [50, 110]] {
        let mut split = schedule.clone();
        split.obligations[0].installments = vec![
            ObligationInstallment {
                due_date: day(2026, 6, 15),
                amount: 190,
            },
            ObligationInstallment {
                due_date: day(2026, 5, 10),
                amount: may_amounts[0],
            },
            ObligationInstallment {
                due_date: day(2026, 5, 10),
                amount: may_amounts[1],
            },
        ];
        let report = evaluate(&split, 30).unwrap();
        let unit = &report.units[&(usd.0, None)];
        assert_eq!(
            unit.selected_obligations,
            [(VId(20), 2, day(2026, 5, 10), 60)]
        );
        assert_eq!(&unit.liquidity_envelope, unsplit);
        assert_eq!(unit.maturing_obligations, 60);
        assert_eq!(unit.deferred_obligations, 190);
        assert_eq!(unit.maturing_commitments, 70);
        assert_eq!(unit.shortfall, 30);
    }

    let mut duplicate = schedule.clone();
    let mut repeated = duplicate.commitments[0].clone();
    repeated.commitment_id = "SECOND-MAY-PAYMENT".into();
    duplicate.commitments.push(repeated);
    assert!(matches!(
        evaluate(&duplicate, 30),
        Err(LanternError::Parameter { name, message, .. })
            if name == "commitments" && message.contains("same installment")
    ));
}

#[test]
fn linked_commitments_refuse_unmatched_or_inconsistent_liabilities() {
    let (mut snapshot, book, schedule) = linked_commitment_fixture();
    let usd = book.units.lookup("USD").unwrap();
    let eur = book.units.lookup("EUR").unwrap();
    let procedure = crate::cutoff::SolvencyCashFlowTest::ID;
    let evaluate = |snapshot: &Snapshot, schedule: &AuthenticatedObligationSchedule| {
        let mut meter = Meter::new(procedure, None, None);
        evaluate_cash_flow_solvency(procedure, snapshot, &book, 30, schedule, &mut meter)
    };
    let mut cases = Vec::new();
    let mut wrong_unit = schedule.clone();
    wrong_unit.commitments[0].amount = Amount::new(eur, 60);
    cases.push(("wrong unit", wrong_unit, "unit/entity"));
    let mut wrong_entity = schedule.clone();
    wrong_entity.commitments[0].entity = Some(VId(70));
    cases.push(("wrong entity", wrong_entity, "unit/entity"));
    for amount in [59, 61, 160] {
        let mut wrong_amount = schedule.clone();
        wrong_amount.commitments[0].amount = Amount::new(usd, amount);
        cases.push((
            "wrong remaining amount",
            wrong_amount,
            "does not equal remaining",
        ));
    }
    for due_date in [day(2026, 4, 15), day(2026, 5, 11), day(2026, 6, 16)] {
        let mut wrong_date = schedule.clone();
        wrong_date.commitments[0].due_date = due_date;
        cases.push((
            "wrong due date",
            wrong_date,
            "no remaining contractual installment",
        ));
    }
    // Moving June's payment into the May horizon must not make the newly
    // declared outflow disappear behind the still-deferred liability.
    let mut accelerated = schedule.clone();
    accelerated.commitments[1].due_date = day(2026, 5, 15);
    cases.push((
        "accelerated deferred payment",
        accelerated,
        "no remaining contractual installment",
    ));
    for target in [(VId(999), 2), (VId(20), 1)] {
        let mut unmatched = schedule.clone();
        unmatched.commitments[0].settles_entry = Some(target);
        cases.push((
            "unknown entry or wrong ordinal",
            unmatched,
            "unknown or unscheduled",
        ));
    }
    let mut disputed = schedule.clone();
    disputed.obligations[0].status = ObligationStatus::Disputed { reason_code: 1 };
    disputed.obligations[0].installments.clear();
    cases.push(("disputed liability", disputed, "non-contractual"));
    // Validate a repeated target before deciding that its payment was already
    // represented: a conflicting second amount is not a harmless duplicate.
    let mut conflict = schedule.clone();
    let mut conflicting = conflict.commitments[0].clone();
    conflicting.commitment_id = "CONFLICTING-MAY-PAYMENT".into();
    conflicting.amount = Amount::new(usd, 61);
    conflict.commitments.push(conflicting);
    cases.push((
        "conflicting duplicate",
        conflict,
        "does not equal remaining",
    ));

    for (case, invalid, expected) in cases {
        match evaluate(&snapshot, &invalid) {
            Err(LanternError::Parameter { name, message, .. }) => {
                assert_eq!(name, "commitments", "{case}: {message}");
                assert!(message.contains(expected), "{case}: {message}");
            }
            other => panic!("{case} must refuse the linked commitment: {other:?}"),
        }
    }

    // A fully paid liability remains a known scheduled leg, but there is no
    // outstanding installment that a new commitment can safely duplicate.
    let invoice = snapshot
        .entries
        .iter()
        .find(|entry| entry.vid == VId(20))
        .unwrap();
    let payable = schedule.obligations[0].account;
    let cash = account_vid(book.book_id, "1000");
    let document = schedule.obligations[0].evidence_refs[0].document_oid;
    let mut final_payment = LegPayload::simple(Side::Debit, payable, Amount::new(usd, 250));
    final_payment.settles.push(Settlement {
        target: EntryRef {
            vid: invoice.vid,
            entry_digest: invoice.entry.entry_digest,
        },
        ordinal: 2,
        amount: Amount::new(usd, 250),
    });
    snapshot.entries.push(make_posting(
        &book,
        VId(22),
        day(2026, 4, 29),
        EntryClass::ORIGINAL,
        vec![
            final_payment,
            LegPayload::simple(Side::Credit, cash, Amount::new(usd, 250)),
        ],
        Vec::new(),
        document,
    ));
    assert!(matches!(
        evaluate(&snapshot, &schedule),
        Err(LanternError::Parameter { name, message, .. })
            if name == "commitments" && message.contains("no remaining contractual installment")
    ));
}

/// Acceptance test for `fa-r8zg.3`: exact min-plus liquidity envelope under
/// `ConservativeOutflowsFirst` vs `EndOfDayNet`, mid-horizon credit-line ceiling
/// expiry, covenant minimum-cash floor breach, and empty-schedule edge case.
pub(super) fn run_cash_flow_solvency_min_plus_envelope() {
    let d0 = day(2026, 5, 1);
    let d5 = day(2026, 5, 6);
    let d10 = day(2026, 5, 11);
    let d20 = day(2026, 5, 21);
    let d30 = day(2026, 5, 31);
    let ob_a = Oid([0x11; 32]);
    let ob_b = Oid([0x22; 32]);
    let inf_a = Oid([0x33; 32]);
    let line_id = Oid([0x44; 32]);
    let cov_id = Oid([0x55; 32]);

    // 1. Same-day ordering: opening cash 100, Day 5 outflow 500 AND Day 5 inflow 600.
    // Under ConservativeOutflowsFirst, intraday headroom hits -400 on Day 5 (breach!).
    // Under EndOfDayNet, Day 5 closes at +200 (solvent!).
    let outflows = vec![ScheduledCashOutflow {
        obligation_oid: ob_a,
        due_date: d5,
        amount_mantissa: 500,
    }];
    let inflows = vec![ScheduledCashInflow {
        inflow_oid: inf_a,
        due_date: d5,
        amount_mantissa: 600,
    }];
    let conservative = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::ConservativeOutflowsFirst,
        100,
        &outflows,
        &inflows,
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(conservative.first_breach_date, Some(d5));
    assert_eq!(conservative.peak_deficit_mantissa, 400);
    assert_eq!(conservative.min_headroom_mantissa, -400);
    assert_eq!(conservative.triggering_obligation_oid, Some(ob_a));
    assert!(
        conservative
            .canonical_bytes()
            .unwrap()
            .starts_with(LIQUIDITY_ENVELOPE_FORMAT)
    );

    let eod = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::EndOfDayNet,
        100,
        &outflows,
        &inflows,
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(eod.first_breach_date, None);
    assert_eq!(eod.peak_deficit_mantissa, 0);
    assert_eq!(eod.min_headroom_mantissa, 100);

    // 2. Credit-line ceiling expires mid-horizon on Day 10 (after Day 5 draw keeps it solvent),
    // causing an immediate breach on Day 11 when the 500 facility expires while cash is -200!
    let credit = vec![CreditLineFacility {
        facility_oid: line_id,
        ceiling_mantissa: 500,
        available_from: d0,
        expires_on: d10,
    }];
    let expiry_env = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::ConservativeOutflowsFirst,
        300,
        &[ScheduledCashOutflow {
            obligation_oid: ob_a,
            due_date: d5,
            amount_mantissa: 500,
        }],
        &[ScheduledCashInflow {
            inflow_oid: inf_a,
            due_date: d20,
            amount_mantissa: 1_000,
        }],
        &credit,
        &[],
    )
    .unwrap();
    let d11 = day(2026, 5, 12);
    assert_eq!(expiry_env.first_breach_date, Some(d11));
    assert_eq!(expiry_env.peak_deficit_mantissa, 200);
    assert_eq!(expiry_env.triggering_obligation_oid, None);

    // Expiry has already left cash 200 short before the next 50 is due.
    // Only a receipt that first restores net headroom can make the new
    // obligation the cause of the breach.
    let next = ScheduledCashOutflow {
        obligation_oid: ob_b,
        due_date: d11,
        amount_mantissa: 50,
    };
    let after_expiry = [outflows[0].clone(), next];
    let receipt = [ScheduledCashInflow {
        inflow_oid: inf_a,
        due_date: d11,
        amount_mantissa: 200,
    }];
    for (order, arrivals, peak, trigger) in [
        (SameDayOrder::EndOfDayNet, &[][..], 250, None),
        (
            SameDayOrder::ConservativeOutflowsFirst,
            &receipt[..],
            250,
            None,
        ),
        (SameDayOrder::EndOfDayNet, &receipt[..], 50, Some(ob_b)),
    ] {
        let path = evaluate_liquidity_envelope(
            "solvency.cash_flow_test",
            d0,
            d30,
            order,
            300,
            &after_expiry,
            arrivals,
            &credit,
            &[],
        )
        .unwrap();
        assert_eq!(path.first_breach_date, Some(d11));
        assert_eq!(path.peak_deficit_mantissa, peak);
        assert_eq!(path.triggering_obligation_oid, trigger);
    }

    // 3. Covenant minimum-cash floor (250) breached on Day 5 by second obligation ob_b.
    let cov = vec![CovenantFloor {
        covenant_oid: cov_id,
        min_cash_mantissa: 250,
        effective_from: d0,
        effective_through: d30,
    }];
    let cov_env = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::ConservativeOutflowsFirst,
        500,
        &[
            ScheduledCashOutflow {
                obligation_oid: ob_a,
                due_date: d5,
                amount_mantissa: 200, // leaves 300 >= 250 ok
            },
            ScheduledCashOutflow {
                obligation_oid: ob_b,
                due_date: d5,
                amount_mantissa: 100, // leaves 200 < 250 -> triggers breach!
            },
        ],
        &[],
        &[],
        &cov,
    )
    .unwrap();
    assert_eq!(cov_env.first_breach_date, Some(d5));
    assert_eq!(cov_env.peak_deficit_mantissa, 50);
    assert_eq!(cov_env.triggering_obligation_oid, Some(ob_b));

    // 4. Empty-schedule edge case: stays solvent with headroom == initial_cash.
    let empty = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::ConservativeOutflowsFirst,
        750,
        &[],
        &[],
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(empty.first_breach_date, None);
    assert_eq!(empty.peak_deficit_mantissa, 0);
    assert_eq!(empty.min_headroom_mantissa, 750);
    assert_eq!(empty.points.len(), 1);
}

#[test]
fn cash_flow_rejects_double_counting_and_accepts_disjoint_credit_windows() {
    let d0 = day(2026, 5, 1);
    let d1 = day(2026, 5, 2);
    let d2 = day(2026, 5, 3);
    let calculate = |outflows: &[ScheduledCashOutflow],
                     inflows: &[ScheduledCashInflow],
                     lines: &[CreditLineFacility]| {
        evaluate_liquidity_envelope(
            "solvency.cash_flow_test",
            d0,
            d2,
            SameDayOrder::EndOfDayNet,
            0,
            outflows,
            inflows,
            lines,
            &[],
        )
    };
    let pay = ScheduledCashOutflow {
        obligation_oid: Oid([1; 32]),
        due_date: d1,
        amount_mantissa: 150,
    };
    let receipt = ScheduledCashInflow {
        inflow_oid: Oid([2; 32]),
        due_date: d1,
        amount_mantissa: 100,
    };
    let line = CreditLineFacility {
        facility_oid: Oid([3; 32]),
        ceiling_mantissa: 100,
        available_from: d0,
        expires_on: d1,
    };
    let due = std::slice::from_ref(&pay);
    let mut renewal = CreditLineFacility {
        available_from: d1,
        expires_on: d2,
        ..line.clone()
    };
    for (result, field) in [
        (calculate(&[pay.clone(), pay.clone()], &[], &[]), "outflows"),
        (calculate(due, &[receipt.clone(), receipt], &[]), "inflows"),
        (
            calculate(due, &[], &[renewal.clone(), line.clone()]),
            "credit_lines",
        ),
    ] {
        assert!(matches!(result, Err(LanternError::Parameter { name, .. }) if name == field));
    }
    renewal.available_from = d2;
    let path = calculate(due, &[], &[renewal, line]).unwrap();
    assert_eq!(path.first_breach_date, Some(d1));
    assert_eq!(path.peak_deficit_mantissa, 50);
    assert!(path.points.iter().all(|p| p.credit_ceiling == 100));
}
