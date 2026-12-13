//! Receipt-bound inline maturity schedules must reproduce the native cash-flow
//! screen after the source book is gone. These fixtures distinguish booked
//! liabilities, contractual due dates, actual settlement relief and receivables.

use super::*;
use fa_model::obligation::{InlineObligationTerms, ObligationInstallment, ObligationStatus};

fn cash_request(f: &Fixture, through: u8, horizon: u32) -> ProcedureRequest {
    let mut selected = request(f, "solvency.cash_flow_test", Some(through));
    selected.parameters = selected
        .parameters
        .set("horizon_days", i128::from(horizon))
        .unwrap();
    selected
}

fn term(ordinal: u16, dates: &[(DateDay, i128)]) -> InlineObligationTerms {
    InlineObligationTerms {
        ordinal,
        status: ObligationStatus::Contractual,
        installments: dates
            .iter()
            .map(|&(due_date, amount)| ObligationInstallment { due_date, amount })
            .collect(),
    }
}

fn post_with_terms(
    f: &mut Fixture,
    source: VId,
    key: &[u8],
    date: u8,
    transfer: (&str, &str, i128),
    terms: &[InlineObligationTerms],
    entity: Option<&str>,
) -> VId {
    let mut proposal = template(f, source, key, date);
    let (from, to, amount) = transfer;
    proposal.legs = vec![
        LegPayload::simple(Side::Credit, f.id(from), Amount::new(f.unit, amount)),
        LegPayload::simple(Side::Debit, f.id(to), Amount::new(f.unit, amount)),
    ];
    if let Some(entity) = entity {
        let entity = fa_model::entity_value_vid(f.book.context().book_id, entity);
        for leg in &mut proposal.legs {
            leg.dimension_set
                .push((fa_model::LEGAL_ENTITY_DIMENSION, entity));
        }
    }
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    if !terms.is_empty() {
        proposal.schema_minor = proposal.schema_minor.max(fa_model::entry::EXTENSIONS_MINOR);
        proposal
            .extensions
            .push(InlineObligationTerms::to_extension_for_legs(terms, &proposal.legs).unwrap());
    }
    post(f, proposal)
}

fn pay_liability(
    f: &mut Fixture,
    source: VId,
    debt: VId,
    key: &[u8],
    date: u8,
    amount: i128,
) -> VId {
    let (target, _) = f.book.read_entry(&f.cx(), debt).unwrap().unwrap();
    let mut proposal = template(f, source, key, date);
    proposal.legs = vec![
        LegPayload::simple(Side::Credit, f.id("1000"), Amount::new(f.unit, amount)),
        LegPayload::simple(Side::Debit, f.id("2000"), Amount::new(f.unit, amount)),
    ];
    proposal.legs[1].settles.push(fa_model::Settlement {
        target: fa_model::EntryRef {
            vid: debt,
            entry_digest: target.entry_digest,
        },
        ordinal: 0,
        amount: Amount::new(f.unit, amount),
    });
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    post(f, proposal)
}

#[test]
fn scheduled_cash_flow_replays_installment_relief_overdrafts_disputes_and_history() {
    let mut f = Fixture::new(248);
    f.assign_role("1000", "cash");
    f.assign_role("1010", "cash");
    liability_account(&mut f, "2000");
    liability_account(&mut f, "2010");
    let (source, _) = f.post(1, "3000", "1000", 10_000, false);
    f.post(2, "1010", "6000", 8_000, false);
    let debt = post_with_terms(
        &mut f,
        source,
        b"scheduled-installments",
        3,
        ("2000", "6000", 12_000),
        &[term(
            0,
            &[
                (day(10), 4_000),
                (day(20), 3_000),
                (DateDay::from_ymd(2026, 2, 15).unwrap(), 5_000),
            ],
        )],
        None,
    );
    post_with_terms(
        &mut f,
        source,
        b"disputed-obligation",
        4,
        ("2010", "6000", 9_000),
        &[InlineObligationTerms {
            ordinal: 0,
            status: ObligationStatus::Disputed { reason_code: 0 },
            installments: Vec::new(),
        }],
        None,
    );

    let original = f.certify(&cash_request(&f, 5, 15));
    assert_eq!(original.report.findings.len(), 1);
    let finding = &original.report.findings[0];
    assert_eq!(finding.statistic.value, 5_000);
    assert_eq!(finding.statistic.population, 4);
    assert_eq!(
        (
            original.report.work.entries,
            original.report.work.legs,
            original.report.work.comparisons,
        ),
        (4, 8, 5),
    );
    assert!(finding.narrative.contains(
        "liquid_cash=2000, expected_inflows=0, maturing_obligations=7000, maturing_commitments=0, deferred_obligations=5000, disputed_obligations=9000, shortfall=5000"
    ));
    let document = f.evidence[0].document_oid;
    assert_eq!(finding.cites.last(), Some(&Cite::Document(document)));

    let payment = pay_liability(
        &mut f,
        source,
        debt,
        b"scheduled-partial-payment",
        12,
        2_500,
    );
    let before_payment = f.certify(&cash_request(&f, 5, 15));
    assert_eq!(before_payment.report.findings, original.report.findings);
    let relieved = f.certify(&cash_request(&f, 15, 5));
    assert_eq!(relieved.report.findings[0].statistic.value, 4_500);
    assert_eq!(relieved.report.findings[0].statistic.population, 5);
    assert_eq!(relieved.report.work.comparisons, 6);
    assert!(
        relieved.report.findings[0]
            .narrative
            .contains("liquid_cash=0, expected_inflows=0, maturing_obligations=4500")
    );

    reverse(&mut f, payment, b"reverse-later-payment", 25);
    let historical = f.certify(&cash_request(&f, 15, 5));
    assert_eq!(historical.report.findings, relieved.report.findings);
    let restored = f.certify(&cash_request(&f, 25, 5));
    assert_eq!(restored.report.findings[0].statistic.value, 5_000);
    unassign_role(&mut f, "1000", "cash");
    unassign_role(&mut f, "1010", "cash");
    let key = f.book.checkpoint_public_key();
    let artifacts: Vec<_> = [original, before_payment, relieved, historical, restored]
        .into_iter()
        .map(|certified| {
            let produced = produce(&mut f, &certified.certificate);
            (certified, produced)
        })
        .collect();
    drop(f);
    for (certified, produced) in artifacts {
        let verified = verify(&produced, &certified.certificate, key);
        assert_eq!(decode_run(&verified.output).unwrap(), certified.report);
        let procedure = verified.procedure.unwrap();
        let VerifiedProcedureStatistic::ScheduledCashFlowShortfall {
            amount,
            entity,
            documents,
            ..
        } = &procedure.findings[0].statistic
        else {
            panic!("scheduled cash-flow statistic")
        };
        assert_eq!(*amount, certified.report.findings[0].statistic.value);
        assert_eq!(*entity, None);
        assert_eq!(documents, &vec![document.0]);
    }
}

#[test]
fn scheduled_cash_flow_keeps_entities_and_their_evidence_basis_separate() {
    let usd = UnitRegistry::embedded().unwrap().lookup("USD").unwrap();
    let mut f = Fixture::with_entities(
        249,
        ["ALPHA", "BETA"]
            .map(|code| fa_journal::genesis::LegalEntitySpec {
                code: code.into(),
                name: code.into(),
                functional_unit: usd,
            })
            .to_vec(),
    );
    f.assign_role("1000", "cash");
    liability_account(&mut f, "2000");
    let (source, _) = f.post_for_entity(1, "3000", "1000", 1, false, Some("ALPHA"));
    reverse(&mut f, source, b"retire-schedule-template", 1);
    let alpha_cash = post_with_terms(
        &mut f,
        source,
        b"alpha-cash",
        2,
        ("3000", "1000", 10_000),
        &[],
        Some("ALPHA"),
    );
    post_with_terms(
        &mut f,
        source,
        b"beta-cash",
        2,
        ("3000", "1000", 50_000),
        &[],
        Some("BETA"),
    );
    let alpha_debt = post_with_terms(
        &mut f,
        source,
        b"alpha-maturing-debt",
        3,
        ("2000", "6000", 40_000),
        &[term(0, &[(day(20), 40_000)])],
        Some("ALPHA"),
    );
    post_with_terms(
        &mut f,
        source,
        b"beta-deferred-debt",
        3,
        ("2000", "6000", 1_000),
        &[term(0, &[(DateDay::from_ymd(2026, 2, 15).unwrap(), 1_000)])],
        Some("BETA"),
    );
    let certified = f.certify(&cash_request(&f, 5, 15));
    assert_eq!(certified.report.findings.len(), 1);
    assert_eq!(certified.report.findings[0].statistic.value, 30_000);
    // Scheduled v6 counts the complete selected population, across cells.
    assert_eq!(certified.report.findings[0].statistic.population, 4);
    assert_eq!(certified.report.work.comparisons, 6);
    let alpha = fa_model::entity_value_vid(f.book.context().book_id, "ALPHA");
    let document = f.evidence[0].document_oid;
    let key = f.book.checkpoint_public_key();
    let produced = produce(&mut f, &certified.certificate);
    drop(f);
    let verified = verify(&produced, &certified.certificate, key);
    let procedure = verified.procedure.unwrap();
    let VerifiedProcedureStatistic::ScheduledCashFlowShortfall {
        entity,
        entries,
        documents,
        ..
    } = &procedure.findings[0].statistic
    else {
        panic!("scheduled cash-flow statistic")
    };
    assert_eq!(*entity, Some(alpha.0));
    assert_eq!(
        entries.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([alpha_cash.0, alpha_debt.0]),
    );
    assert_eq!(documents, &vec![document.0]);
}

#[test]
fn scheduled_cash_flow_does_not_convert_receivable_maturity_into_expected_cash() {
    let mut f = Fixture::new(250);
    f.assign_role("1000", "cash");
    liability_account(&mut f, "2000");
    liability_account(&mut f, "2010");
    let (source, _) = f.post(1, "3000", "1000", 5_000, false);
    post_with_terms(
        &mut f,
        source,
        b"mixed-side-contractual-terms",
        2,
        ("2000", "1020", 10_000),
        &[term(0, &[(day(20), 10_000)]), term(1, &[(day(10), 10_000)])],
        None,
    );
    let certified = f.certify(&cash_request(&f, 5, 15));
    assert_eq!(certified.report.findings.len(), 1);
    assert_eq!(certified.report.findings[0].statistic.value, 5_000);
    assert_eq!(certified.report.findings[0].statistic.population, 2);
    assert!(
        certified.report.findings[0]
            .narrative
            .contains("expected_inflows=0")
    );
    let (omitted, _) = f.post(3, "2010", "6000", 1_000, false);
    let before = f.head();
    let refusal = f
        .book
        .certify_procedure(
            &f.cx(),
            PRINCIPAL,
            &cap(&["read", "produce"]),
            &cash_request(&f, 5, 15),
        )
        .expect_err("a surviving maturity declaration requires every open liability");
    // Incomplete obligations are an input error, as on the CLI. A missing
    // cash role is a distinct RoleUnassigned refusal (covered in extended).
    assert_eq!(refusal.exit(), fa_journal::exit::USAGE);
    assert!(
        matches!(
            &refusal,
            BookError::Lantern(fa_lantern::LanternError::Parameter { procedure, name, message })
                if procedure == "solvency.cash_flow_test"
                    && name == "obligations"
                    && message.contains("incomplete obligation schedule")
                    && message.contains(&format!("({:032x}, 0)", omitted.0))
                    && message.contains("remaining amount 1000 is omitted")
        ),
        "{refusal:?}"
    );
    assert_eq!(f.head(), before);
    let key = f.book.checkpoint_public_key();
    let produced = produce(&mut f, &certified.certificate);
    drop(f);
    verify(&produced, &certified.certificate, key);
}

#[test]
fn latest_cash_flow_drops_maturity_terms_on_a_reversed_obligation() {
    let mut f = Fixture::new(250);
    f.assign_role("1000", "cash");
    liability_account(&mut f, "2000");
    let (source, _) = f.post(1, "3000", "1000", 500, false);
    let debt = post_with_terms(
        &mut f,
        source,
        b"obligation",
        2,
        ("2000", "6000", 2_000),
        &[term(0, &[(day(10), 2_000)])],
        None,
    );
    f.post(3, "3000", "1000", 500, false);
    let mut undo = reversal(&f, debt, b"reverse-obligation", 15);
    // The reversal cancels the payable; it declares no receivable maturity.
    undo.extensions.clear();
    post(&mut f, undo);

    let earlier = f.certify(&cash_request(&f, 3, 30));
    assert_eq!(earlier.report.findings[0].statistic.value, 1_000);
    let latest = f.certify(&request(&f, "solvency.cash_flow_test", None));
    assert!(latest.report.findings.is_empty());
    let key = f.book.checkpoint_public_key();
    for certified in [earlier, latest] {
        let produced = produce(&mut f, &certified.certificate);
        verify(&produced, &certified.certificate, key);
    }
}

#[test]
fn scheduled_cash_flow_requires_complete_liabilities_even_with_only_receivable_terms() {
    let mut f = Fixture::new(253);
    f.assign_role("1000", "cash");
    liability_account(&mut f, "2000");
    let (source, _) = f.post(1, "3000", "1000", 5_000, false);
    post_with_terms(
        &mut f,
        source,
        b"debit-only-receivable-maturity",
        2,
        ("3000", "1020", 10_000),
        &[term(1, &[(day(10), 10_000)])],
        None,
    );
    let no_liabilities = f.certify(&cash_request(&f, 5, 15));
    assert!(no_liabilities.report.findings.is_empty());
    assert_eq!(no_liabilities.report.work.comparisons, 1);
    f.post(3, "2000", "6000", 10_000, false);
    let before = f.head();
    let refusal = f
        .book
        .certify_procedure(
            &f.cx(),
            PRINCIPAL,
            &cap(&["read", "produce"]),
            &cash_request(&f, 5, 15),
        )
        .expect_err("debit-only maturity must not select the unscheduled fallback");
    assert!(matches!(
        refusal,
        BookError::Lantern(fa_lantern::LanternError::Parameter { message, .. })
            if message.contains("incomplete obligation schedule")
    ));
    assert_eq!(f.head(), before);
    let key = f.book.checkpoint_public_key();
    let produced = produce(&mut f, &no_liabilities.certificate);
    drop(f);
    verify(&produced, &no_liabilities.certificate, key);
}

#[test]
fn scheduled_cash_flow_allows_missing_maturity_only_after_full_explicit_relief() {
    let mut f = Fixture::new(251);
    f.assign_role("1000", "cash");
    liability_account(&mut f, "2000");
    let (source, _) = f.post(1, "3000", "1000", 5_000, false);
    let debt = post_with_terms(
        &mut f,
        source,
        b"declared-missing-maturity",
        2,
        ("2000", "6000", 5_000),
        &[InlineObligationTerms {
            ordinal: 0,
            status: ObligationStatus::MissingMaturity,
            installments: Vec::new(),
        }],
        None,
    );
    let before = f.head();
    let refusal = f
        .book
        .certify_procedure(
            &f.cx(),
            PRINCIPAL,
            &cap(&["read", "produce"]),
            &cash_request(&f, 2, 5),
        )
        .expect_err("an unpaid obligation with missing maturity cannot supply a schedule");
    assert!(matches!(
        refusal,
        BookError::Lantern(fa_lantern::LanternError::Parameter { message, .. })
            if message.contains("MissingMaturity")
    ));
    assert_eq!(f.head(), before);
    pay_liability(
        &mut f,
        source,
        debt,
        b"fully-paid-missing-maturity",
        3,
        5_000,
    );
    let cleared = f.certify(&cash_request(&f, 4, 5));
    assert!(cleared.report.findings.is_empty());
    assert_eq!(cleared.report.work.comparisons, 4);
    let key = f.book.checkpoint_public_key();
    let produced = produce(&mut f, &cleared.certificate);
    drop(f);
    verify(&produced, &cleared.certificate, key);
}

#[test]
fn scheduled_cash_flow_refuses_resealed_amounts_documents_population_and_work() {
    let mut f = Fixture::new(252);
    f.assign_role("1000", "cash");
    liability_account(&mut f, "2000");
    let (source, _) = f.post(1, "3000", "1000", 1_000, false);
    post_with_terms(
        &mut f,
        source,
        b"tamper-schedule",
        2,
        ("2000", "6000", 5_000),
        &[term(0, &[(day(20), 5_000)])],
        None,
    );
    let certified = f.certify(&cash_request(&f, 5, 15));
    assert_eq!(certified.report.findings[0].statistic.value, 4_000);
    let key = f.book.checkpoint_public_key();
    let produced = produce(&mut f, &certified.certificate);
    drop(f);
    verify(&produced, &certified.certificate, key);
    for variant in [
        "amount",
        "document",
        "omitted-document",
        "population",
        "work",
        "method",
        "omitted",
    ] {
        let mut forged = certified.certificate.clone();
        let report = &mut forged.report;
        match variant {
            "amount" => report.findings[0].statistic.value += 1,
            "document" => {
                let cite = report.findings[0]
                    .cites
                    .iter_mut()
                    .find(|cite| matches!(cite, Cite::Document(_)))
                    .unwrap();
                *cite = Cite::Document(Oid([0xee; 32]));
            }
            "omitted-document" => {
                report.findings[0]
                    .cites
                    .retain(|cite| !matches!(cite, Cite::Document(_)));
            }
            "population" => report.findings[0].statistic.population += 1,
            "work" => report.work.comparisons += 1,
            "method" => report.findings[0]
                .narrative
                .push_str(" invented future cash"),
            "omitted" => report.findings.clear(),
            _ => unreachable!(),
        }
        reseal(&mut forged);
        let bytes = replace_certificate(&produced.bundle.bytes, &forged);
        let error =
            verify_report_expected(&bytes, &[key], None, None, Some(forged.digest())).unwrap_err();
        assert_eq!(
            error.predicate, "procedure_recomputation",
            "{variant}: {error:?}"
        );
    }
}
