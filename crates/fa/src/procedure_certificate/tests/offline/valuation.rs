//! Account-valued solvency must cross the independent verifier boundary with
//! exact signed bases, dated supersession and its original intake commitments.

use super::*;
use fa_model::valuation::{
    InlineValuationTerms, ValuationApplicabilityLaw, ValuationBasisLaw, ValuationSubject,
};

fn adjustment(
    f: &Fixture,
    id: &str,
    account: &str,
    amount: i128,
    as_of: u8,
) -> InlineValuationTerms {
    InlineValuationTerms {
        valuation_id: id.into(),
        subject: ValuationSubject::Account(f.id(account)),
        entity: None,
        unit: f.unit,
        basis_law: ValuationBasisLaw::SignedDelta,
        applicability: ValuationApplicabilityLaw::ExactAsOf {
            effective_date: day(as_of),
        },
        signed_amount: amount,
        supersedes: None,
    }
}

fn valued_post(
    f: &mut Fixture,
    source: VId,
    key: &[u8],
    date: u8,
    transfer: (&str, &str, i128),
    terms: &[InlineValuationTerms],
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
    proposal.evidence = f.evidence.clone();
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    if !terms.is_empty() {
        proposal.schema_minor = proposal.schema_minor.max(fa_model::entry::EXTENSIONS_MINOR);
        proposal
            .extensions
            .push(InlineValuationTerms::to_extension(terms).unwrap());
    }
    post(f, proposal)
}

#[test]
fn account_valuations_replay_supersession_contras_haircuts_and_original_recorded_frontiers() {
    let mut f = Fixture::new(244);
    liability_account(&mut f, "2000");
    liability_account(&mut f, "2010");
    let (source, _) = f.post(1, "3000", "1000", 10_000, false);
    f.post(2, "1010", "6000", 8_000, false);
    f.post(3, "2000", "6000", 7_000, false);
    f.post(4, "3000", "2010", 500, false);
    let old = adjustment(&f, "asset-old", "1000", -1_000, 10);
    valued_post(
        &mut f,
        source,
        b"original-appraisal",
        5,
        ("3000", "6000", 1),
        &[old],
        None,
    );
    let prior_document = f.evidence[0].document_oid;
    let original = f.certify(&solvency_request(&f, Some(10), 1_000));
    assert_eq!(original.report.findings.len(), 1);
    assert_eq!(original.report.findings[0].statistic.value, 5_600);
    assert_eq!(original.report.findings[0].statistic.population, 5);
    assert_eq!(original.report.work.comparisons, 5);
    assert_eq!(
        original.report.findings[0].cites.last(),
        Some(&Cite::Document(prior_document))
    );

    let replacement_evidence = Document {
        book_id: f.book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"New appraisal and liability valuation".to_vec(),
    };
    let cx = f.cx();
    f.runtime
        .block_on(f.book.add_document(&cx, &replacement_evidence))
        .unwrap()
        .unwrap();
    f.evidence = vec![replacement_evidence.evidence_ref(1)];
    let current_document = f.evidence[0].document_oid;
    let mut replacement = adjustment(&f, "asset-new", "1000", 13_000, 20);
    replacement.basis_law = ValuationBasisLaw::AbsoluteSignedBasis;
    replacement.applicability = ValuationApplicabilityLaw::EffectiveWindow {
        effective_from: day(20),
        effective_through: day(30),
    };
    replacement.supersedes = Some("asset-old".into());
    let mut debt = adjustment(&f, "debt", "2000", 2_000, 20);
    debt.applicability = replacement.applicability;
    valued_post(
        &mut f,
        source,
        b"replacement-appraisal",
        20,
        ("3000", "6000", 1),
        &[replacement, debt],
        None,
    );
    let historical = f.certify(&solvency_request(&f, Some(10), 1_000));
    assert_eq!(historical.report.findings, original.report.findings);
    let first_day = f.certify(&solvency_request(&f, Some(20), 1_000));
    let last_day = f.certify(&solvency_request(&f, Some(30), 1_000));
    assert_eq!(first_day.report.findings, last_day.report.findings);
    assert_eq!(last_day.report.findings[0].statistic.value, 4_000);
    assert_eq!(last_day.report.findings[0].statistic.population, 6);
    assert_eq!(last_day.report.work.comparisons, 7);
    assert!(last_day.report.findings[0].narrative.contains(
        "book_asset_basis=2000, asset_basis=5000, adjusted_assets=4500, book_liabilities=6500, total_liabilities=8500"
    ));
    let mut documents = [prior_document, current_document];
    documents.sort_unstable();
    assert!(
        last_day.report.findings[0]
            .cites
            .ends_with(&documents.map(Cite::Document),)
    );
    let before = f.head();
    let refusal = f
        .book
        .certify_procedure(
            &f.cx(),
            PRINCIPAL,
            &cap(&["read", "produce"]),
            &solvency_request(&f, Some(31), 1_000),
        )
        .expect_err("the last active window is stale, even though its predecessor was exact-dated");
    assert!(matches!(
        refusal,
        BookError::Lantern(fa_lantern::LanternError::Parameter { message, .. })
            if message.contains("stale EffectiveWindow")
    ));
    assert_eq!(f.head(), before);

    let key = f.book.checkpoint_public_key();
    let artifacts = [original, historical, first_day, last_day]
        .into_iter()
        .map(|certified| {
            let produced = produce(&mut f, &certified.certificate);
            (certified, produced)
        })
        .collect::<Vec<_>>();
    drop(f);
    for (index, (certified, produced)) in artifacts.into_iter().enumerate() {
        let verified = verify(&produced, &certified.certificate, key);
        let procedure = verified.procedure.unwrap();
        assert_eq!(procedure.live_entries, certified.report.work.entries);
        assert_eq!(procedure.live_legs, certified.report.work.legs);
        assert_eq!(procedure.comparisons, certified.report.work.comparisons);
        let VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
            amount,
            documents: actual_documents,
            entity,
            ..
        } = &procedure.findings[0].statistic
        else {
            panic!("independently valued solvency statistic")
        };
        assert_eq!(*entity, None);
        assert_eq!(*amount, if index < 2 { 5_600 } else { 4_000 });
        let expected = if index < 2 {
            vec![prior_document.0]
        } else {
            documents.map(|document| document.0).to_vec()
        };
        assert_eq!(actual_documents, &expected);
    }
}

#[test]
fn account_valuations_preserve_entity_scope_and_cite_only_its_complete_basis() {
    let usd = UnitRegistry::embedded().unwrap().lookup("USD").unwrap();
    let mut f = Fixture::with_entities(
        245,
        ["ALPHA", "BETA"]
            .map(|code| fa_journal::genesis::LegalEntitySpec {
                code: code.into(),
                name: code.into(),
                functional_unit: usd,
            })
            .to_vec(),
    );
    liability_account(&mut f, "2000");
    let (source, _) = f.post_for_entity(1, "3000", "1000", 1, false, Some("ALPHA"));
    reverse(&mut f, source, b"retire-valuation-template", 1);
    let alpha_cash = valued_post(
        &mut f,
        source,
        b"valued-alpha-cash",
        2,
        ("3000", "1000", 10_000),
        &[],
        Some("ALPHA"),
    );
    valued_post(
        &mut f,
        source,
        b"valued-beta-cash",
        2,
        ("3000", "1000", 50_000),
        &[],
        Some("BETA"),
    );
    let alpha = fa_model::entity_value_vid(f.book.context().book_id, "ALPHA");
    let mut asset = adjustment(&f, "alpha-asset", "1000", -2_000, 10);
    asset.entity = Some(alpha);
    let alpha_debt = valued_post(
        &mut f,
        source,
        b"valued-alpha-debt",
        3,
        ("2000", "6000", 40_000),
        &[asset],
        Some("ALPHA"),
    );
    valued_post(
        &mut f,
        source,
        b"valued-beta-debt",
        3,
        ("2000", "6000", 1_000),
        &[],
        Some("BETA"),
    );
    let certified = f.certify(&solvency_request(&f, Some(10), 0));
    assert_eq!(certified.report.findings.len(), 1);
    assert_eq!(certified.report.findings[0].statistic.value, 32_000);
    assert_eq!(certified.report.findings[0].statistic.population, 3);
    assert_eq!(certified.report.work.comparisons, 5);
    let document = f.evidence[0].document_oid;
    let key = f.book.checkpoint_public_key();
    let produced = produce(&mut f, &certified.certificate);
    drop(f);
    let verified = verify(&produced, &certified.certificate, key);
    let procedure = verified.procedure.unwrap();
    let VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
        entity,
        entries,
        documents,
        ..
    } = &procedure.findings[0].statistic
    else {
        panic!("entity-scoped valuation statistic")
    };
    assert_eq!(*entity, Some(alpha.0));
    assert_eq!(
        entries.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([alpha_cash.0, alpha_debt.0])
    );
    assert_eq!(documents, &vec![document.0]);
}

#[test]
fn account_valuations_refuse_resealed_findings_documents_counts_and_method_downgrades() {
    let mut f = Fixture::new(246);
    liability_account(&mut f, "2000");
    let (source, _) = f.post(1, "2000", "1000", 10_000, false);
    let asset = adjustment(&f, "loss", "1000", -3_000, 10);
    valued_post(
        &mut f,
        source,
        b"tamper-valuation",
        2,
        ("3000", "6000", 1),
        &[asset],
        None,
    );
    let certified = f.certify(&solvency_request(&f, Some(10), 0));
    assert_eq!(certified.report.findings[0].statistic.value, 3_000);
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
            "omitted-document" => report.findings[0]
                .cites
                .retain(|cite| !matches!(cite, Cite::Document(_))),
            "population" => report.findings[0].statistic.population += 1,
            "work" => report.work.comparisons += 1,
            "method" => report.findings[0].narrative.push_str(" book basis only"),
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
    for version in [1, 2] {
        let mut forged = certified.certificate.clone();
        forged.report.version = version;
        for finding in &mut forged.report.findings {
            finding.version = version;
        }
        assert_eq!(
            forged.check_offline_profile().unwrap_err().code,
            fa_notary::code::SCOPE_UNSUPPORTED,
        );
        reseal(&mut forged);
        let bytes = replace_certificate(&produced.bundle.bytes, &forged);
        let error =
            verify_report_expected(&bytes, &[key], None, None, Some(forged.digest())).unwrap_err();
        assert_eq!(
            error.predicate, "procedure_profile",
            "old method v{version}: {error:?}"
        );
    }
}

#[test]
fn account_valuations_outside_the_effective_cutoff_do_not_change_the_selected_method() {
    let mut f = Fixture::new(247);
    liability_account(&mut f, "2000");
    let (source, _) = f.post(1, "2000", "1000", 10_000, false);
    let original = f.certify(&solvency_request(&f, Some(30), 1_000));
    let asset = adjustment(&f, "future-account-valuation", "1000", 500, 31);
    valued_post(
        &mut f,
        source,
        b"future-account-valuation",
        31,
        ("3000", "6000", 1),
        &[asset],
        None,
    );
    let selected = f.certify(&solvency_request(&f, Some(30), 1_000));
    assert_eq!(selected.report.findings, original.report.findings);
    let key = f.book.checkpoint_public_key();
    let artifacts = [original, selected]
        .into_iter()
        .map(|certified| {
            let produced = produce(&mut f, &certified.certificate);
            (certified, produced)
        })
        .collect::<Vec<_>>();
    drop(f);
    for (certified, produced) in artifacts {
        let verified = verify(&produced, &certified.certificate, key);
        assert!(matches!(
            verified.procedure.unwrap().findings[0].statistic,
            VerifiedProcedureStatistic::InsolvencyDeficit { amount: 1_000, .. }
        ));
    }
}

#[test]
fn instrument_appraisals_verify_at_their_original_recorded_frontier() {
    let mut f = Fixture::new(238);
    liability_account(&mut f, "2000");
    let (source, _) = f.post(1, "2000", "1000", 10_000, false);
    let book = f.book.context().book_id;
    let instrument = fa_model::instrument_vid(book, "BOND");
    let mut term = adjustment(&f, "bond-impairment", "1000", -3_000, 10);
    term.subject = ValuationSubject::Instrument {
        instrument,
        carrying_account: f.id("1000"),
    };
    valued_post(
        &mut f,
        source,
        b"bond-appraisal",
        5,
        ("3000", "6000", 1),
        &[term],
        None,
    );
    // The earlier effective selection has valid book-basis arithmetic, but
    // this recorded prefix cannot authenticate the declared instrument.
    let early = f.certify(&solvency_request(&f, Some(2), 0));
    let carrier = f.certify(&round_request(&f, 2, Some(day(2))));

    let cx = f.cx();
    let party = fa_model::PartySpec {
        code: "CUSTODIAN".into(),
        kind: fa_model::PartyKind::Bank,
        name: f.book.seal_text(&cx, "Custodian").unwrap(),
        identifiers: Vec::new(),
        external_ids: Vec::new(),
    };
    let custodian = f
        .runtime
        .block_on(f.book.create_party(
            &cx,
            &party,
            PRINCIPAL,
            day(8),
            b"bond-custodian",
            &cap(&["schema_change"]),
        ))
        .unwrap()
        .unwrap();
    let spec = fa_model::InstrumentSpec {
        code: "BOND".into(),
        name: "Custodied bond".into(),
        kind: fa_model::InstrumentKind::Security,
        unit: f.unit,
        held_at_party: custodian.target_vid,
        mirrors_account: f.id("1000"),
        external_ids: Vec::new(),
    };
    let created = f
        .runtime
        .block_on(f.book.create_instrument(
            &cx,
            &spec,
            PRINCIPAL,
            day(8),
            b"bond-instrument",
            &cap(&["schema_change"]),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(created.target_vid, instrument);

    let late = f.certify(&solvency_request(&f, Some(10), 0));
    assert_eq!(late.report.findings.len(), 1);
    assert_eq!(late.report.findings[0].statistic.value, 3_000);
    let selected = f.certify(&solvency_request(&f, Some(2), 0));
    assert_eq!(selected.report.findings, early.report.findings);
    let key = f.book.checkpoint_public_key();
    let doc = f.evidence[0].document_oid;
    let valid = produce(&mut f, &late.certificate);
    let excluded = produce(&mut f, &selected.certificate);
    let covered = produce(&mut f, &carrier.certificate);
    let refused = f
        .runtime
        .block_on(f.book.produce_procedure_report_bundle(
            &cx,
            PRINCIPAL,
            &cap(&["read", "produce"]),
            None,
            &early.certificate,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, fa_notary::code::SCOPE_UNSUPPORTED);
    drop(f);
    verify(&excluded, &selected.certificate, key);
    let verified = verify(&valid, &late.certificate, key);
    let procedure = verified.procedure.unwrap();
    let VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
        amount,
        instruments,
        documents,
        ..
    } = &procedure.findings[0].statistic
    else {
        panic!("instrument-valued deficit")
    };
    assert_eq!(*amount, 3_000);
    assert_eq!(instruments, &[instrument.0]);
    assert_eq!(documents, &[doc.0]);
    assert_eq!(procedure.comparisons, late.report.work.comparisons);
    let forged = replace_certificate(&covered.bundle.bytes, &early.certificate);
    let refused = verify_report_expected(
        &forged,
        &[key],
        None,
        None,
        Some(early.certificate.digest()),
    )
    .unwrap_err();
    assert_eq!(refused.predicate, "procedure_valuation");
}
