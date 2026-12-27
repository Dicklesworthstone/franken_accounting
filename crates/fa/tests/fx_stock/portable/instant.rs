//! Instant-selected functional exports keep the monetary prefix separate from
//! the later authenticated TimeEvidence observation frontier.

use super::*;

pub(super) fn tick(book: &mut Book, ns: u64, monotonic_ok: bool) {
    let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    runtime
        .block_on(book.record_tick(&root, ns, monotonic_ok, &cap(&["witness"])))
        .unwrap()
        .unwrap();
}

fn certificates(fixture: &mut Fixture, instant: u64) -> Vec<ReportCertificate> {
    let mut certificates = Vec::new();
    for selection in [
        TrialBalanceSelection::AsOf(day(2, 28)),
        TrialBalanceSelection::Periods(vec!["FY2026-P01".into(), "FY2026-P02".into()]),
        TrialBalanceSelection::Activity(vec!["FY2026-P01".into(), "FY2026-P02".into()]),
    ] {
        certificates.push(
            fixture
                .book
                .certify_functional_trial_balance_at_instant(&producer(), selection, instant)
                .unwrap()
                .unwrap()
                .certificate,
        );
    }
    for definition in ["balance-sheet", "income-statement"] {
        certificates.push(
            fixture
                .book
                .certify_functional_statement_at_instant(
                    PRINCIPAL,
                    &producer(),
                    statement_selection(definition, true),
                    instant,
                )
                .unwrap()
                .unwrap()
                .certificate,
        );
    }
    certificates
}

fn assert_time(certificate: &ReportCertificate, verified: &fa_verify::report::VerifiedReport) {
    let native = certificate.time_selection.as_ref().unwrap();
    let portable = verified.time_selection.as_ref().unwrap();
    assert_eq!(portable.frontier, native.resolution.frontier);
    assert_eq!(portable.resolved_seq, certificate.known_at.0);
    assert_eq!(portable.lower_entry, native.lower_entry.0);
    assert_eq!(
        portable.upper_entry,
        native.upper_entry.map(|entry| entry.0)
    );
    assert_eq!(portable.source_grade(), "uncorroborated_daemon_clock");
    assert_eq!(verified.known_at, certificate.known_at.0);
    assert_eq!(verified.certificate_digest, certificate.digest);
    assert_eq!(verified.output, certificate.output);
}

#[test]
fn functional_instant_bundles_keep_original_values_rates_and_tick_frontiers() {
    let mut fixture = Fixture::new();
    let base = fa_time::UtcInstant::parse("2026-03-01T00:00:00Z")
        .unwrap()
        .unix_ns();
    tick(&mut fixture.book, base + 100, false);
    fixture.post(b"instant-original-january", day(1, 5), 10_000, 11);
    fixture.post(b"instant-original-february", day(2, 5), 5_000, 12);
    let open = certificates(&mut fixture, base + 105);
    let known_at = open[0].known_at;
    assert!(open.iter().all(|certificate| {
        certificate.known_at == known_at
            && certificate
                .time_selection
                .as_ref()
                .unwrap()
                .resolution
                .upper
                .is_none()
    }));
    tick(&mut fixture.book, base + 110, true);
    let earlier_state = checkpoint(&mut fixture.book);
    // This later, backdated posting and its distinct rate are inside the
    // observation frontier but outside the report's resolved monetary prefix.
    fixture.post(b"instant-later-backdate", day(1, 20), 2_000, 13);
    tick(&mut fixture.book, base + 120, true);
    let closed = certificates(&mut fixture, base + 105);
    for (before, after) in open.iter().zip(&closed) {
        assert_eq!(before.known_at, after.known_at);
        assert_eq!(before.output, after.output);
        assert_ne!(before.digest, after.digest);
        let time = after.time_selection.as_ref().unwrap();
        assert!(time.resolution.upper.is_some());
        assert!(time.resolution.frontier > after.known_at.0);
    }
    let head = book_head(&fixture.book);
    for certificate in &closed {
        let refusal = fixture
            .book
            .produce_report_bundle(PRINCIPAL, &producer(), Some(earlier_state), certificate)
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, fa_notary::code::SCOPE_UNSUPPORTED);
        // Not the monetary prefix: the checkpoint must cover the tick that
        // bounds the selected instant from above, which was recorded later.
        let frontier = certificate
            .time_selection
            .as_ref()
            .unwrap()
            .resolution
            .frontier;
        assert!(
            refusal
                .message
                .contains(&format!("the report needs {frontier}")),
            "{refusal}"
        );
    }
    assert_eq!(book_head(&fixture.book), head);

    fixture.rate(
        day(1, 5),
        99,
        "Unused quote after both instant certificates",
    );
    let state = checkpoint(&mut fixture.book);
    let head = book_head(&fixture.book);
    for certificate in open.iter().chain(&closed) {
        let produced = produce(&mut fixture, state, certificate);
        let again = produce(&mut fixture, state, certificate);
        assert_eq!(produced.bundle.bytes, again.bundle.bytes);
        assert_eq!(produced.receipt, again.receipt);
        assert_eq!(
            produced.documents.len(),
            2,
            "only the two original rates at the resolved prefix belong in this closure"
        );
        let verified = verify(&fixture, &produced, certificate);
        assert_time(certificate, &verified);
        if let Some(report) = verified.functional_trial_balance {
            assert_eq!(report.base_unit, fixture.usd.0);
            assert_eq!(
                report.cells.iter().map(|cell| cell.debits).sum::<i128>(),
                17_000
            );
            assert_eq!(
                report.cells.iter().map(|cell| cell.credits).sum::<i128>(),
                17_000
            );
        } else {
            let report = verified.functional_statement.unwrap();
            assert_eq!(report.base_unit, fixture.usd.0);
            let stock = report
                .statement
                .lines
                .iter()
                .find(|row| row.code == "assets");
            let (row, expected) = match stock {
                Some(row) => (row, vec![17_000, 11_000]),
                None => (
                    report
                        .statement
                        .lines
                        .iter()
                        .find(|row| row.code == "net_income")
                        .unwrap(),
                    vec![6_000, 11_000],
                ),
            };
            assert_eq!(row.amounts, expected);
        }
    }
    assert_eq!(book_head(&fixture.book), head);
}

fn dimension(fixture: &mut Fixture, code: &str, parent: Option<&str>) {
    fixture
        .book
        .create_dimension_value(
            &fa::dimension::DimensionValueSpec {
                dimension: "cost_center".into(),
                code: code.into(),
                name: format!("Instant report {code}"),
                parent: parent.map(str::to_owned),
                valid_from: None,
                valid_to: None,
            },
            PRINCIPAL,
            format!("instant-dimension-{code}").as_bytes(),
            &cap(&["schema_change"]),
        )
        .unwrap()
        .unwrap();
}

fn tagged_post(
    fixture: &mut Fixture,
    key: &[u8],
    effective: DateDay,
    cents: i128,
    numerator: u128,
    dimension: &str,
) {
    let rate = fixture.rate(effective, numerator, "Original dimension carrying value");
    let mut proposal = fixture.proposal(key, effective, cents);
    // Only the receivable is tagged; filtering the entire balanced entry would
    // incorrectly include its revenue leg.
    proposal.legs[0].dimension_set = vec![(
        fa_model::dimension_kind("cost_center").unwrap().id,
        fa_model::dimension_value_vid(fixture.book.context().book_id, "cost_center", dimension),
    )];
    let proposal = fixture
        .book
        .value_fx_proposal(
            &cap(&["read", "post"]),
            proposal,
            FxLawId::SpotClose,
            &[rate],
        )
        .unwrap()
        .unwrap();
    fixture.book.post(request(proposal)).unwrap().unwrap();
}

fn dimension_certificates(fixture: &mut Fixture, instant: u64) -> Vec<ReportCertificate> {
    [
        TrialBalanceSelection::AsOf(day(2, 28)),
        TrialBalanceSelection::Periods(vec!["FY2026-P01".into(), "FY2026-P02".into()]),
        TrialBalanceSelection::Activity(vec!["FY2026-P01".into(), "FY2026-P02".into()]),
    ]
    .into_iter()
    .map(|selection| {
        fixture
            .book
            .certify_functional_dimension_trial_balance_at_instant(
                &producer(),
                selection,
                instant,
                "cost_center",
                "TOP",
            )
            .unwrap()
            .unwrap()
            .certificate
    })
    .collect()
}

#[test]
fn functional_instant_dimension_bundles_use_the_resolved_hierarchy_and_rate_subset() {
    let mut fixture = Fixture::new();
    dimension(&mut fixture, "TOP", None);
    dimension(&mut fixture, "CC10", Some("TOP"));
    let base = fa_time::UtcInstant::parse("2026-03-01T00:00:00Z")
        .unwrap()
        .unix_ns();
    tick(&mut fixture.book, base + 100, false);
    tagged_post(
        &mut fixture,
        b"instant-dimension-original",
        day(1, 5),
        10_000,
        11,
        "CC10",
    );
    let open = dimension_certificates(&mut fixture, base + 105);
    tick(&mut fixture.book, base + 110, true);
    dimension(&mut fixture, "CC11", Some("CC10"));
    tagged_post(
        &mut fixture,
        b"instant-dimension-later",
        day(2, 5),
        5_000,
        12,
        "CC11",
    );
    tick(&mut fixture.book, base + 120, true);
    let closed = dimension_certificates(&mut fixture, base + 105);
    let current = dimension_certificates(&mut fixture, base + 120);
    let state = checkpoint(&mut fixture.book);
    let head = book_head(&fixture.book);
    for (before, after) in open.iter().zip(&closed) {
        assert_eq!(before.known_at, after.known_at);
        assert_eq!(before.output, after.output);
    }
    for certificate in open.iter().chain(&closed) {
        let produced = produce(&mut fixture, state, certificate);
        assert_eq!(produced.documents.len(), 1);
        let verified = verify(&fixture, &produced, certificate);
        assert_time(certificate, &verified);
        let filter = verified.dimension.as_ref().unwrap();
        assert_eq!(filter.dimension, "cost_center");
        assert_eq!(filter.value, "TOP");
        assert_eq!(filter.values, vec!["CC10", "TOP"]);
        let report = verified.functional_trial_balance.unwrap();
        assert_eq!(report.cells.len(), 1);
        assert_eq!(report.cells[0].debits, 11_000);
        assert_eq!(report.cells[0].credits, 0);
    }
    assert_eq!(book_head(&fixture.book), head);

    for certificate in &current {
        let produced = produce(&mut fixture, state, certificate);
        assert_eq!(produced.documents.len(), 2);
        let verified = verify(&fixture, &produced, certificate);
        assert_eq!(
            verified.time_selection.as_ref().unwrap().source_grade(),
            "corroborated_daemon_clock"
        );
        assert_eq!(
            verified.dimension.as_ref().unwrap().values,
            vec!["CC10", "CC11", "TOP"]
        );
        let report = verified.functional_trial_balance.unwrap();
        assert_eq!(report.cells.len(), 1);
        assert_eq!(report.cells[0].debits, 17_000);
        assert_eq!(report.cells[0].credits, 0);
    }
    assert_eq!(book_head(&fixture.book), head);
}

#[test]
fn functional_instant_export_preserves_the_opening_date_policy_refusal() {
    let units = UnitRegistry::embedded().unwrap();
    let usd = units.lookup("USD").unwrap();
    let mut book = Book::create_memory(
        BookKeys::for_development(0xe6),
        BookSpec {
            book_id: Id128([0xe6; 16]),
            name: "Functional opening-date instant refusal".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("functional-opening", 1, 0).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: Some(day(1, 1)),
        },
        Entropy::deterministic(230),
    )
    .unwrap();
    book.install_chart(
        &[AccountSpec {
            code: "1200".into(),
            name: "Receivables".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        }],
        PRINCIPAL,
        day(1, 1),
        b"functional-opening-chart",
        &cap(&["schema_change"]),
    )
    .unwrap()
    .unwrap();
    book.create_periods(2026, PRINCIPAL, &cap(&["schema_change"]))
        .unwrap()
        .unwrap();
    let instant = fa_time::UtcInstant::parse("2026-03-01T00:00:00Z")
        .unwrap()
        .unix_ns();
    tick(&mut book, instant, true);
    let certificate = book
        .certify_functional_trial_balance_at_instant(
            &producer(),
            TrialBalanceSelection::AsOf(day(2, 28)),
            instant,
        )
        .unwrap()
        .unwrap()
        .certificate;
    let head = book_head(&book);
    let refusal = book
        .produce_report_bundle(PRINCIPAL, &producer(), None, &certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_notary::code::SCOPE_UNSUPPORTED);
    assert!(refusal.message.contains("opening-date admission"));
    assert_eq!(book_head(&book), head);
}
