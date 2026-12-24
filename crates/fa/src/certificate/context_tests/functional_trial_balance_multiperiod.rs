//! Selected functional activity, cumulative stock, and historical replay use
//! the same retained entries, including noncontiguous period selections.

use super::*;

fn open_period(h: &mut Harness, code: &str) {
    let cx = h.cx();
    h.runtime
        .block_on(h.book.transition_period(
            &cx,
            code,
            PeriodTransition::Open,
            PRINCIPAL,
            1,
            format!("multiperiod-open:{code}").as_bytes(),
            &cap(&["close"]),
        ))
        .unwrap()
        .unwrap();
}

fn proposal(h: &Harness, key: &str, month: u8, amount: i128) -> EntryPayload {
    let mut proposal = original(h);
    proposal.idempotency_key = key.as_bytes().to_vec();
    proposal.effective_date = DateDay::from_ymd(2026, month, 5).unwrap();
    for leg in &mut proposal.legs {
        leg.amount.mantissa = amount;
    }
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    proposal
}

fn post(h: &mut Harness, proposal: EntryPayload) -> (fa_model::EntryRef, CommitSeq) {
    let cx = h.cx();
    let posted = h
        .runtime
        .block_on(h.book.post(
            &cx,
            PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap(&["post"]),
            },
        ))
        .unwrap()
        .unwrap();
    (posted.entry_ref(), posted.recorded_at())
}

fn selected_activity() -> TrialBalanceSelection {
    TrialBalanceSelection::Activity(vec![PERIOD.into(), "FY2026-P03".into()])
}

#[test]
fn selected_activity_and_cumulative_stock_replay_at_their_original_prefix() {
    let (mut h, _) = fixture();
    open_period(&mut h, "FY2026-P02");
    open_period(&mut h, "FY2026-P03");
    let february = proposal(&h, "selected-february", 2, 100);
    post(&mut h, february);
    let march = proposal(&h, "selected-march", 3, 200);
    post(&mut h, march);
    let at = h.head();

    // Both the public read and certification canonicalize repetitions before
    // folding. The omitted February still contributes to cumulative stock.
    let requested = TrialBalanceSelection::Activity(vec![
        "FY2026-P03".into(),
        PERIOD.into(),
        "FY2026-P03".into(),
    ]);
    let cx = h.cx();
    let read = h
        .runtime
        .block_on(h.book.functional_trial_balance(
            &cx,
            &cap(&["read"]),
            requested.clone(),
            Some(at),
        ))
        .unwrap()
        .unwrap();
    let activity = certify(&mut h, requested);
    assert_eq!(&read, output(&activity.report));
    assert_eq!(read.selection, selected_activity());
    assert_eq!(read.total_debits().unwrap(), 25_250);
    assert_eq!(read.total_credits().unwrap(), 25_250);
    assert_eq!(read.entries, 3);
    assert!(read.cells.iter().all(|cell| cell.entry_count == 3));
    assert_eq!(read.effective_through, None);

    let stock = certify(
        &mut h,
        TrialBalanceSelection::Periods(vec!["FY2026-P03".into(), PERIOD.into()]),
    );
    let stock_report = output(&stock.report);
    assert_eq!(stock_report.total_debits().unwrap(), 25_350);
    assert_eq!(stock_report.total_credits().unwrap(), 25_350);
    assert_eq!(stock_report.entries, 4);
    assert!(stock_report.cells.iter().all(|cell| cell.entry_count == 4));
    assert_eq!(
        stock_report.effective_through,
        Some(DateDay::from_ymd(2026, 3, 31).unwrap())
    );
    let through_march = certify(
        &mut h,
        TrialBalanceSelection::Periods(vec!["FY2026-P03".into()]),
    );
    assert_eq!(
        stock_report.fold_digest,
        output(&through_march.report).fold_digest
    );
    assert_eq!(h.head(), at, "reading and certifying cannot append");

    let later_february = proposal(&h, "selected-later-february", 2, 50);
    let (february_ref, february_at) = post(&mut h, later_february);
    assert!(matches!(
        h.book
            .certificate_status(&cx, &activity.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::Current { .. }
    ));
    assert_eq!(
        h.book
            .certificate_status(&cx, &stock.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::SupersededBy {
            checked_at: february_at,
            later_entries: vec![february_ref.vid],
            cases: Vec::new(),
        }
    );
    let later_march = proposal(&h, "selected-later-march", 3, 75);
    let (march_ref, march_at) = post(&mut h, later_march);
    assert_eq!(
        h.book
            .certificate_status(&cx, &activity.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::SupersededBy {
            checked_at: march_at,
            later_entries: vec![march_ref.vid],
            cases: Vec::new(),
        }
    );
    for certified in [activity, stock] {
        let decoded =
            ReportCertificate::decode(&certified.certificate.canonical_bytes().unwrap()).unwrap();
        assert_eq!(decoded, certified.certificate);
        assert_eq!(
            h.book.replay_report(&cx, &decoded).unwrap().unwrap(),
            certified.report
        );
        let historical = h
            .runtime
            .block_on(h.book.functional_trial_balance(
                &cx,
                &cap(&["read"]),
                output(&certified.report).selection.clone(),
                Some(at),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(&historical, output(&certified.report));
    }
}

#[test]
fn selected_dimension_activity_combines_only_matching_legs_and_keeps_holds_separate() {
    let mut h = fund_fixture();
    open_period(&mut h, "FY2026-P02");
    open_period(&mut h, "FY2026-P03");
    for (key, month, amount, pending) in [
        ("dimension-february", 2, 100, false),
        ("dimension-march", 3, 200, false),
        ("dimension-march-hold", 3, 400, true),
    ] {
        let mut proposal = proposal(&h, key, month, amount);
        for (leg, code) in proposal.legs.iter_mut().zip(["CHILD", "OTHER"]) {
            leg.dimension_set = vec![(7, fa_model::dimension_value_vid(BOOK, "fund", code))];
        }
        if pending {
            proposal.class = EntryClass::PENDING;
            proposal.pending = Some(fa_model::Pending {
                timeout_ns: None,
                resolution_of: None,
                disposition: None,
            });
        }
        post(&mut h, proposal);
    }
    let at = h.head();
    let activity = certify_fund(&mut h, selected_activity());
    let selected = &fund_output(&activity.report).trial_balance;
    assert_eq!(selected.total_debits().unwrap(), 1_450);
    assert_eq!(selected.total_credits().unwrap(), 0);
    assert_eq!(selected.entries, 2);
    assert_eq!(selected.cells.len(), 1);
    assert_eq!(selected.cells[0].entry_count, 2);
    assert_eq!(selected.pending.len(), 1);
    assert_eq!(selected.pending[0].debits, 700);
    assert_eq!(selected.pending[0].credits, 0);
    assert_eq!(selected.pending[0].entry_count, 2);
    assert_eq!(selected.watermark, Some(at));
    let stock = certify_fund(
        &mut h,
        TrialBalanceSelection::Periods(vec![PERIOD.into(), "FY2026-P03".into()]),
    );
    let cumulative = &fund_output(&stock.report).trial_balance;
    assert_eq!(cumulative.total_debits().unwrap(), 1_550);
    assert_eq!(cumulative.total_credits().unwrap(), 0);
    assert_eq!(cumulative.entries, 3);
    assert_eq!(cumulative.pending, selected.pending);
    for certified in [activity, stock] {
        let decoded =
            ReportCertificate::decode(&certified.certificate.canonical_bytes().unwrap()).unwrap();
        assert_eq!(
            h.book.replay_report(&h.cx(), &decoded).unwrap().unwrap(),
            certified.report
        );
    }
    assert_eq!(h.head(), at);
}

#[test]
fn every_selected_period_must_exist_and_empty_periods_remain_bound() {
    let (mut h, _) = fixture();
    let first = certify(&mut h, selected_activity());
    let extended = certify(
        &mut h,
        TrialBalanceSelection::Activity(vec![
            PERIOD.into(),
            "FY2026-P02".into(),
            "FY2026-P03".into(),
        ]),
    );
    assert_eq!(output(&first.report).cells, output(&extended.report).cells);
    assert_ne!(
        output(&first.report).fold_digest,
        output(&extended.report).fold_digest,
        "empty selected periods are part of the source commitment"
    );
    let cx = h.cx();
    let at = h.head();
    for selection in [
        TrialBalanceSelection::Activity(vec![PERIOD.into(), "unknown-period".into()]),
        TrialBalanceSelection::Periods(vec![PERIOD.into(), "unknown-period".into()]),
    ] {
        let error = h
            .runtime
            .block_on(
                h.book
                    .functional_trial_balance(&cx, &cap(&["read"]), selection, Some(at)),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("this book has no period `unknown-period`"),
            "{error:?}"
        );
    }
    for selection in [
        TrialBalanceSelection::Activity(Vec::new()),
        TrialBalanceSelection::Periods(Vec::new()),
    ] {
        let refusal = h
            .runtime
            .block_on(h.book.certify_functional_trial_balance(
                &cx,
                &cap(&["read", "produce"]),
                selection,
                Some(at),
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, fa_journal::refusal::code::STRUCTURE);
    }
    assert_eq!(h.head(), at);
}
