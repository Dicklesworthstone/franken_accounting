//! Genesis asset-cost, fixed-asset disposal/impairment, and lot-disposal
//! integration tests (`fa-r8zg.5`, `fa-r8zg.40`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/asset_cost.rs"]
mod asset_cost_tests;
#[path = "genesis/disposal.rs"]
mod disposal_tests;

use disposal_assets_fixture::AssetBook;
use fa_journal::asset_cost::{
    AssetChargeRequest, AssetCostKind, AssetDisposalKind, AssetDisposalRequest, AssetFraction,
    AssetImpairmentRequest, AssetRegisterReconciliation, AssetScheduleSpec, FinalPeriodConvention,
    ReportingFramework, asset_register, period_asset_charges, prepare_asset_charge,
    prepare_asset_disposal, prepare_asset_impairment, reconcile_asset_register,
    verify_asset_schedules,
};
use fa_model::PeriodRef;
use fa_money::RoundingLaw;

#[test]
fn partial_disposal_splits_cost_and_depreciation_exactly() {
    let mut b = AssetBook::new(1);
    // $10,000.00 equipment, $1,000.00 salvage, 12 months ($750.00/mo).
    let sched = b.buy_and_schedule("press-01", 1_000_000, 100_000, 12, "p1");
    for m in 1..=4 {
        let (_, _, delta) = b.depreciate(sched.entry, m, &format!("dep-{m}"));
        assert_eq!(delta, 75_000);
    }

    // Retire 1/3 in May with FinalPeriodConvention::Half and $2,500.00 proceeds.
    let disp_date = DateDay::from_ymd(2026, 5, 15).expect("may 15");
    let tmpl = b.template(disp_date, None, b"disp-one-third");
    let req = AssetDisposalRequest {
        schedule: sched.entry,
        kind: AssetDisposalKind::Sale,
        disposal_date: disp_date,
        final_period: FinalPeriodConvention::Half,
        fraction: AssetFraction::new(1, 3).expect("1/3"),
        proceeds: Amount::new(b.usd, 250_000),
        proceeds_account: Some(b.cash),
        gain_loss_account: b.gain_loss,
        rounding_law: RoundingLaw::HalfEven,
        replacement_asset_account: None,
    };
    let prep = prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &req, &tmpl)
        .expect("kernel")
        .expect("disposal prepared");

    // Exact split conservation with non-zero remainder 1/3 on cost and salvage.
    let split = prep.split();
    assert_eq!(split.cost.disposed.mantissa, 333_333);
    assert_eq!(split.cost.remaining.mantissa, 666_667);
    assert_eq!(
        split.cost.disposed.mantissa + split.cost.remaining.mantissa,
        1_000_000
    );
    assert_eq!(split.cost.exact_remainder, 1);
    assert_eq!(split.cost.denominator, 3);

    assert_eq!(split.accumulated.disposed.mantissa, 100_000);
    assert_eq!(split.accumulated.remaining.mantissa, 200_000);
    assert_eq!(
        split.accumulated.disposed.mantissa + split.accumulated.remaining.mantissa,
        300_000
    );

    assert_eq!(split.salvage.disposed.mantissa, 33_333);
    assert_eq!(split.salvage.remaining.mantissa, 66_667);
    assert_eq!(
        split.salvage.disposed.mantissa + split.salvage.remaining.mantissa,
        100_000
    );

    // Final-period depreciation on the disposed 1/3 share: Half of (1/3 * 75_000) = 12_500.
    assert_eq!(prep.final_depreciation().mantissa, 12_500);
    assert_eq!(prep.amounts().disposed_accumulated.mantissa, 112_500);
    assert_eq!(prep.amounts().carrying_amount.mantissa, 220_833);
    assert_eq!(prep.amounts().gain_or_loss.mantissa, 29_167);
    assert!(prep.amounts().balances_exactly());

    // Planted negative: tampering one cent on the disposal gain/loss leg is refused at commit.
    let mut tampered = prep.proposal(tmpl.clone()).expect("proposal");
    tampered.idempotency_key = b"disp-tampered".to_vec();
    let last_idx = tampered.legs.len() - 1;
    tampered.legs[last_idx].amount.mantissa += 1;
    tampered.legs[0].amount.mantissa += 1;
    tampered.unit_totals = EntryPayload::fold_unit_totals(&tampered.legs).expect("totals");
    assert!(
        b.post_entry(tampered).is_err(),
        "tampered disposal legs must be refused by kernel"
    );

    // Commit genuine partial disposal and verify exact ledger tie-out.
    let proposal = prep.proposal(tmpl).expect("proposal");
    b.post_entry(proposal).expect("post partial disposal");

    let head = b.db.frontier().expect("frontier");
    let recon = reconcile_asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
        .expect("kernel")
        .expect("reconcile");
    assert!(recon.tied(), "differences: {:?}", recon.differences);
    assert_eq!(recon.total_scheduled_cost.mantissa, 666_667);
    assert_eq!(recon.total_ledger_scheduled_cost.mantissa, 666_667);
    assert_eq!(recon.total_scheduled_accumulated.mantissa, 200_000);
    assert_eq!(recon.total_ledger_scheduled_accumulated.mantissa, 200_000);
    verify_asset_schedules(&b.db, &b.ctx(), &b.book).expect("verify schedules");
}

#[test]
fn the_rest_of_a_partly_retired_asset_keeps_depreciating_to_its_salvage_value() {
    let mut b = AssetBook::new(2);
    // $10,000.00 equipment, $1,000.00 salvage, 12 months.
    let sched = b.buy_and_schedule("lathe-02", 1_000_000, 100_000, 12, "p2");
    for m in 1..=4 {
        b.depreciate(sched.entry, m, &format!("dep-{m}"));
    }

    // Partially retire 1/3 after P04 with FinalPeriodConvention::None.
    // Remaining: cost = 666_667, accum = 200_000, salvage = 66_667.
    let disp_date = DateDay::from_ymd(2026, 5, 1).expect("may 1");
    let tmpl = b.template(disp_date, None, b"partial-none");
    let req = AssetDisposalRequest {
        schedule: sched.entry,
        kind: AssetDisposalKind::Scrap,
        disposal_date: disp_date,
        final_period: FinalPeriodConvention::None,
        fraction: AssetFraction::new(1, 3).expect("1/3"),
        proceeds: Amount::new(b.usd, 0),
        proceeds_account: None,
        gain_loss_account: b.gain_loss,
        rounding_law: RoundingLaw::HalfEven,
        replacement_asset_account: None,
    };
    let prep = prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &req, &tmpl)
        .expect("kernel")
        .expect("prep");
    b.post_entry(prep.proposal(tmpl).expect("prop"))
        .expect("commit partial scrap");

    // Continue depreciating remaining 2/3 across P05..P12 (8 remaining periods).
    let mut post_retire_dep = 0i128;
    for m in 5..=12 {
        let (_, _, delta) = b.depreciate(sched.entry, m, &format!("dep-{m}"));
        assert!(delta > 0, "period {m} must charge positive depreciation");
        post_retire_dep += delta;
    }
    // Remaining depreciable basis was (666_667 - 200_000) - 66_667 = 400_000 exactly ($500.00/mo).
    assert_eq!(post_retire_dep, 400_000);

    let head = b.db.frontier().expect("frontier");
    let reg = asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
        .expect("kernel")
        .expect("register");
    assert_eq!(reg.rows.len(), 1);
    assert_eq!(reg.rows[0].recognized.mantissa, 600_000);
    assert_eq!(reg.rows[0].carrying_amount.mantissa, 66_667);
    assert_eq!(reg.rows[0].remaining_depreciable.mantissa, 0);

    let recon = reconcile_asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
        .expect("kernel")
        .expect("recon");
    assert!(recon.tied(), "differences: {:?}", recon.differences);
    assert_eq!(recon.total_scheduled_cost.mantissa, 666_667);
    assert_eq!(recon.total_scheduled_accumulated.mantissa, 600_000);
    assert_eq!(recon.schedules[0].active_salvage.mantissa, 66_667);
    assert_eq!(recon.schedules[0].carrying_amount.mantissa, 66_667);

    // Period 13 (FY2027-P01) must be a no-op: never depreciates below remaining salvage.
    let p13_day = DateDay::from_ymd(2027, 1, 31).expect("jan 31 2027");
    let tmpl13 = b.template(p13_day, Some("FY2027-P01"), b"dep-2027-01");
    let prep13 = prepare_asset_charge(
        &b.db,
        &b.ctx(),
        &b.book,
        &b.cap(),
        &AssetChargeRequest {
            schedule: sched.entry,
            through_period: PeriodRef {
                calendar: b.book.calendar.id.clone(),
                code: "FY2027-P01".into(),
            },
            kind: AssetCostKind::Depreciation,
        },
        &tmpl13,
    )
    .expect("kernel")
    .expect("prep 13");
    assert!(prep13.is_noop(), "must stop at remaining salvage value");
}

#[test]
fn reversing_a_disposal_reopens_the_schedule() {
    let mut b = AssetBook::new(3);
    // $12,000.00 van, $0 salvage, 12 months ($1,000.00/mo).
    let sched = b.buy_and_schedule("van-03", 1_200_000, 0, 12, "p3");
    for m in 1..=3 {
        let (_, _, delta) = b.depreciate(sched.entry, m, &format!("dep-{m}"));
        assert_eq!(delta, 100_000);
    }

    // Full sale in April for $10,000.00 (carrying $9,000.00 -> gain $1,000.00).
    let disp_date = DateDay::from_ymd(2026, 4, 10).expect("apr 10");
    let tmpl = b.template(disp_date, None, b"full-sale");
    let req = AssetDisposalRequest {
        schedule: sched.entry,
        kind: AssetDisposalKind::Sale,
        disposal_date: disp_date,
        final_period: FinalPeriodConvention::None,
        fraction: AssetFraction::FULL,
        proceeds: Amount::new(b.usd, 1_000_000),
        proceeds_account: Some(b.cash),
        gain_loss_account: b.gain_loss,
        rounding_law: RoundingLaw::HalfEven,
        replacement_asset_account: None,
    };
    let prep = prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &req, &tmpl)
        .expect("kernel")
        .expect("prep full sale");
    assert_eq!(prep.amounts().gain_or_loss.mantissa, 100_000);
    let disp_prop = prep.proposal(tmpl).expect("proposal");
    let disp_ref = b
        .post_entry(disp_prop.clone())
        .expect("post full sale")
        .entry_ref();

    // After full disposal: P04 depreciation is REFUSED, naming the disposal entry vid.
    let apr_end = AssetBook::period_end_day(4);
    let dep_tmpl = b.template(apr_end, Some("FY2026-P04"), b"dep-after-sale");
    let err = prepare_asset_charge(
        &b.db,
        &b.ctx(),
        &b.book,
        &b.cap(),
        &AssetChargeRequest {
            schedule: sched.entry,
            through_period: PeriodRef {
                calendar: b.book.calendar.id.clone(),
                code: "FY2026-P04".into(),
            },
            kind: AssetCostKind::Depreciation,
        },
        &dep_tmpl,
    )
    .expect("kernel")
    .expect_err("retired schedule must refuse depreciation");
    assert_eq!(err.code, fa_journal::refusal::code::ASSET_LIFECYCLE);
    assert!(
        err.message.contains(&format!("{:032x}", disp_ref.vid.0)),
        "refusal must name disposal entry vid: {}",
        err.message
    );

    // period_asset_charges omits retired schedule.
    let head = b.db.frontier().expect("frontier");
    let discovered = period_asset_charges(
        &b.db,
        &b.ctx(),
        &b.book,
        &b.cap(),
        PeriodRef {
            calendar: b.book.calendar.id.clone(),
            code: "FY2026-P04".into(),
        },
        head,
    )
    .expect("kernel")
    .expect("discover");
    assert!(discovered.charges.is_empty());

    // Exact reversal of the disposal reopens the schedule.
    let rev_prop = b.reverse_proposal(&disp_prop, disp_ref, b"rev-full-sale");
    b.post_entry(rev_prop).expect("post disposal reversal");

    let (_, _, delta_p4) = b.depreciate(sched.entry, 4, "dep-p4-reopened");
    assert_eq!(delta_p4, 100_000);

    let head = b.db.frontier().expect("frontier");
    let recon = reconcile_asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
        .expect("kernel")
        .expect("recon");
    assert!(recon.tied(), "differences: {:?}", recon.differences);
    assert_eq!(recon.schedules[0].retired_by, None);
    assert_eq!(recon.total_scheduled_cost.mantissa, 1_200_000);
    assert_eq!(recon.total_scheduled_accumulated.mantissa, 400_000);

    // Partial disposal followed by P05 depreciation: reversing partial disposal before P05 is refused;
    // reversing P05 first and then reversing partial disposal succeeds.
    let p_disp_date = DateDay::from_ymd(2026, 5, 5).expect("may 5");
    let p_tmpl = b.template(p_disp_date, None, b"part-half");
    let p_req = AssetDisposalRequest {
        schedule: sched.entry,
        kind: AssetDisposalKind::Scrap,
        disposal_date: p_disp_date,
        final_period: FinalPeriodConvention::None,
        fraction: AssetFraction::new(1, 2).expect("1/2"),
        proceeds: Amount::new(b.usd, 0),
        proceeds_account: None,
        gain_loss_account: b.gain_loss,
        rounding_law: RoundingLaw::HalfEven,
        replacement_asset_account: None,
    };
    let p_prep = prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &p_req, &p_tmpl)
        .expect("kernel")
        .expect("prep half");
    let p_prop = p_prep.proposal(p_tmpl).expect("prop");
    let p_ref = b.post_entry(p_prop.clone()).expect("post half").entry_ref();
    let (p5_ref, p5_prop, p5_delta) = b.depreciate(sched.entry, 5, "dep-p5-half");
    assert_eq!(p5_delta, 50_000);

    let early_rev = b.reverse_proposal(&p_prop, p_ref, b"rev-half-too-early");
    assert!(
        b.post_entry(early_rev).is_err(),
        "reversing partial disposal with subsequent depreciation live must be refused"
    );
    let rev_p5 = b.reverse_proposal(&p5_prop, p5_ref, b"rev-p5-first");
    b.post_entry(rev_p5).expect("reverse p5 first");
    let rev_half = b.reverse_proposal(&p_prop, p_ref, b"rev-half-now");
    b.post_entry(rev_half).expect("reverse half after p5");
    let head = b.db.frontier().expect("frontier");
    let recon2 = reconcile_asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
        .expect("kernel")
        .expect("recon2");
    assert!(recon2.tied());
    assert_eq!(recon2.total_scheduled_cost.mantissa, 1_200_000);
}

#[test]
fn impairment_respreads_the_rest_and_reverses_only_under_ifrs() {
    // Part A: IFRS impairment -> respread depreciation -> IFRS reversal capped at unimpaired carrying.
    let mut b = AssetBook::new(4);
    let sched = b.buy_and_schedule("cnc-ifrs", 1_200_000, 0, 12, "ifrs");
    for m in 1..=4 {
        let (_, _, delta) = b.depreciate(sched.entry, m, &format!("dep-{m}"));
        assert_eq!(delta, 100_000);
    }

    // Missing memo document citation is refused.
    let imp_date = DateDay::from_ymd(2026, 5, 2).expect("may 2");
    let bad_tmpl = b.template(imp_date, None, b"imp-no-memo");
    let imp_req = AssetImpairmentRequest {
        schedule: sched.entry,
        impairment_date: imp_date,
        framework: ReportingFramework::Ifrs,
        recoverable_amount: Amount::new(b.usd, 400_000),
        impairment_loss_account: b.impair_exp,
        is_reversal: false,
        memo_document: b.memo_doc,
    };
    assert!(
        prepare_asset_impairment(&b.db, &b.ctx(), &b.book, &b.cap(), &imp_req, &bad_tmpl)
            .expect("kernel")
            .is_err(),
        "impairment without memo document citation must be refused"
    );

    // Cite memo document and record $4,000.00 IFRS impairment (carrying $8,000 -> $4,000).
    let mut imp_tmpl = b.template(imp_date, None, b"imp-ifrs-1");
    imp_tmpl.evidence.push(b.memo_evidence);
    let imp_prep =
        prepare_asset_impairment(&b.db, &b.ctx(), &b.book, &b.cap(), &imp_req, &imp_tmpl)
            .expect("kernel")
            .expect("impairment prepared");
    assert_eq!(imp_prep.carrying_before().mantissa, 800_000);
    assert_eq!(imp_prep.amount().mantissa, 400_000);
    assert_eq!(imp_prep.carrying_after().mantissa, 400_000);
    b.post_entry(imp_prep.proposal(imp_tmpl).expect("prop"))
        .expect("post IFRS impairment");

    // Respread over remaining 8 months: $4,000 / 8 = $500.00/mo in P05 and P06.
    let (_, _, d5) = b.depreciate(sched.entry, 5, "dep-5");
    let (_, _, d6) = b.depreciate(sched.entry, 6, "dep-6");
    assert_eq!(d5, 50_000);
    assert_eq!(d6, 50_000);
    // Current carrying = $3,000.00; unimpaired carrying after 6 months = $6,000.00.

    // IFRS reversal with recoverable $10,000.00 is capped at unimpaired carrying $6,000.00 (+$3,000.00).
    let rec_date = DateDay::from_ymd(2026, 7, 2).expect("jul 2");
    let mut rec_tmpl = b.template(rec_date, None, b"imp-ifrs-rev");
    rec_tmpl.evidence.push(b.memo_evidence);
    let rec_req = AssetImpairmentRequest {
        schedule: sched.entry,
        impairment_date: rec_date,
        framework: ReportingFramework::Ifrs,
        recoverable_amount: Amount::new(b.usd, 1_000_000),
        impairment_loss_account: b.impair_exp,
        is_reversal: true,
        memo_document: b.memo_doc,
    };
    let rec_prep =
        prepare_asset_impairment(&b.db, &b.ctx(), &b.book, &b.cap(), &rec_req, &rec_tmpl)
            .expect("kernel")
            .expect("IFRS reversal prepared");
    assert_eq!(
        rec_prep.unimpaired_carrying_cap().map(|a| a.mantissa),
        Some(600_000)
    );
    assert_eq!(rec_prep.amount().mantissa, 300_000);
    assert_eq!(rec_prep.carrying_after().mantissa, 600_000);
    b.post_entry(rec_prep.proposal(rec_tmpl).expect("prop"))
        .expect("post IFRS reversal");

    // Remaining 6 months (P07..P12) depreciate at $6,000 / 6 = $1,000.00/mo down to $0.
    for m in 7..=12 {
        let (_, _, delta) = b.depreciate(sched.entry, m, &format!("dep-{m}"));
        assert_eq!(delta, 100_000);
    }
    let head = b.db.frontier().expect("frontier");
    let recon = reconcile_asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
        .expect("kernel")
        .expect("recon");
    assert!(recon.tied(), "differences: {:?}", recon.differences);
    assert_eq!(recon.schedules[0].carrying_amount.mantissa, 0);

    // Part B: US GAAP prohibits impairment reversal (even if caller tries switching to IFRS).
    let mut g = AssetBook::new(5);
    let g_sched = g.buy_and_schedule("cnc-gaap", 1_200_000, 0, 12, "gaap");
    for m in 1..=4 {
        g.depreciate(g_sched.entry, m, &format!("dep-{m}"));
    }
    let mut g_imp_tmpl = g.template(imp_date, None, b"imp-gaap");
    g_imp_tmpl.evidence.push(g.memo_evidence);
    let g_imp_req = AssetImpairmentRequest {
        schedule: g_sched.entry,
        impairment_date: imp_date,
        framework: ReportingFramework::UsGaap,
        recoverable_amount: Amount::new(g.usd, 400_000),
        impairment_loss_account: g.impair_exp,
        is_reversal: false,
        memo_document: g.memo_doc,
    };
    let g_imp_prep =
        prepare_asset_impairment(&g.db, &g.ctx(), &g.book, &g.cap(), &g_imp_req, &g_imp_tmpl)
            .expect("kernel")
            .expect("US GAAP impairment prepared");
    g.post_entry(g_imp_prep.proposal(g_imp_tmpl).expect("prop"))
        .expect("post US GAAP impairment");
    let (_, _, gd5) = g.depreciate(g_sched.entry, 5, "dep-5");
    assert_eq!(gd5, 50_000);

    for attempt_fw in [ReportingFramework::UsGaap, ReportingFramework::Ifrs] {
        let mut rev_tmpl = g.template(rec_date, None, b"rev-gaap-attempt");
        rev_tmpl.evidence.push(g.memo_evidence);
        let rev_req = AssetImpairmentRequest {
            schedule: g_sched.entry,
            impairment_date: rec_date,
            framework: attempt_fw,
            recoverable_amount: Amount::new(g.usd, 700_000),
            impairment_loss_account: g.impair_exp,
            is_reversal: true,
            memo_document: g.memo_doc,
        };
        let err = prepare_asset_impairment(&g.db, &g.ctx(), &g.book, &g.cap(), &rev_req, &rev_tmpl)
            .expect("kernel")
            .expect_err("US GAAP impairment reversal must be refused");
        assert_eq!(err.code, fa_journal::refusal::code::ASSET_LIFECYCLE);
        assert!(
            err.message.contains("US GAAP"),
            "refusal must cite US GAAP: {}",
            err.message
        );
    }

    // Part C: Unscheduled Land is listed as "not scheduled" without breaking the tie,
    // while a hand-posted credit against scheduled Equipment breaks the tie and is reported.
    let land_legs = vec![
        LegPayload::simple(Side::Debit, g.land, Amount::new(g.usd, 5_000_000)),
        LegPayload::simple(Side::Credit, g.cash, Amount::new(g.usd, 5_000_000)),
    ];
    let mut land_prop = g.template(
        DateDay::from_ymd(2026, 6, 1).expect("jun 1"),
        None,
        b"buy-land",
    );
    land_prop.class = EntryClass::ORIGINAL;
    land_prop.legs = land_legs;
    land_prop.unit_totals = EntryPayload::fold_unit_totals(&land_prop.legs).expect("totals");
    g.post_entry(land_prop).expect("post land");

    let head_land = g.db.frontier().expect("frontier");
    let recon_land = reconcile_asset_register(&g.db, &g.ctx(), &g.book, &g.cap(), head_land)
        .expect("kernel")
        .expect("recon land");
    assert!(recon_land.tied(), "land must not break the tie");
    assert!(
        recon_land.unscheduled_assets.iter().any(|u| {
            u.account_code == "1510"
                && u.status == "not scheduled"
                && u.ledger_balance.mantissa == 5_000_000
        }),
        "land must be listed as not scheduled: {:?}",
        recon_land.unscheduled_assets
    );

    // Hand-posted sale directly crediting Equipment 1500 without disposal lifecycle creates a difference.
    let hand_legs = vec![
        LegPayload::simple(Side::Debit, g.cash, Amount::new(g.usd, 1_200_000)),
        LegPayload::simple(Side::Credit, g.equip, Amount::new(g.usd, 1_200_000)),
    ];
    let mut hand_prop = g.template(
        DateDay::from_ymd(2026, 6, 15).expect("jun 15"),
        None,
        b"hand-sale",
    );
    hand_prop.class = EntryClass::ORIGINAL;
    hand_prop.legs = hand_legs;
    hand_prop.unit_totals = EntryPayload::fold_unit_totals(&hand_prop.legs).expect("totals");
    g.post_entry(hand_prop).expect("post hand sale");

    let head_diff = g.db.frontier().expect("frontier");
    let recon_diff = reconcile_asset_register(&g.db, &g.ctx(), &g.book, &g.cap(), head_diff)
        .expect("kernel")
        .expect("recon diff");
    assert!(
        !recon_diff.tied(),
        "hand-posted sale must be reported as a register difference"
    );
    assert!(
        recon_diff
            .differences
            .iter()
            .any(|d| d.account_code == "1500" && d.difference.mantissa == -1_200_000),
        "differences: {:?}",
        recon_diff.differences
    );
}

/// Once the press is scrapped, the equipment, its accumulated depreciation and
/// the land become summaries. The retired asset still ties to its two
/// accounts, and the land is still listed with what it holds.
#[test]
fn asset_accounts_that_became_summaries_stay_in_the_register_reconciliation() {
    let mut b = AssetBook::new(9);
    let sched = b.buy_and_schedule("press-09", 1_000_000, 100_000, 12, "p9");
    b.depreciate(sched.entry, 1, "dep-1");
    // A schedule still in use keeps its accounts posting leaves (fa-udh9).
    let scrapped = DateDay::from_ymd(2026, 2, 10).expect("feb 10");
    let template = b.template(scrapped, None, b"scrap-press-09");
    let request = AssetDisposalRequest {
        schedule: sched.entry,
        kind: AssetDisposalKind::Scrap,
        disposal_date: scrapped,
        final_period: FinalPeriodConvention::None,
        fraction: AssetFraction::FULL,
        proceeds: Amount::new(b.usd, 0),
        proceeds_account: None,
        gain_loss_account: b.gain_loss,
        rounding_law: RoundingLaw::HalfEven,
        replacement_asset_account: None,
    };
    let scrap = prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &request, &template)
        .expect("kernel")
        .expect("scrap prepared");
    b.post_entry(scrap.proposal(template).expect("proposal"))
        .expect("post the scrap");
    let mut land = b.template(
        DateDay::from_ymd(2026, 6, 1).expect("jun 1"),
        None,
        b"buy-land",
    );
    land.class = EntryClass::ORIGINAL;
    land.legs = vec![
        LegPayload::simple(Side::Debit, b.land, Amount::new(b.usd, 5_000_000)),
        LegPayload::simple(Side::Credit, b.cash, Amount::new(b.usd, 5_000_000)),
    ];
    land.unit_totals = EntryPayload::fold_unit_totals(&land.legs).expect("totals");
    b.post_entry(land).expect("post land");
    let reconcile = |b: &AssetBook| {
        let head = b.db.frontier().expect("frontier");
        reconcile_asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
            .expect("kernel")
            .expect("register reconciles")
    };

    let mut expected = reconcile(&b);
    assert!(expected.tied());
    assert!(
        expected
            .unscheduled_assets
            .iter()
            .any(|a| a.account_code == "1510" && a.ledger_balance.mantissa == 5_000_000)
    );
    let tied: Vec<_> = expected
        .account_ties
        .iter()
        .map(|tie| (tie.account_code.as_str(), tie.ledger_balance.mantissa))
        .collect();
    assert_eq!(tied, [("1500", 0), ("1590", 0)]);
    for code in ["1500", "1510", "1590"] {
        b.promote(code);
    }
    let after = reconcile(&b);
    expected.known_at = after.known_at;
    assert_eq!(after, expected);
}

#[test]
fn disposal_and_impairment_refuse_unposted_prior_period_depreciation() {
    let mut b = AssetBook::new(6);
    // Cost $12,000.00, salvage $0, life 12 months ($1,000.00/mo).
    let sched = b.buy_and_schedule("van-gap", 1_200_000, 0, 12, "gap");
    for m in 1..=3 {
        let (_, _, delta) = b.depreciate(sched.entry, m, &format!("dep-{m}"));
        assert_eq!(delta, 100_000);
    }

    // Attempting sale in P09 after charging only P01..P03 must be refused rather than
    // reporting carrying = $8,000.00 instead of $3,000.00.
    let sep_day = DateDay::from_ymd(2026, 9, 15).expect("sep 15");
    let disp_tmpl = b.template(sep_day, None, b"sale-p9-gap");
    let disp_req = AssetDisposalRequest {
        schedule: sched.entry,
        kind: AssetDisposalKind::Sale,
        disposal_date: sep_day,
        final_period: FinalPeriodConvention::Full,
        fraction: AssetFraction::FULL,
        proceeds: Amount::new(b.usd, 250_000),
        proceeds_account: Some(b.cash),
        gain_loss_account: b.gain_loss,
        rounding_law: RoundingLaw::HalfEven,
        replacement_asset_account: None,
    };
    let disp_err =
        prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &disp_req, &disp_tmpl)
            .expect("kernel")
            .expect_err("disposal in P09 with P04..P08 unposted must be refused");
    assert!(
        disp_err
            .message
            .contains("unposted prior-period depreciation"),
        "unexpected disposal refusal: {}",
        disp_err.message
    );

    // Attempting impairment in P09 with P04..P08 unposted must likewise be refused.
    let mut imp_tmpl = b.template(sep_day, None, b"imp-p9-gap");
    imp_tmpl.evidence.push(b.memo_evidence);
    let imp_req = AssetImpairmentRequest {
        schedule: sched.entry,
        impairment_date: sep_day,
        framework: ReportingFramework::Ifrs,
        recoverable_amount: Amount::new(b.usd, 200_000),
        impairment_loss_account: b.impair_exp,
        is_reversal: false,
        memo_document: b.memo_doc,
    };
    let imp_err = prepare_asset_impairment(&b.db, &b.ctx(), &b.book, &b.cap(), &imp_req, &imp_tmpl)
        .expect("kernel")
        .expect_err("impairment in P09 with P04..P08 unposted must be refused");
    assert!(
        imp_err
            .message
            .contains("unposted prior-period depreciation"),
        "unexpected impairment refusal: {}",
        imp_err.message
    );

    // Catch up P04..P08 ($8,000.00 cumulative): now P09 Full disposal has carrying = $3,000.00.
    let (_, _, catch_up) = b.depreciate(sched.entry, 8, "dep-catchup-p8");
    assert_eq!(catch_up, 500_000);
    let disp_prep =
        prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &disp_req, &disp_tmpl)
            .expect("kernel")
            .expect("P09 disposal succeeds once P01..P08 are posted");
    assert_eq!(disp_prep.final_depreciation().mantissa, 100_000);
    assert_eq!(disp_prep.amounts().disposed_accumulated.mantissa, 900_000);
    assert_eq!(disp_prep.amounts().carrying_amount.mantissa, 300_000);
    assert_eq!(disp_prep.amounts().gain_or_loss.mantissa, -50_000);
    b.post_entry(disp_prep.proposal(disp_tmpl).expect("prop"))
        .expect("post P09 disposal");
    verify_asset_schedules(&b.db, &b.ctx(), &b.book).expect("verify schedules");
}

#[test]
fn disposal_after_reversed_period_charge_still_computes_final_period_depreciation() {
    let mut b = AssetBook::new(7);
    let sched = b.buy_and_schedule("van-rev-final", 1_200_000, 0, 12, "revfinal");
    for m in 1..=4 {
        let (_, _, delta) = b.depreciate(sched.entry, m, &format!("dep-{m}"));
        assert_eq!(delta, 100_000);
    }
    // Post P05 then reverse P05: high_water remains P05 while recognized returns to $4,000.00.
    let (p5_ref, p5_prop, p5_delta) = b.depreciate(sched.entry, 5, "dep-5");
    assert_eq!(p5_delta, 100_000);
    let rev_p5 = b.reverse_proposal(&p5_prop, p5_ref, b"rev-dep-5");
    b.post_entry(rev_p5).expect("reverse P05 charge");

    // Disposing in P05 with Half or Full must still compute P05's final depreciation, not 0.
    let may_day = DateDay::from_ymd(2026, 5, 15).expect("may 15");
    let half_tmpl = b.template(may_day, None, b"sale-p5-half");
    let half_req = AssetDisposalRequest {
        schedule: sched.entry,
        kind: AssetDisposalKind::Sale,
        disposal_date: may_day,
        final_period: FinalPeriodConvention::Half,
        fraction: AssetFraction::FULL,
        proceeds: Amount::new(b.usd, 750_000),
        proceeds_account: Some(b.cash),
        gain_loss_account: b.gain_loss,
        rounding_law: RoundingLaw::HalfEven,
        replacement_asset_account: None,
    };
    let half_prep =
        prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &half_req, &half_tmpl)
            .expect("kernel")
            .expect("half disposal");
    assert_eq!(half_prep.final_depreciation().mantissa, 50_000);
    assert_eq!(half_prep.amounts().disposed_accumulated.mantissa, 450_000);

    let full_tmpl = b.template(may_day, None, b"sale-p5-full");
    let full_req = AssetDisposalRequest {
        final_period: FinalPeriodConvention::Full,
        ..half_req
    };
    let full_prep =
        prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &full_req, &full_tmpl)
            .expect("kernel")
            .expect("full disposal");
    assert_eq!(full_prep.final_depreciation().mantissa, 100_000);
    assert_eq!(full_prep.amounts().disposed_accumulated.mantissa, 500_000);
    assert_eq!(full_prep.amounts().carrying_amount.mantissa, 700_000);
    b.post_entry(full_prep.proposal(full_tmpl).expect("prop"))
        .expect("post full disposal");
    let head = b.db.frontier().expect("frontier");
    let recon = reconcile_asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
        .expect("kernel")
        .expect("recon");
    assert!(recon.tied(), "differences: {:?}", recon.differences);
    verify_asset_schedules(&b.db, &b.ctx(), &b.book).expect("verify schedules");
}

#[test]
fn reversing_charge_under_standing_partial_disposal_is_refused_until_disposal_is_reversed() {
    let mut b = AssetBook::new(8);
    let sched = b.buy_and_schedule("van-under-part", 1_200_000, 0, 12, "underpart");
    for m in 1..=3 {
        b.depreciate(sched.entry, m, &format!("dep-{m}"));
    }
    let (p4_ref, p4_prop, p4_delta) = b.depreciate(sched.entry, 4, "dep-4");
    assert_eq!(p4_delta, 100_000);

    // Partial disposal of 1/2 in May leaves schedule active (retired_by == None).
    let may_day = DateDay::from_ymd(2026, 5, 5).expect("may 5");
    let part_tmpl = b.template(may_day, None, b"part-half-stand");
    let part_req = AssetDisposalRequest {
        schedule: sched.entry,
        kind: AssetDisposalKind::Scrap,
        disposal_date: may_day,
        final_period: FinalPeriodConvention::None,
        fraction: AssetFraction::new(1, 2).expect("1/2"),
        proceeds: Amount::new(b.usd, 0),
        proceeds_account: None,
        gain_loss_account: b.gain_loss,
        rounding_law: RoundingLaw::HalfEven,
        replacement_asset_account: None,
    };
    let part_prep =
        prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &part_req, &part_tmpl)
            .expect("kernel")
            .expect("prepare partial");
    let part_prop = part_prep.proposal(part_tmpl).expect("prop");
    let part_ref = b
        .post_entry(part_prop.clone())
        .expect("post partial disposal")
        .entry_ref();

    // Attempting to reverse P04 charge underneath the standing partial disposal must be refused
    // so undoing the partial disposal later can never restore a stale pre-reversal snapshot.
    let bad_rev_p4 = b.reverse_proposal(&p4_prop, p4_ref, b"rev-p4-under-partial");
    let err = b
        .post_entry(bad_rev_p4)
        .expect_err("charge reversal under standing partial disposal must be refused");
    assert!(
        err.message.contains(&format!("{:032x}", part_ref.vid.0))
            || err.message.contains("later standing disposal"),
        "unexpected refusal: {}",
        err.message
    );

    // Reverse the partial disposal first, then reversing P04 succeeds and reconciles cleanly.
    let rev_part = b.reverse_proposal(&part_prop, part_ref, b"rev-part-first");
    b.post_entry(rev_part).expect("reverse partial first");
    let ok_rev_p4 = b.reverse_proposal(&p4_prop, p4_ref, b"rev-p4-after-part");
    b.post_entry(ok_rev_p4).expect("reverse P04 after partial");

    let head = b.db.frontier().expect("frontier");
    let recon = reconcile_asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
        .expect("kernel")
        .expect("recon");
    assert!(recon.tied(), "differences: {:?}", recon.differences);
    assert_eq!(recon.total_scheduled_cost.mantissa, 1_200_000);
    assert_eq!(recon.total_scheduled_accumulated.mantissa, 300_000);
    verify_asset_schedules(&b.db, &b.ctx(), &b.book).expect("verify schedules");
}

mod disposal_assets_fixture {
    use super::signed_approval;
    use asupersync::runtime::{Runtime, RuntimeBuilder};
    use asupersync::{Budget, Cx};
    use fa_journal::asset_cost::{
        AssetChargeRequest, AssetCostKind, AssetRegisterReconciliation, AssetScheduleRecorded,
        AssetScheduleRequest, AssetScheduleSpec, create_asset_schedule, prepare_asset_charge,
        reconcile_asset_register, verify_asset_schedules,
    };
    use fa_journal::evidence::{Document, add_document};
    use fa_journal::policy::calendar_period;
    use fa_journal::{
        AccountSpec, ApprovalRequest, BookContext, BookSpec, Capability, PostRequest, UnitPolicy,
        create_book, create_periods, install_chart, post, transition_period, transition_proposal,
    };
    use fa_model::{
        AccountType, ApprovalRef, EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable,
        EvidenceRef, Id128, LegPayload, Oid, PeriodRef, SealKey, Supersession, SupersessionKind,
        SymbolTable, account_vid,
    };
    use fa_money::{Amount, RoundingLaw, Side, UnitId, UnitRegistry};
    use fa_time::{DateDay, FiscalCalendar, PeriodState, PeriodTransition};
    use fgdb::{Database, DatabaseKeys, MemVfs};
    use fgdb_types::VId;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    const PRINCIPAL: VId = VId(7);

    pub(super) struct AssetBook {
        pub(super) runtime: Runtime,
        pub(super) root: Cx,
        pub(super) db: Database<MemVfs>,
        pub(super) book: BookContext,
        pub(super) usd: UnitId,
        pub(super) cash: VId,
        pub(super) equip: VId,
        pub(super) land: VId,
        pub(super) accum: VId,
        pub(super) dep_exp: VId,
        pub(super) gain_loss: VId,
        pub(super) impair_exp: VId,
        pub(super) evidence: Vec<EvidenceRef>,
        pub(super) memo_doc: Oid,
        pub(super) memo_evidence: EvidenceRef,
    }

    impl AssetBook {
        pub(super) fn new(seed: u8) -> Self {
            let runtime = RuntimeBuilder::new().build().expect("runtime");
            let root = runtime.request_cx_with_budget(Budget::INFINITE);
            let ctx = PurposeContexts::narrow_runtime_root(&root);
            let keys = DatabaseKeys::new(
                [seed; 32],
                DatabaseSecurityNamespaceId([seed.wrapping_add(1); 32]),
                [seed.wrapping_add(2); 32],
            );
            let mut db = runtime
                .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
                .expect("open memory db");

            let units = UnitRegistry::with_defaults();
            let usd = units.lookup("USD").expect("USD");
            let book_id = Id128([seed.wrapping_add(10); 16]);
            let calendar = FiscalCalendar::monthly("cal", 1, 1).expect("monthly cal");
            let spec = BookSpec {
                book_id,
                name: "Fixed Asset Lifecycle Book".into(),
                base_unit: usd,
                calendar: calendar.clone(),
                time_zone_policy: None,
                entities: Vec::new(),
                // Balances of earlier books can be imported from here on.
                opening_date: DateDay::from_ymd(2026, 1, 1).ok(),
            };
            let symbols = SymbolTable::compiled();
            runtime
                .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
                .expect("create_book");

            let book = BookContext {
                book_id,
                calendar,
                units,
                seal_key: SealKey([0x22; 32]),
                symbols,
            };
            let schema_cap =
                Capability::embedded(PRINCIPAL, &["read", "schema_change"]).expect("cap");
            let close_cap = Capability::embedded(PRINCIPAL, &["read", "close"]).expect("cap");
            let day0 = DateDay::from_ymd(2026, 1, 1).expect("date");
            let desc = |s: &str, n: u8| {
                Erasable::seal(&s.to_string(), None, &book.seal_key, [n; 32], [n; 24])
            };

            let chart = vec![
                AccountSpec {
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "1500".into(),
                    name: "Equipment".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "1510".into(),
                    name: "Land".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "1590".into(),
                    name: "Accumulated Depreciation".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 1,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "6100".into(),
                    name: "Depreciation Expense".into(),
                    account_type: AccountType::EXPENSE.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "6200".into(),
                    name: "Impairment Loss".into(),
                    account_type: AccountType::EXPENSE.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "7100".into(),
                    name: "Gain or Loss on Asset Disposal".into(),
                    account_type: AccountType::REVENUE.0,
                    normal_balance: 1,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
            ];

            runtime
                .block_on(install_chart(
                    &mut db,
                    &ctx,
                    &book,
                    &chart,
                    PRINCIPAL,
                    day0,
                    b"asset-chart",
                    desc("chart", 1),
                    &schema_cap,
                ))
                .expect("kernel")
                .expect("chart admitted");
            runtime
                .block_on(create_periods(
                    &mut db,
                    &ctx,
                    &book,
                    2026,
                    PRINCIPAL,
                    desc("periods 2026", 2),
                    &schema_cap,
                ))
                .expect("kernel")
                .expect("periods 2026");
            runtime
                .block_on(create_periods(
                    &mut db,
                    &ctx,
                    &book,
                    2027,
                    PRINCIPAL,
                    desc("periods 2027", 3),
                    &schema_cap,
                ))
                .expect("kernel")
                .expect("periods 2027");
            for m in 1..=12u8 {
                let code = format!("FY2026-P{m:02}");
                let key = format!("open-2026-{m:02}");
                runtime
                    .block_on(transition_period(
                        &mut db,
                        &ctx,
                        &book,
                        &code,
                        PeriodTransition::Open,
                        PRINCIPAL,
                        1,
                        key.as_bytes(),
                        desc(&key, m),
                        &close_cap,
                        &[],
                    ))
                    .expect("kernel")
                    .expect("open 2026 period");
            }
            runtime
                .block_on(transition_period(
                    &mut db,
                    &ctx,
                    &book,
                    "FY2027-P01",
                    PeriodTransition::Open,
                    PRINCIPAL,
                    1,
                    b"open-2027-01",
                    desc("open 2027-01", 20),
                    &close_cap,
                    &[],
                ))
                .expect("kernel")
                .expect("open 2027-01");

            let invoice = Document {
                book_id,
                kind: 1,
                mime: "text/plain".into(),
                grade: 3,
                retrieved_by: PRINCIPAL,
                bytes: b"Asset acquisition invoice".to_vec(),
            };
            runtime
                .block_on(add_document(&mut db, &ctx, &book, &invoice))
                .expect("kernel")
                .expect("add invoice");

            let memo = Document {
                book_id,
                kind: 1,
                mime: "text/plain".into(),
                grade: 3,
                retrieved_by: PRINCIPAL,
                bytes: b"Impairment valuation memo and recoverable amount assessment".to_vec(),
            };
            let added_memo = runtime
                .block_on(add_document(&mut db, &ctx, &book, &memo))
                .expect("kernel")
                .expect("add memo");

            Self {
                runtime,
                root,
                db,
                book,
                usd,
                cash: account_vid(book_id, "1000"),
                equip: account_vid(book_id, "1500"),
                land: account_vid(book_id, "1510"),
                accum: account_vid(book_id, "1590"),
                dep_exp: account_vid(book_id, "6100"),
                gain_loss: account_vid(book_id, "7100"),
                impair_exp: account_vid(book_id, "6200"),
                evidence: vec![invoice.evidence_ref(1)],
                memo_doc: added_memo.oid,
                memo_evidence: memo.evidence_ref(1),
            }
        }

        pub(super) fn ctx(&self) -> PurposeContexts {
            PurposeContexts::narrow_runtime_root(&self.root)
        }

        pub(super) fn cap(&self) -> Capability {
            Capability::embedded(PRINCIPAL, &["read", "post"]).expect("cap")
        }

        fn schema_cap(&self) -> Capability {
            Capability::embedded(PRINCIPAL, &["read", "schema_change"]).expect("schema cap")
        }

        pub(super) fn seal(&self, text: &str, tag: u8) -> Erasable<String> {
            Erasable::seal(
                &text.to_string(),
                None,
                &self.book.seal_key,
                [tag; 32],
                [tag; 24],
            )
        }

        pub(super) fn template(
            &self,
            date: DateDay,
            period: Option<&str>,
            key: &[u8],
        ) -> EntryPayload {
            EntryPayload {
                schema_minor: 0,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ADJUSTING,
                effective_date: date,
                document_date: None,
                description: self.seal("asset event", 30),
                effective_period: period.map(|code| PeriodRef {
                    calendar: self.book.calendar.id.clone(),
                    code: code.to_string(),
                }),
                legs: Vec::new(),
                control: None,
                unit_totals: Vec::new(),
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([1; 32]),
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence: self.evidence.clone(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            }
        }

        pub(super) fn post_entry(
            &mut self,
            proposal: EntryPayload,
        ) -> Result<fa_journal::Posted, fa_journal::Refusal> {
            let ctx = self.ctx();
            let cap = self.cap();
            let req = PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap,
            };
            self.runtime
                .block_on(post(&mut self.db, &ctx, &self.book, req))
                .expect("kernel")
        }

        pub(super) fn buy_and_schedule(
            &mut self,
            name: &str,
            cost_cents: i128,
            salvage_cents: i128,
            life_periods: u32,
            key_prefix: &str,
        ) -> AssetScheduleRecorded {
            let day = DateDay::from_ymd(2026, 1, 5).expect("date");
            let legs = vec![
                LegPayload::simple(Side::Debit, self.equip, Amount::new(self.usd, cost_cents)),
                LegPayload::simple(Side::Credit, self.cash, Amount::new(self.usd, cost_cents)),
            ];
            let unit_totals = EntryPayload::fold_unit_totals(&legs).expect("totals");
            let acq = EntryPayload {
                schema_minor: 0,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: None,
                description: self.seal("buy asset", 31),
                effective_period: None,
                legs,
                control: None,
                unit_totals,
                base_totals: None,
                idempotency_key: format!("{key_prefix}:acq").into_bytes(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([2; 32]),
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence: self.evidence.clone(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let acq_ref = self.post_entry(acq).expect("post acquisition").entry_ref();
            let spec = self.schedule_spec(name, acq_ref, salvage_cents, life_periods);
            self.try_schedule(spec, &format!("{key_prefix}:sched"))
                .expect("schedule created")
        }

        /// Terms for the entry's first leg, starting in January.
        pub(super) fn schedule_spec(
            &self,
            name: &str,
            acquisition: EntryRef,
            salvage_cents: i128,
            life_periods: u32,
        ) -> AssetScheduleSpec {
            AssetScheduleSpec {
                name: name.into(),
                kind: AssetCostKind::Depreciation,
                acquisition,
                acquisition_ordinal: 0,
                accumulated_ordinal: None,
                first_period: PeriodRef {
                    calendar: self.book.calendar.id.clone(),
                    code: "FY2026-P01".into(),
                },
                useful_life_periods: life_periods,
                salvage: Amount::new(self.usd, salvage_cents),
                expense_account: self.dep_exp,
                accumulated_account: self.accum,
                rounding_law: RoundingLaw::HalfEven,
            }
        }

        /// The schedule, refused or not.
        pub(super) fn try_schedule(
            &mut self,
            spec: AssetScheduleSpec,
            key: &str,
        ) -> Result<AssetScheduleRecorded, fa_journal::Refusal> {
            let req = AssetScheduleRequest {
                principal: PRINCIPAL,
                spec,
                effective_date: DateDay::from_ymd(2026, 1, 5).expect("date"),
                idempotency_key: key.as_bytes().to_vec(),
                description: self.seal("schedule", 32),
                approvals: Vec::new(),
            };
            let ctx = self.ctx();
            let cap = self.schema_cap();
            self.runtime
                .block_on(create_asset_schedule(
                    &mut self.db,
                    &ctx,
                    &self.book,
                    &cap,
                    req,
                ))
                .expect("kernel")
        }

        /// Balances of earlier books, dated the first day of the year. Each
        /// leg is an account and its cents, a credit being negative.
        pub(super) fn opening_entry(&self, legs: &[(VId, i128)], key: &str) -> EntryPayload {
            let day = DateDay::from_ymd(2026, 1, 1).expect("date");
            let mut entry = self.template(day, None, key.as_bytes());
            entry.class = EntryClass::ORIGINAL;
            entry.legs = legs
                .iter()
                .map(|&(account, cents)| {
                    let side = if cents < 0 { Side::Credit } else { Side::Debit };
                    LegPayload::simple(side, account, Amount::new(self.usd, cents.abs()))
                })
                .collect();
            entry.unit_totals = EntryPayload::fold_unit_totals(&entry.legs).expect("totals");
            entry
        }

        /// The two approvals an imported balance needs.
        pub(super) fn approve_twice(&mut self, digest: [u8; 32]) -> Vec<ApprovalRef> {
            [VId(8), VId(9)]
                .into_iter()
                .map(|approver| {
                    let request = ApprovalRequest {
                        capability: Capability::embedded(approver, &["approve"]).expect("cap"),
                        approved_proposal_digest: digest,
                        role: 1,
                    };
                    let ctx = self.ctx();
                    self.runtime
                        .block_on(signed_approval::approve(
                            &mut self.db,
                            &ctx,
                            &self.book,
                            request,
                            None,
                        ))
                        .expect("kernel")
                        .expect("approved")
                        .approval()
                })
                .collect()
        }

        /// An imported balance is staged only into a locked Opening period.
        pub(super) fn lock_opening_period(&mut self) {
            let cap = Capability::embedded(PRINCIPAL, &["read", "close"]).expect("cap");
            for transition in [
                PeriodTransition::Open,
                PeriodTransition::SoftClose,
                PeriodTransition::Close,
                PeriodTransition::Lock,
            ] {
                let key = format!("opening-{transition:?}");
                let description = self.seal("opening period", 35);
                let approvals = if transition == PeriodTransition::Lock {
                    let period = calendar_period(&self.book, "FY2026-OPEN").expect("period");
                    let digest = transition_proposal(
                        &self.book,
                        &period,
                        PeriodState::Closed,
                        PeriodState::Locked,
                        PRINCIPAL,
                        1,
                        key.as_bytes(),
                        description.clone(),
                    )
                    .proposal_digest()
                    .expect("digest");
                    self.approve_twice(digest)
                } else {
                    Vec::new()
                };
                let ctx = self.ctx();
                self.runtime
                    .block_on(transition_period(
                        &mut self.db,
                        &ctx,
                        &self.book,
                        "FY2026-OPEN",
                        transition,
                        PRINCIPAL,
                        1,
                        key.as_bytes(),
                        description,
                        &cap,
                        &approvals,
                    ))
                    .expect("kernel")
                    .expect("opening period");
            }
        }

        /// The register agrees with the ledger, and every schedule replays.
        pub(super) fn assert_tied(&self) -> AssetRegisterReconciliation {
            let head = self.db.frontier().expect("frontier");
            let ctx = self.ctx();
            let tie = reconcile_asset_register(&self.db, &ctx, &self.book, &self.cap(), head)
                .expect("kernel")
                .expect("reconciled");
            assert!(tie.tied(), "{:?}", tie.differences);
            let verified = verify_asset_schedules(&self.db, &ctx, &self.book).expect("verified");
            assert!(verified.is_green());
            tie
        }

        pub(super) fn assign_role(&mut self, code: &str, role: &str) {
            let ctx = self.ctx();
            let cap = self.schema_cap();
            let description = self.seal("assign role", 34);
            let spec = fa_journal::AccountRoleSpec {
                account: account_vid(self.book.book_id, code),
                role: role.into(),
                assigned: true,
            };
            self.runtime
                .block_on(fa_journal::record_account_role(
                    &mut self.db,
                    &ctx,
                    &self.book,
                    &spec,
                    PRINCIPAL,
                    format!("role:{code}:{role}").as_bytes(),
                    description,
                    &cap,
                ))
                .expect("kernel")
                .expect("role assigned");
        }

        /// The account becomes a summary at the end of the year.
        pub(super) fn promote(&mut self, code: &str) {
            self.try_promote(code).expect("account promoted");
        }

        /// The same promotion, refused or not.
        pub(super) fn try_promote(
            &mut self,
            code: &str,
        ) -> Result<fa_journal::AccountLifecycleRecorded, fa_journal::Refusal> {
            let day = Self::period_end_day(12);
            let ctx = self.ctx();
            let cap = self.schema_cap();
            let description = self.seal("promote account", 33);
            self.runtime
                .block_on(fa_journal::promote_to_summary(
                    &mut self.db,
                    &ctx,
                    &self.book,
                    code,
                    day,
                    PRINCIPAL,
                    day,
                    format!("promote:{code}").as_bytes(),
                    description,
                    &cap,
                ))
                .expect("kernel")
        }

        pub(super) fn period_end_day(month: u8) -> DateDay {
            match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => DateDay::from_ymd(2026, month, 31).expect("d"),
                2 => DateDay::from_ymd(2026, 2, 28).expect("d"),
                _ => DateDay::from_ymd(2026, month, 30).expect("d"),
            }
        }

        pub(super) fn depreciate(
            &mut self,
            schedule: EntryRef,
            month: u8,
            key: &str,
        ) -> (EntryRef, EntryPayload, i128) {
            let code = format!("FY2026-P{month:02}");
            let end_day = Self::period_end_day(month);
            let tmpl = self.template(end_day, Some(&code), key.as_bytes());
            let ctx = self.ctx();
            let cap = self.cap();
            let prep = prepare_asset_charge(
                &self.db,
                &ctx,
                &self.book,
                &cap,
                &AssetChargeRequest {
                    schedule,
                    through_period: PeriodRef {
                        calendar: self.book.calendar.id.clone(),
                        code,
                    },
                    kind: AssetCostKind::Depreciation,
                },
                &tmpl,
            )
            .expect("kernel")
            .expect("charge prepared");
            let delta = prep.delta().mantissa;
            let prop = prep.proposal(tmpl).expect("proposal");
            let posted = self.post_entry(prop.clone()).expect("post charge");
            (posted.entry_ref(), prop, delta)
        }

        pub(super) fn reverse_proposal(
            &self,
            original: &EntryPayload,
            target: EntryRef,
            key: &[u8],
        ) -> EntryPayload {
            let mut rev = original.clone();
            rev.class = EntryClass::REVERSAL;
            rev.idempotency_key = key.to_vec();
            rev.supersession = vec![Supersession {
                kind: SupersessionKind::Reverses,
                target,
                reason_code: 1,
            }];
            for leg in &mut rev.legs {
                leg.side = leg.side.flipped();
            }
            rev.unit_totals = EntryPayload::fold_unit_totals(&rev.legs).expect("totals");
            rev
        }
    }
}

#[test]
fn reconcile_asset_register_counts_resolution_and_ignores_unfinalized_migration() {
    use fa_journal::asset_cost::reconcile_asset_register;
    use fa_journal::migration::{
        RunBody, RunControlRequest, RunMode, TrialBalanceLine, open_proposal, open_run,
    };
    use fa_model::{
        AccountType, Disposition, EntryClass, EntryOrigin, EntryPayload, Erasable, Id128,
        LegPayload, Pending, PeriodRef, SealKey, SymbolTable, account_vid,
    };
    use fa_money::{Amount, Side, UnitRegistry};
    use fa_policy::Capability;
    use fa_time::{DateDay, FiscalCalendar, PeriodState, PeriodTransition};
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let mut h = AssetBook::new(91);
    let jan15 = DateDay::from_ymd(2026, 1, 15).unwrap();
    let _sched = h.buy_and_schedule("truck", 120_000, 0, 12, "res-mig");

    // 1. Post a Pending hold on Land (`1510`) for $500, then resolve it with EntryClass::RESOLUTION
    //    (which carries `pending: Some(Pending { resolution_of: Some(hold), .. })` AND posts!).
    let hold_legs = vec![
        LegPayload::simple(Side::Debit, h.land, Amount::new(h.usd, 50_000)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 50_000)),
    ];
    let mut hold = h.template(jan15, Some("FY2026-P01"), b"land-hold");
    hold.class = EntryClass::PENDING;
    hold.legs = hold_legs.clone();
    hold.unit_totals = EntryPayload::fold_unit_totals(&hold.legs).unwrap();
    hold.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    let hold_ref = h.post_entry(hold).expect("post pending hold").entry_ref();

    // Pending hold alone is NOT posted -> Land must not appear in unscheduled_assets yet.
    let before_res =
        reconcile_asset_register(&h.db, &h.ctx(), &h.book, &h.cap(), h.db.frontier().unwrap())
            .unwrap()
            .unwrap();
    assert!(before_res.tied());
    // Nothing says yet what account `1000` holds, so the list names it. Its
    // role settles that, and the hold on Land still does not count.
    assert_eq!(
        before_res
            .unscheduled_assets
            .iter()
            .map(|a| (a.account_code.as_str(), a.ledger_balance.mantissa))
            .collect::<Vec<_>>(),
        [("1000", -120_000)]
    );
    h.assign_role("1000", "cash");
    let before_res =
        reconcile_asset_register(&h.db, &h.ctx(), &h.book, &h.cap(), h.db.frontier().unwrap())
            .unwrap()
            .unwrap();
    assert!(
        before_res.unscheduled_assets.is_empty(),
        "unresolved Pending hold must not enter ledger balances"
    );
    assert_eq!(before_res.total_unscheduled_cost.mantissa, 0);

    let mut res = h.template(jan15, Some("FY2026-P01"), b"land-resolve");
    res.class = EntryClass::RESOLUTION;
    res.legs = hold_legs;
    res.unit_totals = EntryPayload::fold_unit_totals(&res.legs).unwrap();
    res.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(hold_ref),
        disposition: Some(Disposition::Posts {
            source_ordinals: vec![0, 1],
        }),
    });
    h.post_entry(res).expect("post resolution");

    let after_res =
        reconcile_asset_register(&h.db, &h.ctx(), &h.book, &h.cap(), h.db.frontier().unwrap())
            .unwrap()
            .unwrap();
    assert!(after_res.tied(), "{:?}", after_res.differences);
    assert_eq!(after_res.unscheduled_assets.len(), 1);
    assert_eq!(after_res.unscheduled_assets[0].account_code, "1510");
    assert_eq!(
        after_res.unscheduled_assets[0].ledger_balance.mantissa, 50_000,
        "Resolution entry must be counted in reconcile_asset_register"
    );

    // 2. On a book with an opening_date, stage an UNFINALIZED migration chunk on Equipment (`1500`).
    //    Because the run is not finalized, `reconcile_asset_register` MUST exclude it so
    //    `unscheduled_assets` stays empty and no false ledger balance is reported!
    let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let ctx = fgdb_types::context::PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new([92; 32], DatabaseSecurityNamespaceId([93; 32]), [94; 32]);
    let mut db = runtime
        .block_on(fgdb::Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let book_id = Id128([95; 16]);
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let opening = DateDay::from_ymd(2026, 1, 1).unwrap();
    let spec = fa_journal::genesis::BookSpec {
        book_id,
        name: "Unfinalized Migration Asset Book".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: Some(opening),
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(fa_journal::genesis::create_book(
            &mut db, &ctx, &spec, &units, &symbols,
        ))
        .unwrap();
    let book = fa_journal::genesis::BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([96; 32]),
        symbols,
    };
    let p = fgdb_types::VId(7);
    let cap =
        Capability::embedded(p, &["read", "post", "schema_change", "close", "migrate"]).unwrap();
    let appr1 = Capability::embedded(fgdb_types::VId(8), &["approve"]).unwrap();
    let appr2 = Capability::embedded(fgdb_types::VId(9), &["approve"]).unwrap();
    let seal =
        |s: &str, n: u8| Erasable::seal(&s.to_string(), None, &book.seal_key, [n; 32], [n; 24]);
    let chart = vec![
        fa_journal::genesis::AccountSpec {
            code: "1000".into(),
            name: "Cash".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: fa_journal::genesis::UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        fa_journal::genesis::AccountSpec {
            code: "1500".into(),
            name: "Equipment".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: fa_journal::genesis::UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        fa_journal::genesis::AccountSpec {
            code: "3000".into(),
            name: "Equity".into(),
            account_type: AccountType::EQUITY.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: fa_journal::genesis::UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    runtime
        .block_on(fa_journal::genesis::install_chart(
            &mut db,
            &ctx,
            &book,
            &chart,
            p,
            opening,
            b"mchart",
            seal("chart", 1),
            &cap,
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(fa_journal::period_creation::create_periods(
            &mut db,
            &ctx,
            &book,
            2026,
            p,
            seal("periods", 2),
            &cap,
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(fa_journal::period::transition_period(
            &mut db,
            &ctx,
            &book,
            "FY2026-P01",
            PeriodTransition::Open,
            p,
            1,
            b"open-p01",
            seal("open", 3),
            &cap,
            &[],
        ))
        .unwrap()
        .unwrap();
    // A migration run posts into the opening period only once it is Locked,
    // and two approvers cite exactly the Lock this commits.
    for (step, transition) in [
        PeriodTransition::Open,
        PeriodTransition::SoftClose,
        PeriodTransition::Close,
        PeriodTransition::Lock,
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("opening-{step}");
        let approvals: Vec<_> = if transition == PeriodTransition::Lock {
            let digest = fa_journal::period::transition_proposal(
                &book,
                &fa_journal::policy::calendar_period(&book, "FY2026-OPEN").unwrap(),
                PeriodState::Closed,
                PeriodState::Locked,
                p,
                1,
                key.as_bytes(),
                seal("opening", 7),
            )
            .proposal_digest()
            .unwrap();
            [&appr1, &appr2]
                .into_iter()
                .map(|approver| {
                    runtime
                        .block_on(signed_approval::approve(
                            &mut db,
                            &ctx,
                            &book,
                            fa_journal::policy::ApprovalRequest {
                                capability: approver.clone(),
                                approved_proposal_digest: digest,
                                role: 1,
                            },
                            None,
                        ))
                        .unwrap()
                        .unwrap()
                        .approval()
                })
                .collect()
        } else {
            Vec::new()
        };
        runtime
            .block_on(fa_journal::period::transition_period(
                &mut db,
                &ctx,
                &book,
                "FY2026-OPEN",
                transition,
                p,
                1,
                key.as_bytes(),
                seal("opening", 7),
                &cap,
                &approvals,
            ))
            .unwrap()
            .unwrap();
    }
    let tb_doc = fa_journal::evidence::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: p,
        bytes: b"unfinalized-mig-tb".to_vec(),
    };
    runtime
        .block_on(fa_journal::evidence::add_document(
            &mut db, &ctx, &book, &tb_doc,
        ))
        .unwrap()
        .unwrap();
    let tb_ev = tb_doc.evidence_ref(1);
    let body = RunBody {
        book_id,
        run_key: "unfinalized-equip-mig".into(),
        source_system: "legacy-gl".into(),
        mode: RunMode::OpeningOnly,
        trial_balance: tb_doc.oid(),
        opening_date: opening,
        lines: vec![
            TrialBalanceLine {
                account_code: "1500".into(),
                unit: usd,
                mantissa: 99_900,
            },
            TrialBalanceLine {
                account_code: "3000".into(),
                unit: usd,
                mantissa: -99_900,
            },
        ],
        periods: Vec::new(),
        detail_base: Vec::new(),
        sole_opening_source: false,
    };
    let open_prop =
        open_proposal(&book, p, &body, vec![tb_ev], b"mig-open", seal("open", 4)).unwrap();
    runtime
        .block_on(open_run(
            &mut db,
            &ctx,
            &book,
            &body,
            RunControlRequest {
                proposal: open_prop,
                capability: cap.clone(),
                approvals: Vec::new(),
            },
        ))
        .unwrap()
        .unwrap();

    let equip = account_vid(book_id, "1500");
    let equity = account_vid(book_id, "3000");
    let mig_legs = vec![
        LegPayload::simple(Side::Debit, equip, Amount::new(usd, 99_900)),
        LegPayload::simple(Side::Credit, equity, Amount::new(usd, 99_900)),
    ];
    let mig = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::MIGRATION,
        effective_date: opening,
        document_date: Some(opening),
        description: seal("unfinalized equip chunk", 5),
        effective_period: Some(PeriodRef {
            calendar: book.calendar.id.clone(),
            code: "FY2026-OPEN".into(),
        }),
        unit_totals: EntryPayload::fold_unit_totals(&mig_legs).unwrap(),
        legs: mig_legs,
        control: None,
        base_totals: None,
        idempotency_key: b"mig-chunk-0".to_vec(),
        origin: EntryOrigin::Migration {
            run_ref: body.vid(),
            source_system: body.source_system.clone(),
            source_id: seal("legacy-1", 6),
            source_recorded_at_ns: None,
            source_entered_by: None,
            source_approved_by: None,
            batch_oid: tb_doc.oid(),
        },
        principal_ref: p,
        session_ref: None,
        evidence: vec![tb_ev],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let mig_digest = mig.proposal_digest().unwrap();
    let approvals: Vec<_> = [&appr1, &appr2]
        .into_iter()
        .map(|a| {
            runtime
                .block_on(signed_approval::approve(
                    &mut db,
                    &ctx,
                    &book,
                    fa_journal::policy::ApprovalRequest {
                        capability: a.clone(),
                        approved_proposal_digest: mig_digest,
                        role: 1,
                    },
                    None,
                ))
                .unwrap()
                .unwrap()
                .approval()
        })
        .collect();
    runtime
        .block_on(fa_journal::post::post(
            &mut db,
            &ctx,
            &book,
            fa_journal::post::PostRequest {
                proposal: mig,
                approvals,
                capability: cap.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap();

    // Unfinalized migration chunk MUST be excluded from reconcile_asset_register!
    let rec = reconcile_asset_register(&db, &ctx, &book, &cap, db.frontier().unwrap())
        .unwrap()
        .unwrap();
    assert!(rec.tied());
    assert!(
        rec.unscheduled_assets.is_empty(),
        "unfinalized migration chunk on Equipment must not leak into reconcile_asset_register: {:?}",
        rec.unscheduled_assets
    );
}

/// fa-udh9: a schedule keeps its expense, asset and accumulated-depreciation
/// accounts posting leaves until the asset is retired, even once no
/// depreciation remains: preparing the disposal checks all three. The land,
/// which nothing posts to, is promoted as before.
#[test]
fn an_account_a_live_schedule_posts_to_cannot_become_a_summary() {
    let mut b = AssetBook::new(12);
    // $900.00 equipment, no salvage, 3 months ($300.00/mo).
    let sched = b.buy_and_schedule("press-12", 90_000, 0, 3, "p12");
    b.depreciate(sched.entry, 1, "dep-1");
    let refused = |b: &mut AssetBook, code: &str| {
        let refusal = b
            .try_promote(code)
            .expect_err("a live schedule posts to the account");
        assert_eq!(
            refusal.code,
            fa_journal::refusal::code::NOT_A_LEAF,
            "{refusal:?}"
        );
        assert!(
            refusal.message.contains(
                "asset schedule `press-12` (until the asset is disposed of or its acquisition reversed)"
            ),
            "{}",
            refusal.message
        );
        // A disposal is a business event, so the refusal names none: only
        // how to keep the account a posting leaf.
        assert!(!refusal.fix.contains("fa asset dispose"), "{}", refusal.fix);
        assert!(
            refusal
                .fix
                .contains(&format!("keep `{code}` as a posting leaf")),
            "{}",
            refusal.fix
        );
    };
    for code in ["1500", "1590", "6100"] {
        refused(&mut b, code);
    }
    b.try_promote("1510").expect("nothing posts to the land");

    // Fully depreciated but not retired: the disposal still needs all three.
    for month in 2..=3 {
        b.depreciate(sched.entry, month, &format!("dep-{month}"));
    }
    for code in ["1500", "1590", "6100"] {
        refused(&mut b, code);
    }

    // Scrapped in April: nothing posts to either any more.
    let day = DateDay::from_ymd(2026, 4, 10).expect("apr 10");
    let tmpl = b.template(day, None, b"scrap-press-12");
    let req = AssetDisposalRequest {
        schedule: sched.entry,
        kind: AssetDisposalKind::Scrap,
        disposal_date: day,
        final_period: FinalPeriodConvention::None,
        fraction: AssetFraction::FULL,
        proceeds: Amount::new(b.usd, 0),
        proceeds_account: None,
        gain_loss_account: b.gain_loss,
        rounding_law: RoundingLaw::HalfEven,
        replacement_asset_account: None,
    };
    let prep = prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &req, &tmpl)
        .expect("kernel")
        .expect("scrap prepared");
    b.post_entry(prep.proposal(tmpl).expect("proposal"))
        .expect("post the scrap");
    for code in ["1500", "1590", "6100"] {
        b.try_promote(code).expect("the asset is retired");
    }
}

/// fa-yh4t: a press that cost $2,400.00 comes from other books, which had
/// recognized $1,200.00 of it. It is to keep $120.00 and has nine months left,
/// so each of them takes the $120.00 every earlier month took.
#[test]
fn a_half_depreciated_asset_goes_on_where_the_old_books_stopped() {
    let mut b = AssetBook::new(13);
    let legs = [(b.equip, 240_000), (b.accum, -120_000), (b.cash, -120_000)];
    let opening = b.opening_entry(&legs, "opening");
    let acquisition = b.post_entry(opening).expect("opening entry").entry_ref();
    let spec = AssetScheduleSpec {
        accumulated_ordinal: Some(1),
        ..b.schedule_spec("press", acquisition, 12_000, 9)
    };
    let sched = b.try_schedule(spec, "press").expect("taken over");

    // The register starts where the old books stopped.
    let amounts = |tie: &AssetRegisterReconciliation| {
        let row = &tie.schedules[0];
        [row.original_cost, row.accumulated, row.carrying_amount].map(|amount| amount.mantissa)
    };
    assert_eq!(amounts(&b.assert_tied()), [240_000, 120_000, 120_000]);
    for month in 1..=9 {
        let (_, _, delta) = b.depreciate(sched.entry, month, &format!("dep-{month}"));
        assert_eq!(delta, 12_000, "month {month}");
    }
    assert_eq!(amounts(&b.assert_tied()), [240_000, 228_000, 12_000]);

    // The sale for $200.00 takes back all depreciation, old and new.
    let day = DateDay::from_ymd(2026, 10, 10).expect("oct 10");
    let tmpl = b.template(day, None, b"sell-press");
    let req = AssetDisposalRequest {
        schedule: sched.entry,
        kind: AssetDisposalKind::Sale,
        disposal_date: day,
        final_period: FinalPeriodConvention::None,
        fraction: AssetFraction::FULL,
        proceeds: Amount::new(b.usd, 20_000),
        proceeds_account: Some(b.cash),
        gain_loss_account: b.gain_loss,
        rounding_law: RoundingLaw::HalfEven,
        replacement_asset_account: None,
    };
    let prep = prepare_asset_disposal(&b.db, &b.ctx(), &b.book, &b.cap(), &req, &tmpl)
        .expect("kernel")
        .expect("sale prepared");
    assert_eq!(prep.amounts().disposed_accumulated.mantissa, 228_000);
    assert_eq!(prep.amounts().gain_or_loss.mantissa, 8_000);
    b.post_entry(prep.proposal(tmpl).expect("proposal"))
        .expect("post the sale");
    let tie = b.assert_tied();
    assert!(tie.schedules[0].retired_by.is_some());
    assert_eq!(tie.schedules[0].accumulated.mantissa, 0);
}

/// fa-yh4t: what the schedule takes over is read from the entry, and nothing
/// but the asset's own credit can stand for it.
#[test]
fn earlier_depreciation_is_one_unused_credit_beside_the_cost() {
    let mut b = AssetBook::new(14);
    let refused = |b: &mut AssetBook, spec: AssetScheduleSpec, why: &str| {
        let head = b.db.frontier().expect("frontier");
        let refusal = b.try_schedule(spec, "refused").expect_err(why);
        assert_eq!(refusal.code, fa_journal::refusal::code::STRUCTURE);
        assert!(refusal.message.contains(why), "{refusal}");
        assert_eq!(b.db.frontier().expect("frontier"), head);
    };

    // Two assets in one entry: $600.00 of the press is gone, and the lathe is
    // depreciated to $10.00.
    let legs = [
        (b.equip, 240_000),
        (b.accum, -60_000),
        (b.equip, 100_000),
        (b.accum, -99_000),
        (b.cash, -181_000),
    ];
    let opening = b.opening_entry(&legs, "opening");
    let source = b.post_entry(opening).expect("opening entry").entry_ref();
    let press = |b: &AssetBook, ordinal| AssetScheduleSpec {
        accumulated_ordinal: Some(ordinal),
        ..b.schedule_spec("press", source, 0, 18)
    };
    let lathe = |b: &AssetBook, ordinal, salvage| AssetScheduleSpec {
        acquisition_ordinal: 2,
        accumulated_ordinal: Some(ordinal),
        ..b.schedule_spec("lathe", source, salvage, 1)
    };
    for (ordinal, why) in [
        (2, "it does not credit the accumulated account"),
        (4, "it does not credit the accumulated account"),
        (5, "the entry has no such leg"),
    ] {
        let spec = press(&b, ordinal);
        refused(&mut b, spec, why);
    }
    let spec = lathe(&b, 3, 5_000);
    refused(&mut b, spec, "it is more than the cost less salvage");

    let spec = press(&b, 1);
    b.try_schedule(spec, "press").expect("the press");
    let spec = lathe(&b, 1, 0);
    refused(&mut b, spec, "immutable unique terms");
    // Until the lathe has its schedule, the register names the credit that is
    // still missing.
    let head = b.db.frontier().expect("frontier");
    let tie = reconcile_asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
        .expect("kernel")
        .expect("reconciled");
    let missing = tie
        .differences
        .iter()
        .find(|difference| difference.is_accumulated_contra)
        .expect("the lathe's depreciation is not in the register");
    assert_eq!(missing.difference.mantissa, 99_000);
    assert_eq!(missing.unnamed_credits, [(source.vid, 3)]);
    // An asset with nothing left to depreciate still belongs in the register.
    let spec = lathe(&b, 3, 1_000);
    b.try_schedule(spec, "lathe").expect("the lathe");
    let tie = b.assert_tied();
    assert_eq!(tie.total_scheduled_accumulated.mantissa, 159_000);

    // Neither side of the application gets around it: no entry applies to a
    // credit that was taken over, and one already applied to is not taken over.
    let apply = |b: &AssetBook, target: EntryRef, ordinal: u16, cents: i128, key: &str| {
        let mut entry = b.opening_entry(&[(b.accum, cents), (b.cash, -cents)], key);
        entry.legs[0].settles = vec![Settlement {
            target,
            ordinal,
            amount: Amount::new(b.usd, cents),
        }];
        entry
    };
    let entry = apply(&b, source, 1, 60_000, "apply-to-press");
    let refusal = b.post_entry(entry).expect_err("the credit is taken over");
    assert!(
        refusal
            .message
            .contains("applications against a scheduled acquisition"),
        "{refusal}"
    );
    let legs = [(b.equip, 50_000), (b.accum, -10_000), (b.cash, -40_000)];
    let opening = b.opening_entry(&legs, "drill");
    let drill = b.post_entry(opening).expect("the drill").entry_ref();
    let entry = apply(&b, drill, 1, 10_000, "apply-to-drill");
    b.post_entry(entry).expect("nothing governs the drill yet");
    let spec = AssetScheduleSpec {
        accumulated_ordinal: Some(1),
        ..b.schedule_spec("drill", drill, 0, 4)
    };
    refused(&mut b, spec, "with nothing applied to it");
}

/// fa-yh4t: the entry that brought the asset also brought its depreciation, so
/// its reversal takes back both; a charge made here must be reversed first.
#[test]
fn a_taken_over_asset_can_be_reversed_until_it_is_charged() {
    let mut b = AssetBook::new(15);
    let take_over = |b: &mut AssetBook, name: &str| {
        let legs = [(b.equip, 240_000), (b.accum, -60_000), (b.cash, -180_000)];
        let opening = b.opening_entry(&legs, name);
        let source = b
            .post_entry(opening.clone())
            .expect("opening entry")
            .entry_ref();
        let spec = AssetScheduleSpec {
            accumulated_ordinal: Some(1),
            ..b.schedule_spec(name, source, 0, 18)
        };
        let sched = b
            .try_schedule(spec, &format!("{name}-schedule"))
            .expect("taken over");
        (opening, source, sched.entry)
    };

    let (opening, source, _) = take_over(&mut b, "press");
    let undo = b.reverse_proposal(&opening, source, b"undo-press");
    b.post_entry(undo).expect("nothing rests on the press");
    assert_eq!(b.assert_tied().total_scheduled_accumulated.mantissa, 0);
    let head = b.db.frontier().expect("frontier");
    let register = asset_register(&b.db, &b.ctx(), &b.book, &b.cap(), head)
        .expect("kernel")
        .expect("register");
    assert!(!register.rows[0].source_live);
    assert_eq!(register.rows[0].recognized.mantissa, 0);

    let (opening, source, schedule) = take_over(&mut b, "lathe");
    let (charge_ref, charge, delta) = b.depreciate(schedule, 1, "charge-lathe");
    assert_eq!(delta, 10_000);
    let undo = b.reverse_proposal(&opening, source, b"undo-lathe");
    let refusal = b
        .post_entry(undo.clone())
        .expect_err("a charge rests on it");
    assert_eq!(
        refusal.code,
        fa_journal::refusal::code::ASSET_LIFECYCLE,
        "{refusal}"
    );
    let undo_charge = b.reverse_proposal(&charge, charge_ref, b"undo-charge");
    b.post_entry(undo_charge).expect("the charge is reversed");
    b.assert_tied();
    b.post_entry(undo).expect("nothing rests on the lathe");
    assert_eq!(b.assert_tied().total_scheduled_accumulated.mantissa, 0);
}

/// fa-yh4t: balances imported with a migration run count once the run is
/// finalized, and from then on their assets can be scheduled.
#[test]
fn an_asset_of_a_finalized_migration_can_be_scheduled() {
    use fa_journal::migration::{
        RunBody, RunControlRequest, RunMode, TrialBalanceLine, kind, open_proposal, open_run,
        plan_run_transition, transition_run,
    };
    let mut b = AssetBook::new(16);
    b.lock_opening_period();
    let importer = VId(7);
    let cap = Capability::embedded(importer, &["read", "post", "migrate"]).expect("cap");
    let opening_date = DateDay::from_ymd(2026, 1, 1).expect("date");
    let body = RunBody {
        book_id: b.book.book_id,
        run_key: "move-in".into(),
        source_system: "old-books".into(),
        mode: RunMode::OpeningOnly,
        trial_balance: b.memo_doc,
        opening_date,
        lines: [("1000", -180_000), ("1500", 240_000), ("1590", -60_000)]
            .map(|(code, mantissa)| TrialBalanceLine {
                account_code: code.into(),
                unit: b.usd,
                mantissa,
            })
            .to_vec(),
        periods: Vec::new(),
        detail_base: Vec::new(),
        sole_opening_source: false,
    };
    let proposal = open_proposal(
        &b.book,
        importer,
        &body,
        vec![b.memo_evidence],
        b"open-run",
        b.seal("open the run", 36),
    )
    .expect("proposal");
    let ctx = b.ctx();
    b.runtime
        .block_on(open_run(
            &mut b.db,
            &ctx,
            &b.book,
            &body,
            RunControlRequest {
                proposal,
                capability: cap.clone(),
                approvals: Vec::new(),
            },
        ))
        .expect("kernel")
        .expect("the run is open");

    let legs = [(b.equip, 240_000), (b.accum, -60_000), (b.cash, -180_000)];
    let mut chunk = b.opening_entry(&legs, "chunk");
    chunk.schema_minor = fa_model::entry::SCHEMA_MINOR;
    chunk.class = EntryClass::MIGRATION;
    chunk.document_date = Some(opening_date);
    chunk.effective_period = Some(PeriodRef {
        calendar: b.book.calendar.id.clone(),
        code: "FY2026-OPEN".into(),
    });
    chunk.origin = EntryOrigin::Migration {
        run_ref: body.vid(),
        source_system: body.source_system.clone(),
        source_id: b.seal("old-1", 37),
        source_recorded_at_ns: None,
        source_entered_by: None,
        source_approved_by: None,
        batch_oid: b.memo_doc,
    };
    chunk.evidence = vec![b.memo_evidence];
    let approvals = b.approve_twice(chunk.proposal_digest().expect("digest"));
    let source = b
        .runtime
        .block_on(fa_journal::post::post(
            &mut b.db,
            &ctx,
            &b.book,
            PostRequest {
                proposal: chunk,
                approvals,
                capability: cap.clone(),
                plan_certificate: None,
            },
        ))
        .expect("kernel")
        .expect("the chunk is staged")
        .entry_ref();

    // Nothing of the run counts before two approvers finalize it.
    let spec = AssetScheduleSpec {
        accumulated_ordinal: Some(1),
        ..b.schedule_spec("press", source, 0, 18)
    };
    let refusal = b
        .try_schedule(spec.clone(), "press")
        .expect_err("the run is still open");
    assert!(
        refusal.message.contains("its migration run is still open"),
        "{refusal}"
    );
    assert!(refusal.fix.contains("fa migrate finalize"), "{refusal}");

    let proposal = plan_run_transition(
        &b.db,
        &b.book,
        body.vid(),
        kind::FINALIZE,
        importer,
        b"finalize-run",
        b.seal("finalize the run", 38),
    )
    .expect("kernel")
    .expect("the run ties out");
    let approvals = b.approve_twice(proposal.proposal_digest().expect("digest"));
    b.runtime
        .block_on(transition_run(
            &mut b.db,
            &ctx,
            &b.book,
            RunControlRequest {
                proposal,
                capability: cap,
                approvals,
            },
        ))
        .expect("kernel")
        .expect("the run is finalized");

    let sched = b.try_schedule(spec, "press").expect("the run counts");
    assert_eq!(b.assert_tied().total_scheduled_accumulated.mantissa, 60_000);
    let (_, _, delta) = b.depreciate(sched.entry, 1, "dep-1");
    assert_eq!(delta, 10_000);
    assert_eq!(b.assert_tied().total_scheduled_accumulated.mantissa, 70_000);
}
