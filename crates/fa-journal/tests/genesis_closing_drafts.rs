//! Genesis closing, draft authority, recurring, and scheduled admission tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/closing_case.rs"]
mod closing_case_tests;
#[path = "genesis/closing_checkpoint.rs"]
mod closing_checkpoint_tests;
#[path = "genesis/closing_draft.rs"]
mod closing_draft_tests;
#[path = "genesis/draft_authority.rs"]
mod draft_authority_tests;
#[path = "genesis/draft_correction.rs"]
mod draft_correction_tests;
#[path = "genesis/recurring.rs"]
mod recurring_tests;
#[path = "genesis/rule_draft_admission.rs"]
mod rule_draft_admission_tests;
#[path = "genesis/scheduled_admission.rs"]
mod scheduled_admission_tests;

#[path = "support/foreign_money.rs"]
mod foreign_money;

/// `fa-r8zg.31`: closing versions 1, 2, and 3 keep their exact semantics and
/// continue verifying alongside version 4 (which closes party-tagged nominal
/// legs with their account while preserving funds); accounts requiring `party`
/// do not block their own closing legs; kernel agrees with `fa-reference` on
/// mixed party/cost-center/fund/entity years; dimension refusals name the first
/// offending entry, account, dimension kind/value, and count of other entries.
#[test]
fn closing_versions_one_to_three_still_verify_beside_version_four() {
    use std::collections::BTreeMap;

    use fa_journal::closing::{YearEndCloseRequest, prepare_year_end_close, verify_year_end_close};
    use fa_journal::dimension::{
        DimensionRequirementSpec, DimensionValueSpec, create_dimension_value,
        record_dimension_requirement,
    };
    use fa_journal::fx::{FxLawId, FxRateDocument, FxRatePurpose, FxRateTerms, value_proposal};
    use fa_journal::period_creation::create_periods;
    use fa_journal::rea::create_party;
    use fa_model::closing::{
        YEAR_END_CLOSE_CARRYING_VERSION, YEAR_END_CLOSE_FUND_VERSION, YEAR_END_CLOSE_PARTY_VERSION,
        YEAR_END_CLOSE_VERSION,
    };
    use fa_model::entry::YEAR_END_CLOSE_EXTENSION;
    use fa_model::{
        AccountType, EntryClass, EntryPayload, LegPayload, PARTY_DIMENSION, PARTY_DIMENSION_CODE,
        PartyKind, PartySpec, PeriodRef, account_vid, party_value_vid,
    };
    use fa_money::rate::{ArithmeticBudget, BudgetLimits};
    use fa_money::{Amount, RoundingLaw, Side};
    use fa_policy::Capability;
    use fa_reference::Int;
    use fa_reference::closing::{
        OracleClosingAccount, OracleClosingInput, OracleClosingLeg, OracleClosingVersion,
        compute_year_end_close,
    };
    use fa_time::{DateDay, PeriodTransition};

    let (mut h, equity) = year_end_close_fixture();
    let eur = h.book.units.lookup("EUR").unwrap();
    let cap_all = Capability::embedded(
        PRINCIPAL,
        &["read", "post", "close", "schema_change", "approve"],
    )
    .unwrap();

    // Add EUR accounts (1225 AR, 4025 EUR revenue, 3025 EUR retained earnings)
    // and USD realized FX loss account (7100) so one book exercises v1..=v4.
    let extra_accounts = vec![
        AccountSpec {
            code: "1225".into(),
            name: "Foreign receivables".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4025".into(),
            name: "Foreign revenue".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "3025".into(),
            name: "Foreign retained earnings".into(),
            account_type: AccountType::EQUITY.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "7100".into(),
            name: "Realized FX gain/loss".into(),
            account_type: AccountType::EXPENSE.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(h.usd),
            parent_code: None,
            limit: None,
        },
    ];
    let ctx = h.ctx();
    let day_2026 = DateDay::from_ymd(2026, 1, 1).unwrap();
    let desc_chart = h.statement("Install multi-version close chart", 201);
    h.runtime
        .block_on(install_chart(
            &mut h.db,
            &ctx,
            &h.book,
            &extra_accounts,
            PRINCIPAL,
            day_2026,
            b"v1-v4-chart",
            desc_chart,
            &cap_all,
        ))
        .unwrap()
        .unwrap();
    let ar_fx = account_vid(h.book.book_id, "1225");
    let rev_fx = account_vid(h.book.book_id, "4025");
    let eq_fx = account_vid(h.book.book_id, "3025");
    let fx_loss = account_vid(h.book.book_id, "7100");
    let routes = BTreeMap::from([
        (h.rent, equity),
        (h.revenue, equity),
        (rev_fx, eq_fx),
        (fx_loss, equity),
    ]);
    year_end_close_routes(&mut h, routes, b"v1-v4-routes");

    // Helper: open fiscal year's March + Closing periods and post/close helper.
    let open_year = |h: &mut Harness, year: i32| {
        let ctx = h.ctx();
        let desc = h.statement(&format!("Create FY{year} periods"), 202);
        h.runtime
            .block_on(create_periods(
                &mut h.db, &ctx, &h.book, year, PRINCIPAL, desc, &cap_all,
            ))
            .unwrap()
            .unwrap();
        h.transition(
            &format!("FY{year}-P03"),
            PeriodTransition::Open,
            format!("open-{year}-p03").as_bytes(),
        )
        .unwrap();
        h.transition(
            &format!("FY{year}-CLOSE"),
            PeriodTransition::Open,
            format!("open-{year}-close").as_bytes(),
        )
        .unwrap();
    };
    let close_year =
        |h: &mut Harness, year: i32, key: &[u8]| -> fa_journal::closing::PreparedYearEndClose {
            let req = YearEndCloseRequest {
                fiscal_year: year,
                closing_period: format!("FY{year}-CLOSE"),
            };
            let prepared = prepare_year_end_close(&h.db, &h.ctx(), &h.book, &cap_all, &req)
                .unwrap()
                .unwrap();
            let mut template = h.proposal(Vec::new(), key, EntryClass::CLOSING);
            template.effective_date = prepared.closing_date();
            template.effective_period = Some(PeriodRef {
                calendar: h.book.calendar.id.clone(),
                code: req.closing_period.clone(),
            });
            let proposal = prepared.proposal(template).unwrap();
            h.post(h.request(proposal, &["read", "post", "close"]))
                .unwrap();
            prepared
        };
    let dated_proposal =
        |h: &Harness, year: i32, legs: Vec<LegPayload>, key: &[u8]| -> EntryPayload {
            let mut p = h.proposal(legs, key, EntryClass::ORIGINAL);
            p.effective_date = DateDay::from_ymd(year, 3, 15).unwrap();
            p.effective_period = Some(PeriodRef {
                calendar: h.book.calendar.id.clone(),
                code: format!("FY{year}-P03"),
            });
            p
        };
    let post_valued_eur = |h: &mut Harness,
                           year: i32,
                           side: Side,
                           native: i128,
                           base: i128,
                           dims: Vec<(u32, VId)>,
                           key: &[u8]| {
        let day = DateDay::from_ymd(year, 3, 15).unwrap();
        let rate = FxRateDocument::new(
            FxRateTerms {
                base_unit: h.usd,
                quote_unit: eur,
                rate_num: u128::try_from(base).unwrap(),
                rate_den: u128::try_from(native).unwrap(),
                rounding: RoundingLaw::HalfEven,
            },
            day,
            1_700_000_000_000_000_000 + u64::try_from(year).unwrap(),
            FxRatePurpose::SpotClose,
            format!("Rate {}", String::from_utf8_lossy(key)),
        )
        .unwrap();
        h.add_document(
            &rate
                .document(h.book.book_id, PRINCIPAL, HUMAN_UPLOAD)
                .unwrap(),
        )
        .unwrap();
        let opposite = if side == Side::Debit {
            Side::Credit
        } else {
            Side::Debit
        };
        let mut l0 = LegPayload::simple(side, rev_fx, Amount::new(eur, native));
        let mut l1 = LegPayload::simple(opposite, ar_fx, Amount::new(eur, native));
        l0.dimension_set = dims.clone();
        l1.dimension_set = dims;
        let p = dated_proposal(h, year, vec![l0, l1], key);
        let root = Cx::detached_cancel_context();
        let mut budget = ArithmeticBudget::new(&root, BudgetLimits::uniform(1_000_000, 0), 4096);
        let spec = fa_journal::genesis::read_book_spec(&h.db).unwrap().unwrap();
        let valued = value_proposal(
            &mut budget,
            p,
            &spec,
            &h.book.units,
            FxLawId::SpotClose,
            &[rate],
        )
        .unwrap();
        h.post(h.request(valued, &["read", "post"])).unwrap();
    };

    // 1. FY2026: plain native USD -> YearEndClose v1.
    h.post(h.request(h.invoice(50_000, b"fy2026-sale"), &["post"]))
        .unwrap();
    let close_2026 = close_year(&mut h, 2026, b"close-2026-v1");
    assert_eq!(close_2026.basis().version, YEAR_END_CLOSE_VERSION);

    // 2. FY2027: EUR valued foreign revenue -> YearEndClose v2.
    open_year(&mut h, 2027);
    post_valued_eur(
        &mut h,
        2027,
        Side::Credit,
        1_000,
        1_100,
        Vec::new(),
        b"fy2027-eur",
    );
    let close_2027 = close_year(&mut h, 2027, b"close-2027-v2");
    assert_eq!(close_2027.basis().version, YEAR_END_CLOSE_CARRYING_VERSION);

    // 3. FY2028: Fund-preserving nominal activity -> YearEndClose v3.
    open_year(&mut h, 2028);
    let fund_f1 = year_end_close_add_fund(&mut h, "F1");
    let fund_f2 = year_end_close_add_fund(&mut h, "F2");
    let mut f1_legs = h.rent_legs(4_000);
    for leg in &mut f1_legs {
        leg.dimension_set.push((7, fund_f1));
    }
    h.post(h.request(dated_proposal(&h, 2028, f1_legs, b"fy2028-f1"), &["post"]))
        .unwrap();
    let mut f2_legs = h.rent_legs(2_500);
    for leg in &mut f2_legs {
        leg.dimension_set.push((7, fund_f2));
    }
    h.post(h.request(dated_proposal(&h, 2028, f2_legs, b"fy2028-f2"), &["post"]))
        .unwrap();
    let close_2028 = close_year(&mut h, 2028, b"close-2028-v3");
    assert_eq!(close_2028.basis().version, YEAR_END_CLOSE_FUND_VERSION);

    // 4. FY2029: Mixed party + fund + cost_center + EUR revenue + realized FX
    //    loss on customer party + vendor expense on a party-REQUIRED account -> v4.
    open_year(&mut h, 2029);
    let ctx = h.ctx();
    let desc = h.statement("Add cost center CC10", 203);
    let cc_val = h
        .runtime
        .block_on(create_dimension_value(
            &mut h.db,
            &ctx,
            &h.book,
            &DimensionValueSpec {
                dimension: "cost_center".into(),
                code: "CC10".into(),
                name: "Operations".into(),
                parent: None,
                valid_from: None,
                valid_to: None,
            },
            PRINCIPAL,
            b"cc-10",
            desc,
            &cap_all,
        ))
        .unwrap()
        .unwrap()
        .value
        .vid;
    for (code, kind, label) in [
        ("CUST-1", PartyKind::Customer, "Customer One"),
        ("VEND-A", PartyKind::Vendor, "Vendor Alpha"),
        ("VEND-B", PartyKind::Vendor, "Vendor Beta"),
    ] {
        let ctx = h.ctx();
        let spec = PartySpec {
            code: code.into(),
            kind,
            name: h.statement(label, 204),
            identifiers: Vec::new(),
            external_ids: Vec::new(),
        };
        let desc = h.statement(&format!("Create party {code}"), 205);
        h.runtime
            .block_on(create_party(
                &mut h.db,
                &ctx,
                &h.book,
                &spec,
                PRINCIPAL,
                DateDay::from_ymd(2029, 1, 1).unwrap(),
                format!("party-{code}").as_bytes(),
                desc,
                &cap_all,
            ))
            .unwrap()
            .unwrap();
    }
    let cust_1 = party_value_vid(h.book.book_id, "CUST-1");
    let vend_a = party_value_vid(h.book.book_id, "VEND-A");
    let vend_b = party_value_vid(h.book.book_id, "VEND-B");

    // Require `party` on rent expense account `h.rent`: ordinary untagged posts
    // must be refused (FA-REF-005), while YearEndClose v4's closing leg (no party)
    // must still commit cleanly.
    let ctx = h.ctx();
    let desc = h.statement("Require party on rent expense", 206);
    h.runtime
        .block_on(record_dimension_requirement(
            &mut h.db,
            &ctx,
            &h.book,
            &DimensionRequirementSpec {
                dimension: PARTY_DIMENSION_CODE.into(),
                account: h.rent,
                required: true,
            },
            PRINCIPAL,
            b"require-party-rent",
            desc,
            &cap_all,
        ))
        .unwrap()
        .unwrap();
    let untagged_err = h
        .post(h.request(
            dated_proposal(&h, 2029, h.rent_legs(1_000), b"fy2029-untagged-rent"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!(
        untagged_err.code,
        fa_journal::refusal::code::DIMENSION_MISSING
    );

    // Post EUR revenue with cost_center + fund + customer party.
    post_valued_eur(
        &mut h,
        2029,
        Side::Credit,
        2_000,
        2_200,
        vec![(2, cc_val), (7, fund_f1), (PARTY_DIMENSION, cust_1)],
        b"fy2029-eur-sale",
    );
    // Realized FX loss tagged with customer party (as `fa receipt` writes).
    let mut fx_loss_legs = vec![
        LegPayload::simple(Side::Debit, fx_loss, Amount::new(h.usd, 150)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 150)),
    ];
    fx_loss_legs[0].dimension_set = vec![(7, fund_f1), (PARTY_DIMENSION, cust_1)];
    h.post(h.request(
        dated_proposal(&h, 2029, fx_loss_legs, b"fy2029-fx-loss"),
        &["post"],
    ))
    .unwrap();
    // Two vendor expenses on party-required `h.rent` under fund_f2 and cost center.
    let mut v_a_legs = h.rent_legs(3_000);
    v_a_legs[0].dimension_set = vec![(2, cc_val), (7, fund_f2), (PARTY_DIMENSION, vend_a)];
    h.post(h.request(
        dated_proposal(&h, 2029, v_a_legs, b"fy2029-vend-a"),
        &["post"],
    ))
    .unwrap();
    let mut v_b_legs = h.rent_legs(4_500);
    v_b_legs[0].dimension_set = vec![(2, cc_val), (7, fund_f2), (PARTY_DIMENSION, vend_b)];
    h.post(h.request(
        dated_proposal(&h, 2029, v_b_legs, b"fy2029-vend-b"),
        &["post"],
    ))
    .unwrap();

    // Helpful dimension refusal control: submitting a forged v3 closing basis
    // against FY2029 (which holds 4 party-tagged nominal entries) must refuse
    // naming the first entry, account code, dimension `party` and value, and
    // the count of other offending entries.
    let v4_prepared = prepare_year_end_close(
        &h.db,
        &h.ctx(),
        &h.book,
        &cap_all,
        &YearEndCloseRequest {
            fiscal_year: 2029,
            closing_period: "FY2029-CLOSE".into(),
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(v4_prepared.basis().version, YEAR_END_CLOSE_PARTY_VERSION);
    let mut forced_v3_proposal = {
        let mut template = h.proposal(Vec::new(), b"forged-v3-on-2029", EntryClass::CLOSING);
        template.effective_date = v4_prepared.closing_date();
        template.effective_period = Some(PeriodRef {
            calendar: h.book.calendar.id.clone(),
            code: "FY2029-CLOSE".into(),
        });
        v4_prepared.proposal(template).unwrap()
    };
    let mut v3_basis = v4_prepared.basis().clone();
    v3_basis.version = YEAR_END_CLOSE_FUND_VERSION;
    forced_v3_proposal.extensions = vec![(
        YEAR_END_CLOSE_EXTENSION,
        v3_basis.canonical_bytes().unwrap(),
    )];
    let dim_refusal = h
        .post_plan(h.request(forced_v3_proposal, &["read", "post", "close"]))
        .unwrap_err();
    assert!(
        dim_refusal.message.contains("4025")
            && dim_refusal.message.contains("party")
            && dim_refusal.message.contains("CUST-1")
            && dim_refusal.message.contains("3 other offending entry"),
        "expected helpful dimension refusal naming entry, account 4025, party=CUST-1 and 3 other entries, got: {}",
        dim_refusal.message
    );

    // Commit FY2029 v4 close (succeeds even though `h.rent` requires `party`!).
    let close_2029 = close_year(&mut h, 2029, b"close-2029-v4");
    assert_eq!(close_2029.basis().version, YEAR_END_CLOSE_PARTY_VERSION);
    assert!(
        close_2029
            .legs()
            .iter()
            .all(|leg| !leg.dimension_set.iter().any(|(d, _)| *d == PARTY_DIMENSION)),
        "v4 closing legs must carry no party dimension"
    );

    // Every prior version (v1 in 2026, v2 in 2027, v3 in 2028) and v4 in 2029
    // verify cleanly side by side at the final head.
    for year in [2026, 2027, 2028, 2029] {
        let verified = verify_year_end_close(&h.db, &h.ctx(), &h.book, &cap_all, year, None)
            .unwrap()
            .unwrap();
        assert!(
            verified.is_green() && !verified.needs_reclose,
            "FY{year} must remain green after all four versions are recorded: {verified:?}"
        );
    }
    let fx_verified =
        fa_journal::fx::verify_fx_conversions(&h.db, &h.ctx(), &h.book, h.db.frontier().unwrap())
            .unwrap();
    assert!(
        fx_verified.drift.is_empty(),
        "FX verification across v1..=v4 closes must have zero drift: {:?}",
        fx_verified.drift
    );

    // Differential check against independent `fa-reference::closing` oracle on FY2029.
    let oracle_accounts = BTreeMap::from([
        (
            "3000".into(),
            OracleClosingAccount {
                code: "3000".into(),
                is_flow: false,
                is_equity: true,
                is_leaf: true,
                promoted: false,
                active_at_year_end: true,
            },
        ),
        (
            "3025".into(),
            OracleClosingAccount {
                code: "3025".into(),
                is_flow: false,
                is_equity: true,
                is_leaf: true,
                promoted: false,
                active_at_year_end: true,
            },
        ),
        (
            "4025".into(),
            OracleClosingAccount {
                code: "4025".into(),
                is_flow: true,
                is_equity: false,
                is_leaf: true,
                promoted: false,
                active_at_year_end: true,
            },
        ),
        (
            "6000".into(),
            OracleClosingAccount {
                code: "6000".into(),
                is_flow: true,
                is_equity: false,
                is_leaf: true,
                promoted: false,
                active_at_year_end: true,
            },
        ),
        (
            "7100".into(),
            OracleClosingAccount {
                code: "7100".into(),
                is_flow: true,
                is_equity: false,
                is_leaf: true,
                promoted: false,
                active_at_year_end: true,
            },
        ),
    ]);
    let oracle_in = OracleClosingInput {
        version: None,
        base_unit: "USD".into(),
        entities: Vec::new(),
        routes: BTreeMap::from([
            ("4025".into(), "3025".into()),
            ("6000".into(), "3000".into()),
            ("7100".into(), "3000".into()),
        ]),
        has_foreign_route: false,
        accounts: oracle_accounts,
        legs: vec![
            OracleClosingLeg {
                account: "4025".into(),
                unit: "EUR".into(),
                is_currency: true,
                is_debit: false,
                native: Int::from_u128(2_000),
                base: Some(Int::from_u128(2_200)),
                entity: None,
                fund: Some("F1".into()),
                party: Some("CUST-1".into()),
                analytic_dimensions: vec![("cost_center".into(), "CC10".into())],
                other_dimensions: vec![],
            },
            OracleClosingLeg {
                account: "7100".into(),
                unit: "USD".into(),
                is_currency: true,
                is_debit: true,
                native: Int::from_u128(150),
                base: Some(Int::from_u128(150)),
                entity: None,
                fund: Some("F1".into()),
                party: Some("CUST-1".into()),
                analytic_dimensions: vec![],
                other_dimensions: vec![],
            },
            OracleClosingLeg {
                account: "6000".into(),
                unit: "USD".into(),
                is_currency: true,
                is_debit: true,
                native: Int::from_u128(3_000),
                base: Some(Int::from_u128(3_000)),
                entity: None,
                fund: Some("F2".into()),
                party: Some("VEND-A".into()),
                analytic_dimensions: vec![("cost_center".into(), "CC10".into())],
                other_dimensions: vec![],
            },
            OracleClosingLeg {
                account: "6000".into(),
                unit: "USD".into(),
                is_currency: true,
                is_debit: true,
                native: Int::from_u128(4_500),
                base: Some(Int::from_u128(4_500)),
                entity: None,
                fund: Some("F2".into()),
                party: Some("VEND-B".into()),
                analytic_dimensions: vec![("cost_center".into(), "CC10".into())],
                other_dimensions: vec![],
            },
        ],
        unvalued: vec![],
    };
    let oracle = compute_year_end_close(&oracle_in).unwrap();
    assert_eq!(oracle.version, OracleClosingVersion::V4PartyClosing);
    assert_eq!(close_2029.legs().len(), oracle.legs.len());
    // Compare multisets of (account_code, unit_code, is_debit, native, base, fund_code)
    // because kernel orders cells by account VId while oracle orders by account code.
    let acct_code = |vid: VId| -> &'static str {
        if vid == equity {
            "3000"
        } else if vid == eq_fx {
            "3025"
        } else if vid == rev_fx {
            "4025"
        } else if vid == h.rent {
            "6000"
        } else if vid == fx_loss {
            "7100"
        } else {
            panic!("unexpected account vid {vid:?}")
        }
    };
    let fund_code = |dims: &[(u32, VId)]| -> Option<String> {
        dims.iter().find_map(|(d, v)| {
            (*d == 7).then(|| {
                if *v == fund_f1 {
                    "F1".to_string()
                } else if *v == fund_f2 {
                    "F2".to_string()
                } else {
                    panic!("unexpected fund vid {v:?}")
                }
            })
        })
    };
    let mut kernel_legs: Vec<_> = close_2029
        .legs()
        .iter()
        .map(|l| {
            (
                acct_code(l.account_ref).to_string(),
                if l.amount.unit == eur { "EUR" } else { "USD" }.to_string(),
                l.side == Side::Debit,
                l.amount.mantissa,
                l.base_amount.map(|b| b.mantissa),
                fund_code(&l.dimension_set),
            )
        })
        .collect();
    kernel_legs.sort();
    let mut oracle_legs: Vec<_> = oracle
        .legs
        .iter()
        .map(|l| {
            (
                l.account.clone(),
                l.unit.clone(),
                l.is_debit,
                l.native.to_i128().unwrap(),
                l.base.as_ref().map(|b| b.to_i128().unwrap()),
                l.fund.clone(),
            )
        })
        .collect();
    oracle_legs.sort();
    assert_eq!(kernel_legs, oracle_legs);
    assert_eq!(oracle.functional_debits, Int::from_u128(9_850));
    assert_eq!(oracle.functional_credits, Int::from_u128(9_850));
}

/// `fa-r8zg.32`: closing version 5. Shares on an expense account are no money:
/// the close names them and moves nothing. A euro sale without a rate keeps the
/// year open until the same year takes it back, and again once the reversal is
/// itself reversed. Kernel and `fa-reference` agree at every step.
#[test]
fn a_year_closes_its_money_and_names_shares_and_a_euro_sale_it_took_back() {
    use std::collections::BTreeMap;

    use fa_journal::closing::{YearEndCloseRequest, prepare_year_end_close};
    use fa_journal::refusal::code;
    use fa_model::closing::{YEAR_END_CLOSE_MONEY_VERSION, YEAR_END_CLOSE_PARTY_VERSION};
    use fa_model::entry::YEAR_END_CLOSE_EXTENSION;
    use fa_model::{AccountType, EntryClass, LegPayload, account_vid};
    use fa_policy::Capability;
    use fa_reference::Int;
    use fa_reference::closing::{
        OracleClosingAccount, OracleClosingInput, OracleClosingLeg, OracleClosingUnvalued,
        OracleClosingVersion, compute_year_end_close,
    };

    let (mut h, equity) = year_end_close_fixture();
    let eur = h.book.units.lookup("EUR").unwrap();
    let share = h.book.units.lookup("SHARE").unwrap();
    let account = |code: &str, name: &str, kind: AccountType, normal_balance: u8| AccountSpec {
        code: code.into(),
        name: name.into(),
        account_type: kind.0,
        normal_balance,
        is_leaf: true,
        unit_policy: UnitPolicy::AnyUnit,
        parent_code: None,
        limit: None,
    };
    let ctx = h.ctx();
    let description = h.statement("Install accounts open to any unit", 211);
    h.runtime
        .block_on(install_chart(
            &mut h.db,
            &ctx,
            &h.book,
            &[
                account("1225", "Held abroad", AccountType::ASSET, 0),
                account("4025", "Sales abroad", AccountType::REVENUE, 1),
                account("6100", "Share awards", AccountType::EXPENSE, 0),
            ],
            PRINCIPAL,
            DateDay::from_ymd(2026, 1, 1).unwrap(),
            b"any-unit-chart",
            description,
            &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        ))
        .unwrap()
        .unwrap();
    let vid = |code: &str| account_vid(h.book.book_id, code);
    let (held, sales, awards) = (vid("1225"), vid("4025"), vid("6100"));
    let cap = Capability::embedded(PRINCIPAL, &["read", "post", "close"]).unwrap();
    let prepare = |h: &Harness| {
        let request = YearEndCloseRequest {
            fiscal_year: 2026,
            closing_period: "FY2026-CLOSE".into(),
        };
        prepare_year_end_close(&h.db, &h.ctx(), &h.book, &cap, &request).unwrap()
    };
    let refused = |h: &Harness, named: VId| {
        let refusal = prepare(h).unwrap_err();
        assert_eq!(refusal.code, code::FOREIGN_UNVALUED, "{refusal}");
        let what = format!("entry {:032x} leg 1 is in EUR", named.0);
        assert!(
            refusal.message.contains(&what) && refusal.message.contains("FY2026 cannot be closed"),
            "{refusal}"
        );
    };

    // The same year for the oracle: entries by number instead of by identity.
    let oracle_leg = |code: &str, unit: &str, is_debit: bool, native: u128| OracleClosingLeg {
        account: code.into(),
        unit: unit.into(),
        is_currency: unit != "SHARE",
        is_debit,
        native: Int::from_u128(native),
        base: None,
        entity: None,
        fund: None,
        party: None,
        analytic_dimensions: vec![],
        other_dimensions: vec![],
    };
    let oracle_account = |code: &str, is_flow: bool, is_equity: bool| {
        let row = OracleClosingAccount {
            code: code.into(),
            is_flow,
            is_equity,
            is_leaf: true,
            promoted: false,
            active_at_year_end: true,
        };
        (code.to_string(), row)
    };
    let oracle_sale = |entry: u64, reverses: Option<u64>| {
        let turned = entry.is_multiple_of(2);
        OracleClosingUnvalued {
            entry,
            reverses,
            legs: vec![
                oracle_leg("1225", "EUR", !turned, 3_000),
                oracle_leg("4025", "EUR", turned, 3_000),
            ],
        }
    };
    let mut year = OracleClosingInput {
        version: None,
        base_unit: "USD".into(),
        entities: vec![],
        routes: BTreeMap::from([
            ("4000".into(), "3000".into()),
            ("6000".into(), "3000".into()),
        ]),
        has_foreign_route: false,
        accounts: BTreeMap::from([
            oracle_account("1200", false, false),
            oracle_account("1225", false, false),
            oracle_account("3000", false, true),
            oracle_account("4000", true, false),
            oracle_account("4025", true, false),
            oracle_account("6100", true, false),
        ]),
        legs: vec![
            oracle_leg("1200", "USD", true, 50_000),
            oracle_leg("4000", "USD", false, 50_000),
            oracle_leg("6100", "SHARE", true, 7),
            oracle_leg("1225", "SHARE", false, 7),
        ],
        unvalued: vec![oracle_sale(1, None)],
    };

    h.post(h.request(h.invoice(50_000, b"dollar-sale"), &["post"]))
        .unwrap();
    let shares = vec![
        LegPayload::simple(Side::Debit, awards, Amount::new(share, 7)),
        LegPayload::simple(Side::Credit, held, Amount::new(share, 7)),
    ];
    h.post(h.request(
        h.proposal(shares, b"share-award", EntryClass::ORIGINAL),
        &["post"],
    ))
    .unwrap();
    let euros = vec![
        LegPayload::simple(Side::Debit, held, Amount::new(eur, 3_000)),
        LegPayload::simple(Side::Credit, sales, Amount::new(eur, 3_000)),
    ];
    let sale = h.request(
        h.proposal(euros, b"euro-sale", EntryClass::ORIGINAL),
        &["post"],
    );
    let ctx = h.ctx();
    let sale = h
        .runtime
        .block_on(foreign_money::post_unvalued(&mut h.db, &ctx, &h.book, sale))
        .entry_ref();
    refused(&h, sale.vid);
    assert!(compute_year_end_close(&year).is_err());

    let back = h
        .post(h.request(h.reversal_of_entry(sale, b"euro-sale-back"), &["post"]))
        .unwrap()
        .entry_ref();
    year.unvalued.push(oracle_sale(2, Some(1)));
    let prepared = prepare(&h).unwrap();
    let oracle = compute_year_end_close(&year).unwrap();
    assert_eq!(prepared.basis().version, YEAR_END_CLOSE_MONEY_VERSION);
    assert_eq!(oracle.version, OracleClosingVersion::V5MoneyOnly);
    assert_eq!(
        prepared.excluded_quantity_units(),
        &BTreeMap::from([("SHARE".to_string(), 1)])
    );
    assert_eq!(
        prepared.excluded_quantity_units(),
        &oracle.excluded_quantity_units
    );
    // Neither the shares nor the euros need a closing destination.
    let closed_accounts: Vec<_> = prepared.residuals().iter().map(|row| row.account).collect();
    assert_eq!(closed_accounts, [h.revenue]);
    let mut kernel_legs: Vec<_> = prepared
        .legs()
        .iter()
        .map(|leg| {
            let code = if leg.account_ref == equity {
                "3000"
            } else if leg.account_ref == h.revenue {
                "4000"
            } else {
                panic!("unexpected account {:?}", leg.account_ref)
            };
            assert_eq!(leg.amount.unit, h.usd);
            assert_eq!(leg.base_amount, Some(leg.amount));
            (
                code.to_string(),
                leg.side == Side::Debit,
                leg.amount.mantissa,
            )
        })
        .collect();
    kernel_legs.sort();
    let mut oracle_legs: Vec<_> = oracle
        .legs
        .iter()
        .map(|leg| {
            assert_eq!(leg.base.as_ref(), Some(&leg.native));
            (
                leg.account.clone(),
                leg.is_debit,
                leg.native.to_i128().unwrap(),
            )
        })
        .collect();
    oracle_legs.sort();
    assert_eq!(kernel_legs, oracle_legs);

    // Version 4 never closed over either of them.
    let proposal = year_end_close_proposal(&h, &prepared, b"money-close");
    let mut older = prepared.basis().clone();
    older.version = YEAR_END_CLOSE_PARTY_VERSION;
    let mut older_proposal = proposal.clone();
    older_proposal.extensions = vec![(YEAR_END_CLOSE_EXTENSION, older.canonical_bytes().unwrap())];
    let head = h.db.frontier().unwrap();
    h.post_plan(h.request(older_proposal, &["read", "post", "close"]))
        .unwrap_err();
    assert_eq!(h.db.frontier().unwrap(), head);

    let closed = h
        .post(h.request(proposal, &["read", "post", "close"]))
        .unwrap()
        .recorded_at();
    assert_eq!(year_end_close_net(&h, h.revenue, closed), 0);
    let verified = year_end_close_verify(&h, None);
    assert!(
        verified.is_green() && !verified.needs_reclose,
        "{verified:?}"
    );
    assert_eq!(
        verified.excluded_quantity_units,
        BTreeMap::from([("SHARE".to_string(), 1)])
    );

    // Whoever takes the reversal back brings the euros back into the year. The
    // close that was recorded before stays what it was.
    let again = h
        .post(h.request(h.reversal_of_entry(back, b"euro-sale-again"), &["post"]))
        .unwrap()
        .entry_ref();
    year.unvalued.push(oracle_sale(3, Some(2)));
    refused(&h, again.vid);
    assert!(compute_year_end_close(&year).is_err());
    assert!(year_end_close_verify(&h, Some(closed)).is_green());
}
