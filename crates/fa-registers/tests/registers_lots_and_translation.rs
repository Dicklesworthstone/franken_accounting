//! Registers lot-method differential, functional fold, and FX current-rate/temporal translation tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "registers/harness.rs"]
mod harness;
use harness::*;

#[test]
fn lots_fifo_lifo_wac_specific_id_reversal_and_reference_differential() {
    use fa_model::{AccountType, EntryRef};
    use fa_money::{
        AccountingRegime, ConversionError, LotError, LotLaw, RoundingLaw, convert_with_law,
    };
    use fa_reference::lots::{RefLot, RefRounding, convert_oracle, relieve_lots_oracle};
    use fa_registers::{LotDisposalRequest, lots, verify_open_items};

    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let share = h.book.units.lookup("SHARE").unwrap();
    let mar_10 = DateDay::from_ymd(2026, 3, 10).unwrap();
    let mar_12 = DateDay::from_ymd(2026, 3, 12).unwrap();
    let mar_15 = DateDay::from_ymd(2026, 3, 15).unwrap();
    let mar_20 = DateDay::from_ymd(2026, 3, 20).unwrap();

    // Install AnyUnit inventory account 1400, share clearing 1499, and COGS 5000.
    let lot_accounts = [
        AccountSpec {
            code: "1400".into(),
            name: "InventoryLots".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyUnit,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "1499".into(),
            name: "InventoryQuantityClearing".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(share),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "5000".into(),
            name: "CostOfGoodsSold".into(),
            account_type: AccountType::EXPENSE.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let desc = Erasable::seal(
            &"install-lot-accounts".to_string(),
            None,
            &book.seal_key,
            [31; 32],
            [32; 24],
        );
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &lot_accounts,
                    PRINCIPAL,
                    mar_10,
                    b"install-lot-accounts",
                    desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("kernel")
            .expect("installed");
    }

    let inv = account_vid(h.book.book_id, "1400");
    let qty_clear = account_vid(h.book.book_id, "1499");
    let cogs = account_vid(h.book.book_id, "5000");
    let cash = h.cash;

    // Acquire Lot 1 on 2026-03-10: buy 10 SHARE (scale 4 -> 100_000) @ 100 USD (scale 2 -> 100_000 cents = $1,000.00).
    let lot1_legs = vec![
        LegPayload::simple(Side::Debit, inv, Amount::new(share, 100_000)),
        LegPayload::simple(Side::Credit, qty_clear, Amount::new(share, 100_000)),
        LegPayload::simple(Side::Debit, inv, Amount::new(usd, 100_000)),
        LegPayload::simple(Side::Credit, cash, Amount::new(usd, 100_000)),
    ];
    let mut prop1 = h.proposal(lot1_legs, b"buy-lot-1", EntryClass::ORIGINAL);
    prop1.effective_date = mar_10;
    let lot1_vid = {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: prop1,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        match h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap()
        {
            Posted::Committed { entry_ref, .. } => entry_ref.vid,
            other => panic!("unexpected: {other:?}"),
        }
    };

    // Acquire Lot 2 on 2026-03-12: buy 10 SHARE (100_000) @ 120 USD (120_000 cents = $1,200.00).
    let lot2_legs = vec![
        LegPayload::simple(Side::Debit, inv, Amount::new(share, 100_000)),
        LegPayload::simple(Side::Credit, qty_clear, Amount::new(share, 100_000)),
        LegPayload::simple(Side::Debit, inv, Amount::new(usd, 120_000)),
        LegPayload::simple(Side::Credit, cash, Amount::new(usd, 120_000)),
    ];
    let mut prop2 = h.proposal(lot2_legs, b"buy-lot-2", EntryClass::ORIGINAL);
    prop2.effective_date = mar_12;
    let lot2_vid = {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: prop2,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        match h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap()
        {
            Posted::Committed { entry_ref, .. } => entry_ref.vid,
            other => panic!("unexpected: {other:?}"),
        }
    };

    let report = lots(&h.db, &h.book, inv, None, None).expect("lots report");
    assert_eq!(report.lots.len(), 2);
    assert_eq!(report.lots[0].entry, lot1_vid);
    assert_eq!(report.lots[0].open_quantity.mantissa, 100_000);
    assert_eq!(report.lots[0].open_cost.mantissa, 100_000);
    assert_eq!(report.lots[1].entry, lot2_vid);
    assert_eq!(report.lots[1].open_quantity.mantissa, 100_000);
    assert_eq!(report.lots[1].open_cost.mantissa, 120_000);

    let ref_lots: Vec<RefLot> = report
        .lots
        .iter()
        .map(|l| RefLot {
            entry_id: l.entry.0,
            ordinal: l.qty_ordinal,
            effective_day: l.effective_date.0,
            recorded_seq: l.recorded_at.0,
            quantity_unit: l.open_quantity.unit.0,
            open_quantity: l.open_quantity.mantissa,
            cost_unit: l.open_cost.unit.0,
            open_cost: l.open_cost.mantissa,
        })
        .collect();

    // Plan sell 15 SHARE (150_000) under FIFO, LIFO, WeightedAverage, SpecificId and verify against fa-reference!
    for (law, law_str, targets, expected_cost) in [
        (LotLaw::Fifo, "FIFO", vec![], 160_000i128),
        (LotLaw::Lifo, "LIFO", vec![], 170_000i128),
        (
            LotLaw::WeightedAverage,
            "WeightedAverage",
            vec![],
            165_000i128,
        ),
        (
            LotLaw::SpecificId,
            "SpecificId",
            vec![(lot2_vid, 0), (lot1_vid, 0)],
            170_000i128,
        ),
    ] {
        let plan = report
            .plan_disposal(&LotDisposalRequest {
                quantity: Amount::new(share, 150_000),
                dimensions: Vec::new(),
                law,
                regime: AccountingRegime::UsGaap,
                rounding_law: RoundingLaw::HalfEven,
                targets: targets.clone(),
            })
            .expect("plan disposal");
        assert_eq!(plan.total_cost.mantissa, expected_cost, "law {law:?}");

        let ref_targets: Vec<(u128, u16)> = targets.iter().map(|(v, o)| (v.0, *o)).collect();
        let oracle_out = relieve_lots_oracle(
            &ref_lots,
            share.0,
            150_000,
            law_str,
            Some("US-GAAP"),
            RefRounding::HalfEven,
            &ref_targets,
        )
        .expect("oracle disposal");
        assert_eq!(oracle_out.total_cost, plan.total_cost.mantissa);
        assert_eq!(oracle_out.slices.len(), plan.slices.len());
        for (s_engine, s_oracle) in plan.slices.iter().zip(oracle_out.slices.iter()) {
            assert_eq!(s_engine.entry.0, s_oracle.entry_id);
            assert_eq!(s_engine.qty_ordinal, s_oracle.ordinal);
            assert_eq!(
                s_engine.quantity_relieved.mantissa,
                s_oracle.quantity_relieved
            );
            assert_eq!(s_engine.cost_relieved.mantissa, s_oracle.cost_relieved);
            assert_eq!(
                s_engine.open_quantity_after.mantissa,
                s_oracle.open_quantity_after
            );
            assert_eq!(s_engine.open_cost_after.mantissa, s_oracle.open_cost_after);
        }
    }

    // Planted negatives:
    // 1. LIFO under IFRS refused citing IAS 2.25 (both engine and oracle).
    let ifrs_err = report
        .plan_disposal(&LotDisposalRequest {
            quantity: Amount::new(share, 50_000),
            dimensions: Vec::new(),
            law: LotLaw::Lifo,
            regime: AccountingRegime::Ifrs,
            rounding_law: RoundingLaw::HalfEven,
            targets: vec![],
        })
        .expect_err("LIFO refused under IFRS");
    assert!(matches!(
        ifrs_err,
        LotError::RegimeRefused {
            law: LotLaw::Lifo,
            regime: AccountingRegime::Ifrs,
            ref citation,
        } if citation.contains("IAS 2.25")
    ));
    assert!(
        relieve_lots_oracle(
            &ref_lots,
            share.0,
            50_000,
            "LIFO",
            Some("IFRS"),
            RefRounding::HalfEven,
            &[]
        )
        .unwrap_err()
        .contains("IAS 2.25")
    );

    // 2. Over-relief refused (both engine and oracle).
    let over_err = report
        .plan_disposal(&LotDisposalRequest {
            quantity: Amount::new(share, 250_000),
            dimensions: Vec::new(),
            law: LotLaw::Fifo,
            regime: AccountingRegime::UsGaap,
            rounding_law: RoundingLaw::HalfEven,
            targets: vec![],
        })
        .expect_err("over-relief refused");
    assert!(matches!(over_err, LotError::OverRelief { .. }));
    assert!(
        relieve_lots_oracle(
            &ref_lots,
            share.0,
            250_000,
            "FIFO",
            None,
            RefRounding::HalfEven,
            &[]
        )
        .is_err()
    );

    // 3. Implicit unit conversion refused, explicit conversion matches oracle.
    let mut conv_reg = h.book.units.clone();
    let hour = conv_reg.lookup("HOUR").unwrap();
    let day = conv_reg
        .register(fa_money::Unit {
            code: "DAY".into(),
            scale: 4,
            version: 0,
            kind: fa_money::UnitKind::Time,
            rounding_default: RoundingLaw::HalfEven,
        })
        .unwrap();
    let conv_laws = fa_registry::ConversionLaws::embedded().unwrap();
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = fa_money::ArithmeticBudget::new(
        &cx,
        fa_money::BudgetLimits::uniform(1_000_000_000, 0),
        8192,
    );
    let imp_err = convert_with_law(
        Amount::new(hour, 2000),
        day,
        None,
        &conv_laws,
        &conv_reg,
        &mut budget,
    )
    .expect_err("implicit conversion refused");
    assert!(matches!(
        imp_err,
        ConversionError::ImplicitConversionRefused {
            ref matching_laws,
            ..
        } if matching_laws.iter().any(|s| s == "HoursToDays8h")
    ));
    let conv = convert_with_law(
        Amount::new(hour, 2000),
        day,
        Some("HoursToDays8h"),
        &conv_laws,
        &conv_reg,
        &mut budget,
    )
    .expect("explicit conversion");
    let oracle_conv = convert_oracle(
        2000,
        "HOUR",
        2,
        "DAY",
        4,
        Some("HoursToDays8h"),
        RefRounding::HalfEven,
    )
    .expect("oracle conversion");
    assert_eq!(conv.mantissa, oracle_conv);
    assert_eq!(conv.mantissa, 25_000);

    // Commit the FIFO disposal of 15 SHARE on 2026-03-15 using the plan's quantity and cost settlements!
    let fifo_plan = report
        .plan_disposal(&LotDisposalRequest {
            quantity: Amount::new(share, 150_000),
            dimensions: Vec::new(),
            law: LotLaw::Fifo,
            regime: AccountingRegime::UsGaap,
            rounding_law: RoundingLaw::HalfEven,
            targets: vec![],
        })
        .unwrap();
    let mut disp_qty_leg = LegPayload::simple(Side::Credit, inv, fifo_plan.total_quantity);
    disp_qty_leg.settles = fifo_plan.quantity_settlements();
    let mut disp_cost_leg = LegPayload::simple(Side::Credit, inv, fifo_plan.total_cost);
    disp_cost_leg.settles = fifo_plan.cost_settlements();
    let disp_legs = vec![
        LegPayload::simple(Side::Debit, qty_clear, fifo_plan.total_quantity),
        disp_qty_leg,
        LegPayload::simple(Side::Debit, cogs, fifo_plan.total_cost),
        disp_cost_leg,
    ];
    let mut disp_prop = h.proposal(disp_legs, b"sell-15-fifo", EntryClass::ORIGINAL);
    disp_prop.effective_date = mar_15;
    let (disp_vid, disp_digest) = {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: disp_prop,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        match h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap()
        {
            Posted::Committed { entry_ref, .. } => (entry_ref.vid, entry_ref.entry_digest),
            other => panic!("unexpected: {other:?}"),
        }
    };

    // Verify open-item mirrors and check post-disposal lot report:
    // Lot 1 is fully relieved (open 0 SHARE, 0 USD), Lot 2 has 5 SHARE (50_000) and $600 (60_000) open!
    assert!(verify_open_items(&h.db, &h.book, None).unwrap().is_green());
    let after_disp = lots(&h.db, &h.book, inv, None, None).unwrap();
    assert_eq!(after_disp.lots[0].open_quantity.mantissa, 0);
    assert_eq!(after_disp.lots[0].open_cost.mantissa, 0);
    assert_eq!(after_disp.lots[0].relieves.len(), 1);
    assert!(after_disp.lots[0].relieves[0].live);
    assert_eq!(after_disp.lots[0].relieves[0].quantity.mantissa, 100_000);
    assert_eq!(after_disp.lots[0].relieves[0].cost.mantissa, 100_000);
    assert_eq!(after_disp.lots[1].open_quantity.mantissa, 50_000);
    assert_eq!(after_disp.lots[1].open_cost.mantissa, 60_000);
    assert_eq!(after_disp.lots[1].relieves.len(), 1);
    assert!(after_disp.lots[1].relieves[0].live);
    assert_eq!(after_disp.lots[1].relieves[0].quantity.mantissa, 50_000);
    assert_eq!(after_disp.lots[1].relieves[0].cost.mantissa, 60_000);

    // Reverse the disposal entry on 2026-03-20: UNSETTLES restores both Lot 1 and Lot 2!
    let rev_legs = vec![
        LegPayload::simple(Side::Credit, qty_clear, fifo_plan.total_quantity),
        LegPayload::simple(Side::Debit, inv, fifo_plan.total_quantity),
        LegPayload::simple(Side::Credit, cogs, fifo_plan.total_cost),
        LegPayload::simple(Side::Debit, inv, fifo_plan.total_cost),
    ];
    let mut rev_prop = h.proposal(rev_legs, b"rev-sell-15-fifo", EntryClass::REVERSAL);
    rev_prop.effective_date = mar_20;
    rev_prop.supersession = vec![Supersession {
        kind: SupersessionKind::Reverses,
        target: EntryRef {
            vid: disp_vid,
            entry_digest: disp_digest,
        },
        reason_code: 1,
    }];
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: rev_prop,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        h.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap();
    }

    assert!(verify_open_items(&h.db, &h.book, None).unwrap().is_green());
    let after_rev = lots(&h.db, &h.book, inv, None, None).unwrap();
    assert_eq!(after_rev.lots[0].open_quantity.mantissa, 100_000);
    assert_eq!(after_rev.lots[0].open_cost.mantissa, 100_000);
    assert!(!after_rev.lots[0].relieves[0].live);
    assert_eq!(after_rev.lots[1].open_quantity.mantissa, 100_000);
    assert_eq!(after_rev.lots[1].open_cost.mantissa, 120_000);
    assert!(!after_rev.lots[1].relieves[0].live);
}

#[test]
fn functional_fold_uses_the_book_spec_at_its_selected_prefix() {
    use fa_journal::rows::book_root;
    use fa_registers::fold_period_functional;

    let mut h = harness();
    h.post_rent(12_345, b"functional-before-book-damage");
    let selected = h.db.frontier().unwrap();
    let original = fold_period_functional(&h.db, &h.book, &h.march, Some(selected)).unwrap();
    assert_eq!(original.base_unit, h.usd);
    assert_eq!(original.total_debits().unwrap(), 12_345);
    assert_eq!(original.total_credits().unwrap(), 12_345);

    // A later damaged root would reinterpret the earlier USD postings as
    // unvalued foreign legs if the fold used HEAD's BookSpec. The selected
    // historical book still has its original USD functional unit.
    let mut damaged = fa_journal::genesis::read_book_spec(&h.db).unwrap().unwrap();
    damaged.base_unit = h.book.units.lookup("EUR").unwrap();
    let mut write = WriteBatch::new(relation::IN_PERIOD);
    write.set_vertex_property(
        book_root(),
        property::FA_PAYLOAD,
        Some(scalar_bytes(damaged.canonical_bytes().unwrap())),
    );
    h.write_derived(write);
    let after_damage = h.db.frontier().unwrap();
    let refused = fold_period_functional(&h.db, &h.book, &h.march, None).unwrap_err();
    assert!(
        matches!(&refused, RegisterError::Unvalued(refusal)
            if refusal.message.contains("is in USD and carries no value in EUR")),
        "under the damaged base unit the dollars are unvalued foreign money: {refused}"
    );
    assert_eq!(
        fold_period_functional(&h.db, &h.book, &h.march, Some(selected)).unwrap(),
        original
    );
    assert_eq!(h.db.frontier().unwrap(), after_damage);
}

#[test]
fn fx_native_post_enforces_rounding_and_average_period_end_without_publication() {
    use fa_journal::refusal::code;
    use fa_journal::{FxLawId, FxRateDocument, FxRatePurpose, add_document, exit, value_proposal};
    use fa_money::RoundingLaw;
    use fa_money::rate::{ArithmeticBudget, BudgetLimits};
    use fa_registers::fold_period_functional;

    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let eur = h.book.units.lookup("EUR").unwrap();
    let mar_05 = DateDay::from_ymd(2026, 3, 5).unwrap();
    let mar_30 = DateDay::from_ymd(2026, 3, 30).unwrap();
    let mar_31 = DateDay::from_ymd(2026, 3, 31).unwrap();
    let apr_30 = DateDay::from_ymd(2026, 4, 30).unwrap();
    let fx_accounts = vec![
        AccountSpec {
            code: "1210".into(),
            name: "AccountsReceivableEur".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4110".into(),
            name: "RevenueEur".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(eur),
            parent_code: None,
            limit: None,
        },
    ];
    {
        let ctx = h.ctx();
        let desc = Erasable::seal(
            &"install-fx-law-chart".to_string(),
            None,
            &h.book.seal_key,
            [81; 32],
            [82; 24],
        );
        h.runtime
            .block_on(install_chart(
                &mut h.db,
                &ctx,
                &h.book,
                &fx_accounts,
                PRINCIPAL,
                mar_05,
                b"install-fx-law-chart",
                desc,
                &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
            ))
            .unwrap()
            .unwrap();
    }
    let ar_eur = account_vid(h.book.book_id, "1210");
    let rev_eur = account_vid(h.book.book_id, "4110");
    let spec = fa_journal::genesis::read_book_spec(&h.db).unwrap().unwrap();
    let arithmetic = h.root.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&arithmetic, BudgetLimits::uniform(1_000_000, 0), 4096);

    for (key, law, purpose, rounding, as_of, class, admitted) in [
        (
            "native-spot-half-up",
            FxLawId::SpotClose,
            FxRatePurpose::SpotClose,
            RoundingLaw::HalfUp,
            mar_05,
            EntryClass::ORIGINAL,
            false,
        ),
        (
            "native-average-half-up",
            FxLawId::PeriodAverage,
            FxRatePurpose::PeriodAverage,
            RoundingLaw::HalfUp,
            mar_31,
            EntryClass::ORIGINAL,
            false,
        ),
        (
            "native-average-before-end",
            FxLawId::PeriodAverage,
            FxRatePurpose::PeriodAverage,
            RoundingLaw::HalfEven,
            mar_30,
            EntryClass::ORIGINAL,
            false,
        ),
        (
            "native-average-other-period",
            FxLawId::PeriodAverage,
            FxRatePurpose::PeriodAverage,
            RoundingLaw::HalfEven,
            apr_30,
            EntryClass::ORIGINAL,
            false,
        ),
        (
            "native-average-pending",
            FxLawId::PeriodAverage,
            FxRatePurpose::PeriodAverage,
            RoundingLaw::HalfEven,
            mar_31,
            EntryClass::PENDING,
            false,
        ),
        (
            "native-spot-half-even",
            FxLawId::SpotClose,
            FxRatePurpose::SpotClose,
            RoundingLaw::HalfEven,
            mar_05,
            EntryClass::ORIGINAL,
            true,
        ),
        (
            "native-average-period-end",
            FxLawId::PeriodAverage,
            FxRatePurpose::PeriodAverage,
            RoundingLaw::HalfEven,
            mar_31,
            EntryClass::ORIGINAL,
            true,
        ),
    ] {
        let rate = FxRateDocument::new(
            FxRateTerms {
                base_unit: usd,
                quote_unit: eur,
                rate_num: 11,
                rate_den: 10,
                rounding,
            },
            as_of,
            1_700_000_000_000_000_000,
            purpose,
            "Native FX law regression",
        )
        .unwrap();
        let doc = rate.document(h.book.book_id, PRINCIPAL, 3).unwrap();
        let ctx = h.ctx();
        h.runtime
            .block_on(add_document(&mut h.db, &ctx, &h.book, &doc))
            .unwrap()
            .unwrap();

        let mut raw = h.proposal(
            vec![
                LegPayload::simple(Side::Debit, ar_eur, Amount::new(eur, 10_000)),
                LegPayload::simple(Side::Credit, rev_eur, Amount::new(eur, 10_000)),
            ],
            key.as_bytes(),
            class,
        );
        raw.effective_date = mar_05;
        if class == EntryClass::PENDING {
            raw.pending = Some(Pending {
                timeout_ns: None,
                resolution_of: None,
                disposition: None,
            });
        }
        // Pure valuation remains deterministic for retained historical rates. The
        // posting boundary must reject a balanced claim using a forbidden law.
        let valued = value_proposal(
            &mut budget,
            raw,
            &spec,
            &h.book.units,
            law,
            std::slice::from_ref(&rate),
        )
        .unwrap();
        valued.validate().unwrap();
        let totals = valued.base_totals.as_ref().unwrap();
        assert_eq!((totals.debits, totals.credits), (11_000, 11_000), "{key}");
        assert_eq!(valued.legs[0].base_amount, Some(Amount::new(usd, 11_000)));
        assert_eq!(valued.legs[1].base_amount, Some(Amount::new(usd, 11_000)));
        let before = h.db.frontier().unwrap();
        let result = h
            .runtime
            .block_on(post(
                &mut h.db,
                &ctx,
                &h.book,
                PostRequest {
                    proposal: valued.clone(),
                    approvals: Vec::new(),
                    plan_certificate: None,
                    capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
                },
            ))
            .unwrap();
        if !admitted {
            let refusal = result.expect_err(key);
            assert_eq!(
                (refusal.code, refusal.exit),
                (code::STRUCTURE, exit::USAGE),
                "{key}"
            );
            if class == EntryClass::PENDING {
                assert!(
                    refusal
                        .message
                        .contains("does not admit entry class Pending")
                );
            }
            assert_eq!(h.db.frontier().unwrap(), before, "{key}");
            continue;
        }

        let posted = result.expect(key);
        assert!(matches!(&posted, Posted::Committed { .. }), "{key}");
        assert_eq!(posted.period(), Some(h.march.as_str()));
        h.post_rent(1, format!("{key}-later-publication").as_bytes());
        let before_retry = h.db.frontier().unwrap();
        assert!(before_retry > posted.recorded_at());
        let replayed = h.commit(valued);
        assert!(matches!(&replayed, Posted::AlreadyRecorded { .. }), "{key}");
        assert_eq!(replayed.entry_ref(), posted.entry_ref());
        assert_eq!(replayed.recorded_at(), posted.recorded_at());
        assert_eq!(h.db.frontier().unwrap(), before_retry);
    }

    // Two admitted 110.00 USD invoices and two later 0.01 USD postings;
    // neither the five refusals nor either exact retry contributes a leg.
    let fold = fold_period_functional(&h.db, &h.book, &h.march, None).unwrap();
    assert_eq!(fold.entries, 4);
    assert_eq!(fold.total_debits().unwrap(), 22_002);
    assert_eq!(fold.total_credits().unwrap(), 22_002);
}

#[test]
fn fx_current_rate_translation_two_period_cta_roll_forward_and_recycling_match_oracle() {
    use fa_journal::refusal::{code, exit};
    use fa_journal::{FxRateDocument, FxRatePurpose, add_document};
    use fa_money::RoundingLaw;
    use fa_money::rate::{ArithmeticBudget, BudgetLimits};
    use fa_reference::Side as RefSide;
    use fa_reference::fx::{
        OracleRateQuote, OracleTranslationKind, OracleTranslationLine,
        translate_current_rate_oracle,
    };
    use fa_registers::{
        TranslationInputLine, TranslationItemKind, plan_cta_deconsolidation_recycling,
        translate_current_rate, verify_translation_certificate,
    };

    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let eur = h.book.units.lookup("EUR").unwrap();
    let acct_cash = h.cash;
    let acct_ap = VId(990_002);
    let acct_equity = h.cash;
    let acct_rev = h.rent;
    let acct_exp = VId(990_003);
    let acct_div = VId(990_001);

    let jan_01 = DateDay::from_ymd(2026, 1, 1).unwrap();
    let jan_20 = DateDay::from_ymd(2026, 1, 20).unwrap();
    let jan_31 = DateDay::from_ymd(2026, 1, 31).unwrap();
    let feb_28 = DateDay::from_ymd(2026, 2, 28).unwrap();
    let mar_31 = DateDay::from_ymd(2026, 3, 31).unwrap();

    // Rate documents (reporting USD per 1 EUR):
    // - SpotClose 2026-01-01: 1.08 (108 / 100)
    // - SpotClose 2026-01-20: 1.11 (111 / 100)
    // - PeriodAverage 2026-01-31: 1.10 (110 / 100)
    // - PeriodClose 2026-01-31: 1.12 (112 / 100)
    // - PeriodAverage 2026-02-28: 1.13 (113 / 100)
    // - PeriodClose 2026-02-28: 1.15 (115 / 100)
    // - PeriodClose 2026-03-31: 1.15 (115 / 100) for posting recycling in h.march
    let doc_spot_jan01 = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 108,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        jan_01,
        1_700_000_000_000_000_000,
        FxRatePurpose::SpotClose,
        "ECB",
    )
    .unwrap();
    let doc_spot_jan20 = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 111,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        jan_20,
        1_700_000_000_000_000_000,
        FxRatePurpose::SpotClose,
        "ECB",
    )
    .unwrap();
    let doc_avg_jan = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 110,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        jan_31,
        1_700_000_000_000_000_000,
        FxRatePurpose::PeriodAverage,
        "ECB",
    )
    .unwrap();
    let doc_close_jan = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 112,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        jan_31,
        1_700_000_000_000_000_000,
        FxRatePurpose::PeriodClose,
        "ECB",
    )
    .unwrap();
    let doc_avg_feb = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 113,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        feb_28,
        1_700_000_000_000_000_000,
        FxRatePurpose::PeriodAverage,
        "ECB",
    )
    .unwrap();
    let doc_close_feb = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 115,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        feb_28,
        1_700_000_000_000_000_000,
        FxRatePurpose::PeriodClose,
        "ECB",
    )
    .unwrap();
    let doc_close_mar = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 115,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        mar_31,
        1_700_000_000_000_000_000,
        FxRatePurpose::PeriodClose,
        "ECB",
    )
    .unwrap();

    let stripped = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    // Period 1 (2026-01):
    // Cash: Dr EUR 1,500.00 (150_000)
    // AP: Cr EUR 300.00 (30_000)
    // Share Capital (issued 2026-01-01): Cr EUR 1,000.00 (100_000)
    // Revenue: Cr EUR 500.00 (50_000)
    // Expense: Dr EUR 200.00 (20_000)
    // Dividend (declared 2026-01-20): Dr EUR 100.00 (10_000)
    // Total Dr = 180_000, Total Cr = 180_000 (prior RE = 0)
    let p1_lines = vec![
        TranslationInputLine {
            account: acct_cash,
            kind: TranslationItemKind::Asset,
            side: Side::Debit,
            functional_amount: Amount::new(eur, 150_000),
            is_current_period_activity: true,
            transaction_amount: None,
        },
        TranslationInputLine {
            account: acct_ap,
            kind: TranslationItemKind::Liability,
            side: Side::Credit,
            functional_amount: Amount::new(eur, 30_000),
            is_current_period_activity: true,
            transaction_amount: None,
        },
        TranslationInputLine {
            account: acct_equity,
            kind: TranslationItemKind::ContributedEquity {
                originating_date: jan_01,
            },
            side: Side::Credit,
            functional_amount: Amount::new(eur, 100_000),
            is_current_period_activity: true,
            transaction_amount: None,
        },
        TranslationInputLine {
            account: acct_rev,
            kind: TranslationItemKind::Revenue,
            side: Side::Credit,
            functional_amount: Amount::new(eur, 50_000),
            is_current_period_activity: true,
            transaction_amount: None,
        },
        TranslationInputLine {
            account: acct_exp,
            kind: TranslationItemKind::Expense,
            side: Side::Debit,
            functional_amount: Amount::new(eur, 20_000),
            is_current_period_activity: true,
            transaction_amount: None,
        },
        TranslationInputLine {
            account: acct_div,
            kind: TranslationItemKind::Dividend {
                declaration_date: jan_20,
            },
            side: Side::Debit,
            functional_amount: Amount::new(eur, 10_000),
            is_current_period_activity: true,
            transaction_amount: None,
        },
    ];
    let hist_docs = vec![doc_spot_jan01.clone(), doc_spot_jan20.clone()];

    let stmt_p1 = translate_current_rate(
        &mut budget,
        "2026-01",
        jan_31,
        eur,
        usd,
        &p1_lines,
        &doc_close_jan,
        &doc_avg_jan,
        &hist_docs,
        0,
        0,
        0,
        &h.book.units,
    )
    .unwrap();

    // Check translated USD amounts:
    // Assets: 150_000 * 1.12 = 168_000
    // Liabilities: 30_000 * 1.12 = 33_600
    // Net Assets: 134_400
    // Equity: 100_000 * 1.08 = 108_000
    // Revenue: 50_000 * 1.10 = 55_000
    // Expense: 20_000 * 1.10 = 22_000
    // Translated NI: 33_000
    // Dividends: 10_000 * 1.11 = 11_100
    // Ending RE: 0 + 33_000 - 11_100 = 21_900
    // Ending CTA: 134_400 - (108_000 + 21_900) = 4_500
    assert_eq!(stmt_p1.total_assets_reporting, 168_000);
    assert_eq!(stmt_p1.total_liabilities_reporting, 33_600);
    assert_eq!(stmt_p1.total_contributed_equity_reporting, 108_000);
    assert_eq!(stmt_p1.translated_net_income_reporting, 33_000);
    assert_eq!(stmt_p1.total_dividends_reporting, 11_100);
    assert_eq!(stmt_p1.ending_retained_earnings_reporting, 21_900);
    assert_eq!(stmt_p1.cta_schedule.ending_cumulative_cta_credit, 4_500);
    assert_eq!(stmt_p1.cta_schedule.delta_cta_credit, 4_500);
    // CTA roll-forward decomposition tie-out:
    assert_eq!(
        stmt_p1.cta_schedule.opening_net_assets_retranslation
            + stmt_p1.cta_schedule.period_net_income_spread
            + stmt_p1.cta_schedule.equity_and_dividend_spread,
        stmt_p1.cta_schedule.delta_cta_credit
    );
    verify_translation_certificate(
        &mut budget,
        &stmt_p1,
        &p1_lines,
        &doc_close_jan,
        &doc_avg_jan,
        &hist_docs,
        0,
        &h.book.units,
    )
    .unwrap();

    // Compare against independent limb-arithmetic oracle:
    let mut oracle_hist = std::collections::BTreeMap::new();
    oracle_hist.insert(
        jan_01.0,
        OracleRateQuote {
            quote_unit: eur.0,
            quote_scale: 2,
            rate_num: 108,
            rate_den: 100,
            rounding_law: "HalfEven".into(),
        },
    );
    oracle_hist.insert(
        jan_20.0,
        OracleRateQuote {
            quote_unit: eur.0,
            quote_scale: 2,
            rate_num: 111,
            rate_den: 100,
            rounding_law: "HalfEven".into(),
        },
    );
    let oracle_p1 = translate_current_rate_oracle(
        &[
            OracleTranslationLine {
                account: acct_cash.0,
                kind: OracleTranslationKind::Asset,
                side: RefSide::Debit,
                functional_mantissa: 150_000,
            },
            OracleTranslationLine {
                account: acct_ap.0,
                kind: OracleTranslationKind::Liability,
                side: RefSide::Credit,
                functional_mantissa: 30_000,
            },
            OracleTranslationLine {
                account: acct_equity.0,
                kind: OracleTranslationKind::ContributedEquity {
                    originating_date: jan_01.0,
                },
                side: RefSide::Credit,
                functional_mantissa: 100_000,
            },
            OracleTranslationLine {
                account: acct_rev.0,
                kind: OracleTranslationKind::Revenue,
                side: RefSide::Credit,
                functional_mantissa: 50_000,
            },
            OracleTranslationLine {
                account: acct_exp.0,
                kind: OracleTranslationKind::Expense,
                side: RefSide::Debit,
                functional_mantissa: 20_000,
            },
            OracleTranslationLine {
                account: acct_div.0,
                kind: OracleTranslationKind::Dividend {
                    declaration_date: jan_20.0,
                },
                side: RefSide::Debit,
                functional_mantissa: 10_000,
            },
        ],
        2,
        2,
        &OracleRateQuote {
            quote_unit: eur.0,
            quote_scale: 2,
            rate_num: 112,
            rate_den: 100,
            rounding_law: "HalfEven".into(),
        },
        &OracleRateQuote {
            quote_unit: eur.0,
            quote_scale: 2,
            rate_num: 110,
            rate_den: 100,
            rounding_law: "HalfEven".into(),
        },
        &oracle_hist,
        0,
        0,
        0,
    )
    .unwrap();
    assert_eq!(
        stmt_p1.ending_retained_earnings_reporting,
        oracle_p1.ending_retained_earnings_reporting
    );
    assert_eq!(
        stmt_p1.cta_schedule.ending_cumulative_cta_credit,
        oracle_p1.ending_cumulative_cta_credit
    );
    assert_eq!(
        stmt_p1.cta_schedule.delta_cta_credit,
        oracle_p1.delta_cta_credit
    );

    // Period 2 (2026-02):
    // Opening functional RE = 50_000 - 20_000 - 10_000 = 20_000
    // Cash grows to EUR 1,900.00 (190_000), AP stays EUR 300.00 (30_000),
    // Share Capital stays EUR 1,000.00 (100_000, prior-period layer),
    // P2 Revenue: Cr EUR 600.00 (60_000), P2 Expense: Dr EUR 200.00 (20_000).
    // Total Dr = 210_000, Total Cr = 190_000 + prior_re_func (20_000) = 210_000.
    let p2_lines = vec![
        TranslationInputLine {
            account: acct_cash,
            kind: TranslationItemKind::Asset,
            side: Side::Debit,
            functional_amount: Amount::new(eur, 190_000),
            is_current_period_activity: false,
            transaction_amount: None,
        },
        TranslationInputLine {
            account: acct_ap,
            kind: TranslationItemKind::Liability,
            side: Side::Credit,
            functional_amount: Amount::new(eur, 30_000),
            is_current_period_activity: false,
            transaction_amount: None,
        },
        TranslationInputLine {
            account: acct_equity,
            kind: TranslationItemKind::ContributedEquity {
                originating_date: jan_01,
            },
            side: Side::Credit,
            functional_amount: Amount::new(eur, 100_000),
            is_current_period_activity: false,
            transaction_amount: None,
        },
        TranslationInputLine {
            account: acct_rev,
            kind: TranslationItemKind::Revenue,
            side: Side::Credit,
            functional_amount: Amount::new(eur, 60_000),
            is_current_period_activity: true,
            transaction_amount: None,
        },
        TranslationInputLine {
            account: acct_exp,
            kind: TranslationItemKind::Expense,
            side: Side::Debit,
            functional_amount: Amount::new(eur, 20_000),
            is_current_period_activity: true,
            transaction_amount: None,
        },
    ];

    let stmt_p2 = translate_current_rate(
        &mut budget,
        "2026-02",
        feb_28,
        eur,
        usd,
        &p2_lines,
        &doc_close_feb,
        &doc_avg_feb,
        &hist_docs,
        20_000,
        stmt_p1.ending_retained_earnings_reporting,
        stmt_p1.cta_schedule.ending_cumulative_cta_credit,
        &h.book.units,
    )
    .unwrap();

    // Check P2 math:
    // Assets: 190_000 * 1.15 = 218_500
    // Liabilities: 30_000 * 1.15 = 34_500
    // Net Assets: 184_000
    // Equity: 108_000
    // P2 NI at avg (1.13): (60_000 - 20_000) * 1.13 = 45_200
    // Ending RE: 21_900 + 45_200 = 67_100
    // Ending cumulative CTA: 184_000 - (108_000 + 67_100) = 8_900
    // Delta CTA: 8_900 - 4_500 = 4_400
    // Decomposition:
    // - Opening net assets (EUR 1,200.00 = 120_000) retranslated from 1.12 to 1.15: 120_000 * 0.03 = 3_600
    // - P2 NI (EUR 400.00 = 40_000) spread between close (1.15) and avg (1.13): 40_000 * 0.02 = 800
    // - Total delta CTA = 3_600 + 800 = 4_400!
    assert_eq!(stmt_p2.ending_retained_earnings_reporting, 67_100);
    assert_eq!(stmt_p2.cta_schedule.ending_cumulative_cta_credit, 8_900);
    assert_eq!(stmt_p2.cta_schedule.delta_cta_credit, 4_400);
    assert_eq!(stmt_p2.cta_schedule.opening_net_assets_retranslation, 3_600);
    assert_eq!(stmt_p2.cta_schedule.period_net_income_spread, 800);
    assert_eq!(stmt_p2.cta_schedule.equity_and_dividend_spread, 0);

    verify_translation_certificate(
        &mut budget,
        &stmt_p2,
        &p2_lines,
        &doc_close_feb,
        &doc_avg_feb,
        &hist_docs,
        20_000,
        &h.book.units,
    )
    .unwrap();

    // Missing historical rate document refuses with EVIDENCE_UNKNOWN:
    let err = translate_current_rate(
        &mut budget,
        "2026-02",
        feb_28,
        eur,
        usd,
        &p2_lines,
        &doc_close_feb,
        &doc_avg_feb,
        &[],
        20_000,
        stmt_p1.ending_retained_earnings_reporting,
        stmt_p1.cta_schedule.ending_cumulative_cta_credit,
        &h.book.units,
    )
    .expect_err("missing historical SpotClose rate must refuse");
    assert_eq!(err.code, code::EVIDENCE_UNKNOWN);

    // Post CTA recycling on deconsolidation in h.march:
    {
        let doc = doc_close_mar
            .document(h.book.book_id, PRINCIPAL, 3)
            .unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { add_document(db, &ctx, book, &doc).await })
            .unwrap()
            .unwrap();
    }
    let mut recycle_tpl = h.proposal(Vec::new(), b"fx-cta-recycle", EntryClass::REVALUATION);
    recycle_tpl.effective_date = mar_31;
    let recycle_entry = plan_cta_deconsolidation_recycling(
        recycle_tpl,
        &stmt_p2,
        acct_equity,
        acct_rev,
        &doc_close_mar,
        Vec::new(),
        &h.book.units,
    )
    .unwrap();
    assert_eq!(recycle_entry.legs.len(), 2);
    assert_eq!(recycle_entry.legs[0].side, Side::Debit);
    assert_eq!(recycle_entry.legs[0].amount, Amount::new(usd, 8_900));
    assert_eq!(recycle_entry.legs[1].side, Side::Credit);
    assert_eq!(recycle_entry.legs[1].amount, Amount::new(usd, 8_900));
    // The recycling plan matches the oracle, but the kernel refuses to post
    // it (d99f8d639): a caller-supplied TranslationCurrentRate adjustment
    // cannot establish a translation of the journal's source population
    // (plan §12.4). The refusal writes nothing.
    {
        let before = h.db.frontier().unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: recycle_entry,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        let refusal = h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            (code::CLASS_NOT_IMPLEMENTED, exit::REFUSAL)
        );
        assert!(
            refusal
                .message
                .starts_with("TranslationCurrentRate has no source-bound native posting law"),
            "{}",
            refusal.message
        );
        assert_eq!(h.db.frontier().unwrap(), before);
    }
}

#[test]
fn fx_temporal_remeasurement_two_period_monetary_vs_non_monetary_matches_oracle() {
    use fa_journal::refusal::{code, exit};
    use fa_journal::{FxRateDocument, FxRatePurpose, add_document};
    use fa_model::AccountType;
    use fa_money::RoundingLaw;
    use fa_money::rate::{ArithmeticBudget, BudgetLimits};
    use fa_reference::Side as RefSide;
    use fa_reference::fx::{
        OracleRateQuote, OracleRemeasurementBasis, OracleRemeasurementLine,
        remeasure_temporal_oracle,
    };
    use fa_registers::{
        RemeasurementBasis, RemeasurementInputLine, plan_remeasurement_entry, remeasure_temporal,
        verify_remeasurement_certificate,
    };

    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let eur = h.book.units.lookup("EUR").unwrap();

    let jan_01 = DateDay::from_ymd(2026, 1, 1).unwrap();
    let mar_31 = DateDay::from_ymd(2026, 3, 31).unwrap();

    let doc_spot_jan01 = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 105,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        jan_01,
        1_700_000_000_000_000_000,
        FxRatePurpose::SpotClose,
        "ECB",
    )
    .unwrap();
    let doc_avg_mar = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 110,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        mar_31,
        1_700_000_000_000_000_000,
        FxRatePurpose::PeriodAverage,
        "ECB",
    )
    .unwrap();
    let doc_close_mar = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 115,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        mar_31,
        1_700_000_000_000_000_000,
        FxRatePurpose::PeriodClose,
        "ECB",
    )
    .unwrap();

    for d in [&doc_spot_jan01, &doc_avg_mar, &doc_close_mar] {
        let doc = d.document(h.book.book_id, PRINCIPAL, 3).unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { add_document(db, &ctx, book, &doc).await })
            .unwrap()
            .unwrap();
    }

    let stripped = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    // EUR currency-of-record subsidiary with USD functional currency:
    // - Cash (Monetary Asset): Dr EUR 900.00 (90_000) -> Closing 1.15 = 103_500
    // - Inventory (Non-Monetary Asset, acquired 2026-01-01): Dr EUR 400.00 (40_000) -> Historical 1.05 = 42_000
    // - AP (Monetary Liability): Cr EUR 200.00 (20_000) -> Closing 1.15 = 23_000
    // - Share Capital (Equity, issued 2026-01-01): Cr EUR 1,000.00 (100_000) -> Historical 1.05 = 105_000
    // - Revenue (Flow): Cr EUR 500.00 (50_000) -> Average 1.10 = 55_000
    // - COGS (Historical Cost Allocation from 2026-01-01 inventory): Dr EUR 300.00 (30_000) -> Historical 1.05 = 31_500
    // - Operating Expense (Flow): Dr EUR 100.00 (10_000) -> Average 1.10 = 11_000
    // Record Dr = 170_000, Record Cr = 170_000.
    // BS Dr - Cr in USD = (103_500 + 42_000) - (23_000 + 105_000) = 17_500.
    // Pre-FX P&L in USD = 55_000 - 31_500 - 11_000 = 12_500.
    // Remeasurement gain in P&L = 17_500 - 12_500 = +5_000 ($50.00)!
    // Remeasured Net Income = 12_500 + 5_000 = 17_500!
    let acct_inv = VId(991_000);
    let acct_ap = VId(991_003);
    let acct_eq = VId(991_001);
    let acct_rev = h.rent;
    let acct_cogs = VId(991_004);
    let acct_opex = VId(991_002);
    let lines = vec![
        RemeasurementInputLine {
            account: h.cash,
            account_type: AccountType::ASSET,
            basis: RemeasurementBasis::MonetaryClosing,
            side: Side::Debit,
            record_amount: Amount::new(eur, 90_000),
        },
        RemeasurementInputLine {
            account: acct_inv,
            account_type: AccountType::ASSET,
            basis: RemeasurementBasis::NonMonetaryHistorical {
                acquisition_date: jan_01,
            },
            side: Side::Debit,
            record_amount: Amount::new(eur, 40_000),
        },
        RemeasurementInputLine {
            account: acct_ap,
            account_type: AccountType::LIABILITY,
            basis: RemeasurementBasis::MonetaryClosing,
            side: Side::Credit,
            record_amount: Amount::new(eur, 20_000),
        },
        RemeasurementInputLine {
            account: acct_eq,
            account_type: AccountType::EQUITY,
            basis: RemeasurementBasis::NonMonetaryHistorical {
                acquisition_date: jan_01,
            },
            side: Side::Credit,
            record_amount: Amount::new(eur, 100_000),
        },
        RemeasurementInputLine {
            account: acct_rev,
            account_type: AccountType::REVENUE,
            basis: RemeasurementBasis::FlowAverage,
            side: Side::Credit,
            record_amount: Amount::new(eur, 50_000),
        },
        RemeasurementInputLine {
            account: acct_cogs,
            account_type: AccountType::EXPENSE,
            basis: RemeasurementBasis::HistoricalCostAllocation {
                acquisition_date: jan_01,
            },
            side: Side::Debit,
            record_amount: Amount::new(eur, 30_000),
        },
        RemeasurementInputLine {
            account: acct_opex,
            account_type: AccountType::EXPENSE,
            basis: RemeasurementBasis::FlowAverage,
            side: Side::Debit,
            record_amount: Amount::new(eur, 10_000),
        },
    ];
    let hist_docs = vec![doc_spot_jan01.clone()];

    let run = remeasure_temporal(
        &mut budget,
        &h.march,
        mar_31,
        eur,
        usd,
        &lines,
        &doc_close_mar,
        &doc_avg_mar,
        &hist_docs,
        0,
        0,
        0,
        &h.book.units,
    )
    .unwrap();

    assert_eq!(run.pre_fx_net_income_functional, 12_500);
    assert_eq!(run.delta_remeasurement_gain_credit, 5_000);
    assert_eq!(run.cumulative_remeasurement_gain_credit, 5_000);
    assert_eq!(run.remeasured_net_income_functional, 17_500);
    assert_eq!(run.ending_retained_earnings_functional, 17_500);

    verify_remeasurement_certificate(
        &mut budget,
        &run,
        &lines,
        &doc_close_mar,
        &doc_avg_mar,
        &hist_docs,
        0,
        &h.book.units,
    )
    .unwrap();

    // Compare against independent limb-arithmetic oracle:
    let mut oracle_hist = std::collections::BTreeMap::new();
    oracle_hist.insert(
        jan_01.0,
        OracleRateQuote {
            quote_unit: eur.0,
            quote_scale: 2,
            rate_num: 105,
            rate_den: 100,
            rounding_law: "HalfEven".into(),
        },
    );
    let oracle_out = remeasure_temporal_oracle(
        &[
            OracleRemeasurementLine {
                account: h.cash.0,
                is_income_statement: false,
                basis: OracleRemeasurementBasis::MonetaryClosing,
                side: RefSide::Debit,
                record_mantissa: 90_000,
            },
            OracleRemeasurementLine {
                account: acct_inv.0,
                is_income_statement: false,
                basis: OracleRemeasurementBasis::NonMonetaryHistorical {
                    acquisition_date: jan_01.0,
                },
                side: RefSide::Debit,
                record_mantissa: 40_000,
            },
            OracleRemeasurementLine {
                account: acct_ap.0,
                is_income_statement: false,
                basis: OracleRemeasurementBasis::MonetaryClosing,
                side: RefSide::Credit,
                record_mantissa: 20_000,
            },
            OracleRemeasurementLine {
                account: acct_eq.0,
                is_income_statement: false,
                basis: OracleRemeasurementBasis::NonMonetaryHistorical {
                    acquisition_date: jan_01.0,
                },
                side: RefSide::Credit,
                record_mantissa: 100_000,
            },
            OracleRemeasurementLine {
                account: acct_rev.0,
                is_income_statement: true,
                basis: OracleRemeasurementBasis::FlowAverage,
                side: RefSide::Credit,
                record_mantissa: 50_000,
            },
            OracleRemeasurementLine {
                account: acct_cogs.0,
                is_income_statement: true,
                basis: OracleRemeasurementBasis::HistoricalCostAllocation {
                    acquisition_date: jan_01.0,
                },
                side: RefSide::Debit,
                record_mantissa: 30_000,
            },
            OracleRemeasurementLine {
                account: acct_opex.0,
                is_income_statement: true,
                basis: OracleRemeasurementBasis::FlowAverage,
                side: RefSide::Debit,
                record_mantissa: 10_000,
            },
        ],
        2,
        2,
        &OracleRateQuote {
            quote_unit: eur.0,
            quote_scale: 2,
            rate_num: 115,
            rate_den: 100,
            rounding_law: "HalfEven".into(),
        },
        &OracleRateQuote {
            quote_unit: eur.0,
            quote_scale: 2,
            rate_num: 110,
            rate_den: 100,
            rounding_law: "HalfEven".into(),
        },
        &oracle_hist,
        0,
        0,
        0,
    )
    .unwrap();
    assert_eq!(
        run.delta_remeasurement_gain_credit,
        oracle_out.delta_remeasurement_gain_credit
    );
    assert_eq!(
        run.remeasured_net_income_functional,
        oracle_out.remeasured_net_income_functional
    );
    assert_eq!(
        run.ending_retained_earnings_functional,
        oracle_out.ending_retained_earnings_functional
    );

    // Plan the delta-cumulative remeasurement entry. The kernel refuses to
    // post it (d99f8d639): a caller-supplied RemeasurementTemporal adjustment
    // cannot establish a remeasurement of the journal's source population
    // (plan §12.4). The refusal writes nothing.
    let mut remeas_tpl = h.proposal(Vec::new(), b"fx-remeas-p1", EntryClass::REVALUATION);
    remeas_tpl.effective_date = mar_31;
    let remeas_entry = plan_remeasurement_entry(
        remeas_tpl,
        &run,
        h.cash,
        h.rent,
        &doc_close_mar,
        &doc_avg_mar,
        &hist_docs,
        Vec::new(),
        &h.book.units,
    )
    .unwrap();
    {
        let before = h.db.frontier().unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: remeas_entry,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        let refusal = h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            (code::CLASS_NOT_IMPLEMENTED, exit::REFUSAL)
        );
        assert!(
            refusal
                .message
                .starts_with("RemeasurementTemporal has no source-bound native posting law"),
            "{}",
            refusal.message
        );
        assert_eq!(h.db.frontier().unwrap(), before);
    }
}
