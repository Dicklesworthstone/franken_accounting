//! FX on foreign-currency purchases (bead `fa-txgy.4`):
//! - customs basis (official rate on declared date for landed-cost/duty only; never sets book carrying value)
//! - recognition at spot rate (`SpotClose`) on recognition date
//! - prepaid purchase at prepayment's historical rate (full and partial prepayment)
//! - payable settlement under `SettlementCarryingBasis` to realized FX leaving lot carrying value unchanged
//! - period-end revaluation under `PeriodEndRevaluation` on open payables only (lots never revalued)
//! - replay verification reproducing every basis from its immutable rate document

use super::*;
use fa_canon::landed_cost::{
    LandedCostAllocationSpec, LandedCostBasis, LandedCostComponentKind, LandedCostComponentSpec,
    LandedCostContainer, LandedCostInputs, LandedCostLot, LandedCostRule, LandedCostRuleSpec,
    LandedCostValueSpec, evaluate_landed_cost,
};
use fa_journal::carrying::{FxSettlementRequest, open_item_carrying_at, prepare_fx_settlement};
use fa_journal::chart::{
    FxRevaluationRoute, FxRevaluationRoutesRequest, set_fx_revaluation_routes,
};
use fa_journal::fx::{
    FxConversionVerification, FxLawId, FxRateDocument, FxRatePurpose, FxRateTerms,
    verify_fx_conversions,
};
use fa_journal::fx_purchase::{
    ForeignPrepaymentRequest, ForeignPurchaseRecognitionRequest, PrepaymentApplication,
    derive_customs_basis, plan_foreign_prepayment, plan_foreign_purchase_recognition,
};
use fa_journal::revaluation::{FxRevaluationRequest, prepare_fx_revaluation};
use fa_model::PeriodRef;
use fa_money::RoundingLaw;
use fa_money::rate::{ArithmeticBudget, BudgetLimits};
use fgdb_types::CommitSeq;

struct FxPurchaseFixture {
    h: Harness,
    eur: UnitId,
    gbp: UnitId,
    eur_cash: VId,
    prepaid: VId,
    inventory: VId,
    payable: VId,
    payable_valuation: VId,
    duty_clearing: VId,
    conversion: VId,
    realized_fx: VId,
    unrealized_fx: VId,
}

impl FxPurchaseFixture {
    fn new() -> Self {
        let mut h = harness();
        let eur = h.book.units.lookup("EUR").unwrap();
        let gbp = h.book.units.lookup("GBP").unwrap();
        let accounts = [
            (
                "1010",
                "EUR Operating Cash",
                fa_model::AccountType::ASSET,
                0,
                UnitPolicy::Single(eur),
            ),
            (
                "1350",
                "Prepaid Inventory",
                fa_model::AccountType::ASSET,
                0,
                UnitPolicy::Single(h.usd),
            ),
            (
                "1400",
                "Inventory Lots",
                fa_model::AccountType::ASSET,
                0,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2010",
                "Foreign Accounts Payable",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::Single(eur),
            ),
            (
                "2019",
                "Foreign AP Valuation",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2130",
                "Customs Duty Clearing",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2991",
                "FX Conversion Clearing",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::AnyCurrency,
            ),
            (
                "7091",
                "Realized FX Gain/Loss",
                fa_model::AccountType::REVENUE,
                1,
                UnitPolicy::Single(h.usd),
            ),
            (
                "7092",
                "Unrealized FX Gain/Loss",
                fa_model::AccountType::REVENUE,
                1,
                UnitPolicy::Single(h.usd),
            ),
        ]
        .into_iter()
        .map(|(code, name, kind, normal, unit_policy)| AccountSpec {
            code: code.into(),
            name: name.into(),
            account_type: kind.0,
            normal_balance: normal,
            is_leaf: true,
            unit_policy,
            parent_code: None,
            limit: None,
        })
        .collect::<Vec<_>>();
        let cx = h.ctx();
        let day = h.day();
        let description = h
            .proposal(vec![], b"fx-purchase-chart", EntryClass::ORIGINAL)
            .description;
        h.runtime
            .block_on(install_chart(
                &mut h.db,
                &cx,
                &h.book,
                &accounts,
                PRINCIPAL,
                day,
                b"fx-purchase-chart",
                description.clone(),
                &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
            ))
            .unwrap()
            .unwrap();

        let payable = account_vid(h.book.book_id, "2010");
        let payable_valuation = account_vid(h.book.book_id, "2019");
        let unrealized_fx = account_vid(h.book.book_id, "7092");

        // Configure period-end FX revaluation exclusively for monetary Foreign AP (2010).
        // Non-monetary Inventory Lots (1400) has no revaluation route and stays in functional USD.
        h.runtime
            .block_on(set_fx_revaluation_routes(
                &mut h.db,
                &cx,
                &h.book,
                &Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap(),
                FxRevaluationRoutesRequest {
                    principal: PRINCIPAL,
                    effective_from: DateDay::from_ymd(2026, 3, 1).unwrap(),
                    routes: [(
                        payable,
                        FxRevaluationRoute {
                            valuation_account: payable_valuation,
                            unrealized_account: unrealized_fx,
                        },
                    )]
                    .into(),
                    idempotency_key: b"fx-purchase-reval-routes".to_vec(),
                    description,
                },
            ))
            .unwrap()
            .unwrap();

        Self {
            eur_cash: account_vid(h.book.book_id, "1010"),
            prepaid: account_vid(h.book.book_id, "1350"),
            inventory: account_vid(h.book.book_id, "1400"),
            payable,
            payable_valuation,
            duty_clearing: account_vid(h.book.book_id, "2130"),
            conversion: account_vid(h.book.book_id, "2991"),
            realized_fx: account_vid(h.book.book_id, "7091"),
            unrealized_fx,
            eur,
            gbp,
            h,
        }
    }

    fn book_spec(&self) -> BookSpec {
        fa_journal::genesis::read_book_spec(&self.h.db)
            .unwrap()
            .unwrap()
    }

    fn add_eur_rate(
        &mut self,
        ratio: (u128, u128),
        as_of: DateDay,
        purpose: FxRatePurpose,
        source: &str,
        retrieved_at_ns: u64,
    ) -> (FxRateDocument, Document) {
        let rate = FxRateDocument::new(
            FxRateTerms {
                base_unit: self.h.usd,
                quote_unit: self.eur,
                rate_num: ratio.0,
                rate_den: ratio.1,
                rounding: RoundingLaw::HalfEven,
            },
            as_of,
            retrieved_at_ns,
            purpose,
            source,
        )
        .unwrap();
        let doc = rate
            .document(self.h.book.book_id, PRINCIPAL, HUMAN_UPLOAD)
            .unwrap();
        self.h.add_document(&doc).unwrap();
        (rate, doc)
    }

    fn post_original(&mut self, proposal: EntryPayload) -> EntryRef {
        self.h
            .post(self.h.request(proposal, &["read", "post"]))
            .unwrap()
            .entry_ref()
    }

    fn verify_fx(&self, at: CommitSeq) -> FxConversionVerification {
        let cx = self.h.ctx();
        cx.query()
            .with_restriction(|| verify_fx_conversions(&self.h.db, &cx, &self.h.book, at))
            .unwrap()
    }

    /// Fold functional-unit (USD) signed balance (`debits - credits`) for `account`
    /// across all committed entries at the current frontier.
    fn functional_net(&self, account: VId) -> i128 {
        let mut net = 0i128;
        for row in self.h.db.vertices().unwrap() {
            if !row.labels.contains(&fa_model::symbols::label::ENTRY) {
                continue;
            }
            let Some((entry, _)) = read_entry(&self.h.db, row.vid).unwrap() else {
                continue;
            };
            if entry.proposal.book_id != self.h.book.book_id
                || entry.proposal.branch_id != Id128::TRUNK
                || (!entry.proposal.class.carries_open_items()
                    && entry.proposal.class != EntryClass::REVALUATION)
            {
                continue;
            }
            for leg in &entry.proposal.legs {
                if leg.account_ref != account {
                    continue;
                }
                let base = if let Some(b) = leg.base_amount {
                    b.mantissa
                } else if leg.amount.unit == self.h.usd {
                    leg.amount.mantissa
                } else {
                    continue;
                };
                match leg.side {
                    Side::Debit => net = net.checked_add(base).unwrap(),
                    Side::Credit => net = net.checked_sub(base).unwrap(),
                }
            }
        }
        net
    }

    /// Fold native-unit signed balance (`debits - credits`) for `account` in `unit`.
    fn native_net(&self, account: VId, unit: UnitId) -> i128 {
        let mut net = 0i128;
        for row in self.h.db.vertices().unwrap() {
            if !row.labels.contains(&fa_model::symbols::label::ENTRY) {
                continue;
            }
            let Some((entry, _)) = read_entry(&self.h.db, row.vid).unwrap() else {
                continue;
            };
            if entry.proposal.book_id != self.h.book.book_id
                || entry.proposal.branch_id != Id128::TRUNK
            {
                continue;
            }
            for leg in &entry.proposal.legs {
                if leg.account_ref == account && leg.amount.unit == unit {
                    match leg.side {
                        Side::Debit => net = net.checked_add(leg.amount.mantissa).unwrap(),
                        Side::Credit => net = net.checked_sub(leg.amount.mantissa).unwrap(),
                    }
                }
            }
        }
        net
    }
}

#[test]
fn customs_basis_does_not_set_book_carrying_value() {
    let mut f = FxPurchaseFixture::new();
    let spec = f.book_spec();
    let customs_date = DateDay::from_ymd(2026, 3, 8).unwrap();
    let recognition_date = DateDay::from_ymd(2026, 3, 10).unwrap();

    // Official customs rate: 1.20 USD/EUR on 2026-03-08 (used ONLY for duty calculation).
    let (customs_rate, _) = f.add_eur_rate(
        (120, 100),
        customs_date,
        FxRatePurpose::SpotClose,
        "Official Customs Weekly Rate 2026-W10",
        1_700_000_000_000_000_001,
    );
    // Recognition-date spot rate: 1.10 USD/EUR on 2026-03-10 (sets book carrying value).
    let (recog_rate, _) = f.add_eur_rate(
        (110, 100),
        recognition_date,
        FxRatePurpose::SpotClose,
        "SpotClose 2026-03-10",
        1_700_000_000_000_000_002,
    );

    let invoice_eur = Amount::new(f.eur, 1_000_000); // EUR 10,000.00
    let stripped = f.h.root.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    // 1. Derive customs basis (read-only; $12,000.00 USD) and feed it into landed-cost duty (5% = $600.00).
    let customs_basis = derive_customs_basis(
        &mut budget,
        invoice_eur,
        &customs_rate,
        &spec,
        &f.h.book.units,
    )
    .expect("customs basis");
    assert_eq!(customs_basis.customs_value, Amount::new(f.h.usd, 1_200_000));
    assert_eq!(customs_basis.as_of, customs_date);

    let duty_rule = LandedCostRule::compile(LandedCostRuleSpec {
        name: "customs_duty_only".into(),
        version: 1,
        unit: f.h.usd,
        inventory_account: "1400".into(),
        lot_dimension: "lot".into(),
        components: vec![LandedCostComponentSpec {
            name: "duty".into(),
            kind: LandedCostComponentKind::Duty,
            clearing_account: "2130".into(),
            value_spec: LandedCostValueSpec::DeclaredRate {
                rounding: RoundingLaw::HalfEven,
            },
            basis: LandedCostBasis::Value,
            allocation: LandedCostAllocationSpec::LargestRemainder,
        }],
    })
    .unwrap();
    let container = LandedCostContainer {
        container_id: "CONT-FX-01".into(),
        effective_date: recognition_date,
        lots: vec![LandedCostLot {
            lot_code: "LOT-EUR-1".into(),
            inventory_account: None,
            quantity: 100,
            weight: 1_000,
            fob_value: customs_basis.customs_value,
        }],
    };
    let mut lc_inputs = LandedCostInputs::new();
    lc_inputs.insert_rate(
        "duty",
        customs_basis.rate_document_oid,
        5,
        100,
        customs_basis.customs_value,
    );
    let duty_derivation = evaluate_landed_cost(&duty_rule, &container, &lc_inputs).unwrap();
    assert_eq!(
        duty_derivation.total_capitalized,
        Amount::new(f.h.usd, 60_000), // 5% of $12,000 customs basis = $600.00
    );

    // 2. Book-unit mismatch on customs basis refuses cleanly (GBP base rate on a USD book).
    let wrong_base_rate = FxRateDocument::new(
        FxRateTerms {
            base_unit: f.gbp,
            quote_unit: f.eur,
            rate_num: 85,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        customs_date,
        1_700_000_000_000_000_003,
        FxRatePurpose::SpotClose,
        "Mismatched GBP base rate",
    )
    .unwrap();
    let mismatch = derive_customs_basis(
        &mut budget,
        invoice_eur,
        &wrong_base_rate,
        &spec,
        &f.h.book.units,
    )
    .expect_err("book-unit mismatch must refuse");
    assert_eq!(mismatch.code, fa_journal::refusal::code::STRUCTURE);

    // 3. Recognize the purchase at recognition_date SpotClose (1.10 -> $11,000.00).
    let mut recog_template =
        f.h.proposal(vec![], b"fx-customs-recog", EntryClass::ORIGINAL);
    recog_template.effective_date = recognition_date;
    let planned = plan_foreign_purchase_recognition(
        &mut budget,
        recog_template,
        &ForeignPurchaseRecognitionRequest {
            lot_account: f.inventory,
            payable_account: f.payable,
            conversion_account: f.conversion,
            total_foreign_invoice: invoice_eur,
            prepayment: None,
            dimensions: vec![],
        },
        Some(&recog_rate),
        &spec,
        &f.h.book.units,
    )
    .expect("plan purchase");
    assert_eq!(planned.lot_carrying_base, Amount::new(f.h.usd, 1_100_000));
    assert_ne!(planned.lot_carrying_base, customs_basis.customs_value);
    f.post_original(planned.proposal);

    // Book inventory and payable carry $11,000.00 (recognition SpotClose), NOT $12,000.00 (customs basis).
    assert_eq!(f.functional_net(f.inventory), 1_100_000);
    assert_eq!(f.functional_net(f.payable), -1_100_000);

    // Post the $600.00 duty capitalized from customs basis: lot carrying becomes $11,600.00 (never $12,000.00).
    let mut duty_entry = f.h.proposal(
        vec![
            LegPayload::simple(Side::Debit, f.inventory, duty_derivation.total_capitalized),
            LegPayload::simple(
                Side::Credit,
                f.duty_clearing,
                duty_derivation.total_capitalized,
            ),
        ],
        b"fx-customs-duty",
        EntryClass::ORIGINAL,
    );
    duty_entry.effective_date = recognition_date;
    f.post_original(duty_entry);
    assert_eq!(f.functional_net(f.inventory), 1_160_000);
    assert!(f.verify_fx(f.h.db.frontier().unwrap()).is_green());
}

#[test]
fn lot_and_payable_carry_the_recognition_date_spot_rate() {
    let mut f = FxPurchaseFixture::new();
    let spec = f.book_spec();
    let order_date = DateDay::from_ymd(2026, 3, 2).unwrap();
    let recognition_date = DateDay::from_ymd(2026, 3, 12).unwrap();

    // Order-date rate (1.08) differs from recognition-date SpotClose rate (1.12).
    let (order_rate, _) = f.add_eur_rate(
        (108, 100),
        order_date,
        FxRatePurpose::SpotClose,
        "Order Date Rate 2026-03-02",
        1_700_000_000_000_000_010,
    );
    let (recog_rate, _) = f.add_eur_rate(
        (112, 100),
        recognition_date,
        FxRatePurpose::SpotClose,
        "Recognition Date SpotClose 2026-03-12",
        1_700_000_000_000_000_011,
    );

    let invoice_eur = Amount::new(f.eur, 500_000); // EUR 5,000.00
    let stripped = f.h.root.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    // Using the wrong-date (order-date) SpotClose rate on a recognition_date entry refuses.
    let mut bad_date_template = f.h.proposal(vec![], b"fx-wrong-date", EntryClass::ORIGINAL);
    bad_date_template.effective_date = recognition_date;
    let err = plan_foreign_purchase_recognition(
        &mut budget,
        bad_date_template,
        &ForeignPurchaseRecognitionRequest {
            lot_account: f.inventory,
            payable_account: f.payable,
            conversion_account: f.conversion,
            total_foreign_invoice: invoice_eur,
            prepayment: None,
            dimensions: vec![],
        },
        Some(&order_rate),
        &spec,
        &f.h.book.units,
    )
    .expect_err("order-date rate must refuse on recognition_date entry");
    assert_eq!(err.code, fa_journal::refusal::code::STRUCTURE);

    // Recognition-date SpotClose (1.12): EUR 5,000.00 -> $5,600.00 USD on both lot and payable.
    let mut template = f.h.proposal(vec![], b"fx-recog-spot", EntryClass::ORIGINAL);
    template.effective_date = recognition_date;
    let planned = plan_foreign_purchase_recognition(
        &mut budget,
        template,
        &ForeignPurchaseRecognitionRequest {
            lot_account: f.inventory,
            payable_account: f.payable,
            conversion_account: f.conversion,
            total_foreign_invoice: invoice_eur,
            prepayment: None,
            dimensions: vec![],
        },
        Some(&recog_rate),
        &spec,
        &f.h.book.units,
    )
    .expect("plan recognition");
    assert_eq!(planned.lot_carrying_base, Amount::new(f.h.usd, 560_000));
    assert_eq!(planned.unpaid_base, Amount::new(f.h.usd, 560_000));
    let payable_ord = planned.payable_leg_ordinal.expect("payable ordinal");
    let entry_ref = f.post_original(planned.proposal);

    assert_eq!(f.functional_net(f.inventory), 560_000);
    assert_eq!(f.functional_net(f.payable), -560_000);
    assert_eq!(f.native_net(f.payable, f.eur), -500_000);
    assert_eq!(f.functional_net(f.conversion), 0);

    let cx = f.h.ctx();
    let carrying = open_item_carrying_at(
        &f.h.db,
        &cx,
        &f.h.book,
        entry_ref,
        payable_ord,
        f.h.db.frontier().unwrap(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(carrying.open_native, Amount::new(f.eur, 500_000));
    assert_eq!(carrying.open_base, Amount::new(f.h.usd, 560_000));
    assert!(f.verify_fx(f.h.db.frontier().unwrap()).is_green());
}

#[test]
fn prepaid_purchase_takes_the_prepayment_rate() {
    let mut f = FxPurchaseFixture::new();
    let spec = f.book_spec();
    let prepay_date = DateDay::from_ymd(2026, 3, 5).unwrap();
    let recognition_date = DateDay::from_ymd(2026, 3, 20).unwrap();

    // Prepayment date SpotClose: 1.05 USD/EUR.
    let (prepay_rate, _) = f.add_eur_rate(
        (105, 100),
        prepay_date,
        FxRatePurpose::SpotClose,
        "Prepayment Date SpotClose 2026-03-05",
        1_700_000_000_000_000_020,
    );
    // Recognition date SpotClose: 1.15 USD/EUR.
    let (recog_rate, _) = f.add_eur_rate(
        (115, 100),
        recognition_date,
        FxRatePurpose::SpotClose,
        "Recognition Date SpotClose 2026-03-20",
        1_700_000_000_000_000_021,
    );

    let stripped = f.h.root.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    // 1. Partially prepaid purchase: EUR 4,000 prepaid on Mar 5 @ 1.05 ($4,200.00),
    //    EUR 6,000 remaining unpaid on Mar 20 @ 1.15 ($6,900.00).
    //    Total lot cost MUST be $4,200 + $6,900 = $11,100.00 (NOT EUR 10,000 * 1.15 = $11,500.00).
    let mut prepay_tmpl =
        f.h.proposal(vec![], b"fx-prepay-partial", EntryClass::ORIGINAL);
    prepay_tmpl.effective_date = prepay_date;
    let prepay_plan = plan_foreign_prepayment(
        &mut budget,
        prepay_tmpl,
        &ForeignPrepaymentRequest {
            prepayment_account: f.prepaid,
            foreign_cash_account: f.eur_cash,
            conversion_account: f.conversion,
            foreign_amount: Amount::new(f.eur, 400_000),
            dimensions: vec![],
        },
        &prepay_rate,
        &spec,
        &f.h.book.units,
    )
    .expect("plan prepayment");
    assert_eq!(prepay_plan.historical_base, Amount::new(f.h.usd, 420_000));
    let prepay_ref = f.post_original(prepay_plan.proposal);

    let mut recog_tmpl =
        f.h.proposal(vec![], b"fx-recog-partial-prepaid", EntryClass::ORIGINAL);
    recog_tmpl.effective_date = recognition_date;
    let partial_plan = plan_foreign_purchase_recognition(
        &mut budget,
        recog_tmpl,
        &ForeignPurchaseRecognitionRequest {
            lot_account: f.inventory,
            payable_account: f.payable,
            conversion_account: f.conversion,
            total_foreign_invoice: Amount::new(f.eur, 1_000_000),
            prepayment: Some(PrepaymentApplication {
                prepayment_entry: prepay_ref,
                prepayment_ordinal: prepay_plan.prepayment_leg_ordinal,
                prepayment_account: f.prepaid,
                foreign_covered: Amount::new(f.eur, 400_000),
                historical_base: prepay_plan.historical_base,
                prepayment_rate_evidence: prepay_plan.rate_evidence,
            }),
            dimensions: vec![],
        },
        Some(&recog_rate),
        &spec,
        &f.h.book.units,
    )
    .expect("plan partial prepaid purchase");
    assert_eq!(partial_plan.prepaid_base, Amount::new(f.h.usd, 420_000));
    assert_eq!(partial_plan.unpaid_foreign, Amount::new(f.eur, 600_000));
    assert_eq!(partial_plan.unpaid_base, Amount::new(f.h.usd, 690_000));
    assert_eq!(
        partial_plan.lot_carrying_base,
        Amount::new(f.h.usd, 1_110_000)
    );
    // Consolidated single functional cost leg on lot_account (`prepaid_base + unpaid_base`)
    // so partially prepaid acquisitions remain compatible with single-cost-leg lot schedules.
    let lot_legs: Vec<_> = partial_plan
        .proposal
        .legs
        .iter()
        .filter(|l| l.account_ref == f.inventory)
        .collect();
    assert_eq!(lot_legs.len(), 1);
    assert_eq!(lot_legs[0].amount, Amount::new(f.h.usd, 1_110_000));
    f.post_original(partial_plan.proposal);

    assert_eq!(f.functional_net(f.inventory), 1_110_000);
    assert_eq!(f.functional_net(f.prepaid), 0);
    assert_eq!(f.native_net(f.payable, f.eur), -600_000);
    assert_eq!(f.functional_net(f.payable), -690_000);
    assert_eq!(f.functional_net(f.realized_fx), 0);

    // 2. 100% prepaid purchase: EUR 2,000 paid on Mar 5 @ 1.05 ($2,100.00),
    //    goods recognized on Mar 20 when SpotClose is 1.15 -> lot takes $2,100.00 (no payable).
    let mut full_prepay_tmpl =
        f.h.proposal(vec![], b"fx-prepay-full", EntryClass::ORIGINAL);
    full_prepay_tmpl.effective_date = prepay_date;
    let full_prepay_plan = plan_foreign_prepayment(
        &mut budget,
        full_prepay_tmpl,
        &ForeignPrepaymentRequest {
            prepayment_account: f.prepaid,
            foreign_cash_account: f.eur_cash,
            conversion_account: f.conversion,
            foreign_amount: Amount::new(f.eur, 200_000),
            dimensions: vec![],
        },
        &prepay_rate,
        &spec,
        &f.h.book.units,
    )
    .expect("plan full prepayment");
    let full_prepay_ref = f.post_original(full_prepay_plan.proposal);

    let mut full_recog_tmpl =
        f.h.proposal(vec![], b"fx-recog-full-prepaid", EntryClass::ORIGINAL);
    full_recog_tmpl.effective_date = recognition_date;
    let full_plan = plan_foreign_purchase_recognition(
        &mut budget,
        full_recog_tmpl,
        &ForeignPurchaseRecognitionRequest {
            lot_account: f.inventory,
            payable_account: f.payable,
            conversion_account: f.conversion,
            total_foreign_invoice: Amount::new(f.eur, 200_000),
            prepayment: Some(PrepaymentApplication {
                prepayment_entry: full_prepay_ref,
                prepayment_ordinal: full_prepay_plan.prepayment_leg_ordinal,
                prepayment_account: f.prepaid,
                foreign_covered: Amount::new(f.eur, 200_000),
                historical_base: full_prepay_plan.historical_base,
                prepayment_rate_evidence: full_prepay_plan.rate_evidence,
            }),
            dimensions: vec![],
        },
        None,
        &spec,
        &f.h.book.units,
    )
    .expect("plan 100% prepaid purchase");
    assert_eq!(full_plan.lot_carrying_base, Amount::new(f.h.usd, 210_000));
    assert_eq!(full_plan.payable_leg_ordinal, None);
    f.post_original(full_plan.proposal);

    assert_eq!(f.functional_net(f.inventory), 1_110_000 + 210_000);
    assert_eq!(f.functional_net(f.prepaid), 0);
    assert_eq!(f.native_net(f.payable, f.eur), -600_000);
    assert!(f.verify_fx(f.h.db.frontier().unwrap()).is_green());

    // Negative controls: non-Rate prepayment evidence role and mismatched quote_unit on
    // an optional recognition rate document both refuse cleanly.
    let mut bad_role_ev = full_prepay_plan.rate_evidence;
    bad_role_ev.role = 1; // Invoice, not Rate
    let mut bad_tmpl =
        f.h.proposal(vec![], b"fx-recog-bad-role", EntryClass::ORIGINAL);
    bad_tmpl.effective_date = recognition_date;
    assert!(
        plan_foreign_purchase_recognition(
            &mut budget,
            bad_tmpl,
            &ForeignPurchaseRecognitionRequest {
                lot_account: f.inventory,
                payable_account: f.payable,
                conversion_account: f.conversion,
                total_foreign_invoice: Amount::new(f.eur, 200_000),
                prepayment: Some(PrepaymentApplication {
                    prepayment_entry: full_prepay_ref,
                    prepayment_ordinal: full_prepay_plan.prepayment_leg_ordinal,
                    prepayment_account: f.prepaid,
                    foreign_covered: Amount::new(f.eur, 200_000),
                    historical_base: full_prepay_plan.historical_base,
                    prepayment_rate_evidence: bad_role_ev,
                }),
                dimensions: vec![],
            },
            None,
            &spec,
            &f.h.book.units,
        )
        .is_err()
    );

    let gbp_rate = FxRateDocument::new(
        FxRateTerms {
            base_unit: f.h.usd,
            quote_unit: f.gbp,
            rate_num: 125,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        recognition_date,
        1_700_000_000_000_000_099,
        FxRatePurpose::SpotClose,
        "GBP rate mismatch",
    )
    .unwrap();
    let mut bad_quote_tmpl =
        f.h.proposal(vec![], b"fx-recog-bad-quote", EntryClass::ORIGINAL);
    bad_quote_tmpl.effective_date = recognition_date;
    assert!(
        plan_foreign_purchase_recognition(
            &mut budget,
            bad_quote_tmpl,
            &ForeignPurchaseRecognitionRequest {
                lot_account: f.inventory,
                payable_account: f.payable,
                conversion_account: f.conversion,
                total_foreign_invoice: Amount::new(f.eur, 200_000),
                prepayment: Some(PrepaymentApplication {
                    prepayment_entry: full_prepay_ref,
                    prepayment_ordinal: full_prepay_plan.prepayment_leg_ordinal,
                    prepayment_account: f.prepaid,
                    foreign_covered: Amount::new(f.eur, 200_000),
                    historical_base: full_prepay_plan.historical_base,
                    prepayment_rate_evidence: full_prepay_plan.rate_evidence,
                }),
                dimensions: vec![],
            },
            Some(&gbp_rate),
            &spec,
            &f.h.book.units,
        )
        .is_err()
    );

    // Zero prepayment EntryRef (vid or entry_digest) must also refuse cleanly.
    for bad_ref in [
        EntryRef {
            vid: VId(0),
            entry_digest: full_prepay_ref.entry_digest,
        },
        EntryRef {
            vid: full_prepay_ref.vid,
            entry_digest: [0u8; 32],
        },
    ] {
        let mut zero_ref_tmpl =
            f.h.proposal(vec![], b"fx-recog-zero-ref", EntryClass::ORIGINAL);
        zero_ref_tmpl.effective_date = recognition_date;
        let err = plan_foreign_purchase_recognition(
            &mut budget,
            zero_ref_tmpl,
            &ForeignPurchaseRecognitionRequest {
                lot_account: f.inventory,
                payable_account: f.payable,
                conversion_account: f.conversion,
                total_foreign_invoice: Amount::new(f.eur, 200_000),
                prepayment: Some(PrepaymentApplication {
                    prepayment_entry: bad_ref,
                    prepayment_ordinal: full_prepay_plan.prepayment_leg_ordinal,
                    prepayment_account: f.prepaid,
                    foreign_covered: Amount::new(f.eur, 200_000),
                    historical_base: full_prepay_plan.historical_base,
                    prepayment_rate_evidence: full_prepay_plan.rate_evidence,
                }),
                dimensions: vec![],
            },
            None,
            &spec,
            &f.h.book.units,
        )
        .expect_err("zero prepayment EntryRef must refuse");
        assert!(err.message.contains("non-zero"), "{}", err.message);
    }
}

#[test]
fn settlement_difference_posts_to_realized_fx_and_leaves_the_lot() {
    let mut f = FxPurchaseFixture::new();
    let spec = f.book_spec();
    let recognition_date = DateDay::from_ymd(2026, 3, 10).unwrap();
    let settlement_date = DateDay::from_ymd(2026, 3, 25).unwrap();

    // Recognition SpotClose = 1.10 USD/EUR -> EUR 10,000 lot & payable carried at $11,000.00.
    let (recog_rate, _) = f.add_eur_rate(
        (110, 100),
        recognition_date,
        FxRatePurpose::SpotClose,
        "Recognition SpotClose 1.10",
        1_700_000_000_000_000_030,
    );
    // Settlement rate = 1.15 USD/EUR -> EUR 10,000 settles for $11,500.00 USD cash ($500.00 FX loss).
    let (settle_rate, _) = f.add_eur_rate(
        (115, 100),
        settlement_date,
        FxRatePurpose::Settlement,
        "Settlement Wire Rate 1.15",
        1_700_000_000_000_000_031,
    );

    let stripped = f.h.root.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    let mut recog_tmpl =
        f.h.proposal(vec![], b"fx-settle-recog", EntryClass::ORIGINAL);
    recog_tmpl.effective_date = recognition_date;
    let planned = plan_foreign_purchase_recognition(
        &mut budget,
        recog_tmpl,
        &ForeignPurchaseRecognitionRequest {
            lot_account: f.inventory,
            payable_account: f.payable,
            conversion_account: f.conversion,
            total_foreign_invoice: Amount::new(f.eur, 1_000_000),
            prepayment: None,
            dimensions: vec![],
        },
        Some(&recog_rate),
        &spec,
        &f.h.book.units,
    )
    .expect("plan purchase");
    let payable_ord = planned.payable_leg_ordinal.unwrap();
    let purchase_ref = f.post_original(planned.proposal);
    assert_eq!(f.functional_net(f.inventory), 1_100_000);

    // Settle the EUR 10,000 payable under SettlementCarryingBasis at 1.15 ($11,500.00 cash).
    let mut settle_tmpl = f.h.proposal(vec![], b"fx-settle-pay", EntryClass::ORIGINAL);
    settle_tmpl.effective_date = settlement_date;
    let settle_req = FxSettlementRequest {
        target: purchase_ref,
        target_ordinal: payable_ord,
        amount: Amount::new(f.eur, 1_000_000),
        settlement_amount: Amount::new(f.h.usd, 1_150_000),
        settlement_account: f.h.cash,
        conversion_account: f.conversion,
        realized_fx_account: f.realized_fx,
        rate_document: settle_rate
            .evidence_ref(f.h.book.book_id)
            .unwrap()
            .document_oid,
    };
    let prepared_settle = prepare_fx_settlement(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
        &settle_req,
        settle_tmpl,
        &mut budget,
    )
    .unwrap()
    .expect("prepare settlement");
    assert_eq!(
        prepared_settle
            .proposal()
            .base_totals
            .as_ref()
            .unwrap()
            .fx_law_oid,
        FxLawId::SettlementCarryingBasis.oid()
    );
    f.post_original(prepared_settle.into_proposal());

    // Payable is closed (0 EUR, 0 USD), cash outflow is $11,500, realized FX loss is DR $500,
    // conversion nets to 0, and Inventory Lot carrying value is UNCHANGED at $11,000.00!
    assert_eq!(f.native_net(f.payable, f.eur), 0);
    assert_eq!(f.functional_net(f.payable), 0);
    assert_eq!(f.functional_net(f.h.cash), -1_150_000);
    assert_eq!(f.functional_net(f.realized_fx), 50_000);
    assert_eq!(f.functional_net(f.conversion), 0);
    assert_eq!(
        f.functional_net(f.inventory),
        1_100_000,
        "settlement FX difference must never move the lot carrying value"
    );
    assert!(f.verify_fx(f.h.db.frontier().unwrap()).is_green());
}

#[test]
fn period_end_revaluation_posts_only_open_payables() {
    let mut f = FxPurchaseFixture::new();
    let spec = f.book_spec();
    let recog_date = DateDay::from_ymd(2026, 3, 10).unwrap();
    let settle_date = DateDay::from_ymd(2026, 3, 20).unwrap();
    let close_date = DateDay::from_ymd(2026, 3, 31).unwrap();

    let (recog_rate, _) = f.add_eur_rate(
        (110, 100),
        recog_date,
        FxRatePurpose::SpotClose,
        "Recognition SpotClose 1.10",
        1_700_000_000_000_000_040,
    );
    let (settle_rate, _) = f.add_eur_rate(
        (112, 100),
        settle_date,
        FxRatePurpose::Settlement,
        "Settlement Rate 1.12",
        1_700_000_000_000_000_041,
    );
    let (close_rate, _) = f.add_eur_rate(
        (118, 100),
        close_date,
        FxRatePurpose::PeriodClose,
        "Period Close Rate 1.18",
        1_700_000_000_000_000_042,
    );

    let stripped = f.h.root.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    // Purchase 1: EUR 10,000 @ 1.10 ($11,000) — SETTLED before period end.
    let mut p1_tmpl = f.h.proposal(vec![], b"fx-reval-p1", EntryClass::ORIGINAL);
    p1_tmpl.effective_date = recog_date;
    let p1 = plan_foreign_purchase_recognition(
        &mut budget,
        p1_tmpl,
        &ForeignPurchaseRecognitionRequest {
            lot_account: f.inventory,
            payable_account: f.payable,
            conversion_account: f.conversion,
            total_foreign_invoice: Amount::new(f.eur, 1_000_000),
            prepayment: None,
            dimensions: vec![],
        },
        Some(&recog_rate),
        &spec,
        &f.h.book.units,
    )
    .unwrap();
    let p1_ord = p1.payable_leg_ordinal.unwrap();
    let p1_ref = f.post_original(p1.proposal);

    // Purchase 2: EUR 5,000 @ 1.10 ($5,500) — STAYS OPEN through period end.
    let mut p2_tmpl = f.h.proposal(vec![], b"fx-reval-p2", EntryClass::ORIGINAL);
    p2_tmpl.effective_date = recog_date;
    let p2 = plan_foreign_purchase_recognition(
        &mut budget,
        p2_tmpl,
        &ForeignPurchaseRecognitionRequest {
            lot_account: f.inventory,
            payable_account: f.payable,
            conversion_account: f.conversion,
            total_foreign_invoice: Amount::new(f.eur, 500_000),
            prepayment: None,
            dimensions: vec![],
        },
        Some(&recog_rate),
        &spec,
        &f.h.book.units,
    )
    .unwrap();
    f.post_original(p2.proposal);

    // Settle Purchase 1 before period close.
    let mut s1_tmpl = f.h.proposal(vec![], b"fx-reval-s1", EntryClass::ORIGINAL);
    s1_tmpl.effective_date = settle_date;
    let s1 = prepare_fx_settlement(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
        &FxSettlementRequest {
            target: p1_ref,
            target_ordinal: p1_ord,
            amount: Amount::new(f.eur, 1_000_000),
            settlement_amount: Amount::new(f.h.usd, 1_120_000),
            settlement_account: f.h.cash,
            conversion_account: f.conversion,
            realized_fx_account: f.realized_fx,
            rate_document: settle_rate
                .evidence_ref(f.h.book.book_id)
                .unwrap()
                .document_oid,
        },
        s1_tmpl,
        &mut budget,
    )
    .unwrap()
    .unwrap();
    f.post_original(s1.into_proposal());

    // Period-end revaluation on 2010 Foreign AP revalues ONLY the open EUR 5,000 payable:
    // carrying = -$5,500.00, target @ 1.18 = -$5,900.00 -> delta = -$400.00 (CR 2019 / DR 7092).
    let close_rate_oid = close_rate
        .evidence_ref(f.h.book.book_id)
        .unwrap()
        .document_oid;
    let reval = prepare_fx_revaluation(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
        &FxRevaluationRequest {
            period: f.h.march.clone(),
            source_account: f.payable,
            rate_document: close_rate_oid,
            entity: None,
            item_allocation: false,
        },
        &mut budget,
    )
    .unwrap()
    .expect("prepare AP revaluation");
    assert_eq!(reval.source_native_net(), Amount::new(f.eur, -500_000));
    assert_eq!(reval.current_carrying_net(), Amount::new(f.h.usd, -550_000));
    assert_eq!(reval.target_base_net(), Amount::new(f.h.usd, -590_000));
    assert_eq!(reval.delta(), Amount::new(f.h.usd, -40_000));

    let mut reval_tmpl =
        f.h.proposal(vec![], b"fx-reval-mar", EntryClass::REVALUATION);
    reval_tmpl.effective_date = close_date;
    reval_tmpl.effective_period = Some(PeriodRef {
        calendar: f.h.book.calendar.id.clone(),
        code: f.h.march.clone(),
    });
    let reval_proposal = reval.proposal(reval_tmpl).unwrap();
    assert_eq!(
        reval_proposal.base_totals.as_ref().unwrap().fx_law_oid,
        FxLawId::PeriodEndRevaluation.oid()
    );
    f.h.post(f.h.request(reval_proposal, &["read", "post"]))
        .unwrap();

    // Valuation + unrealized FX record exactly $400; Inventory Lots remain UNCHANGED at $16,500.00.
    assert_eq!(f.functional_net(f.payable_valuation), -40_000);
    assert_eq!(f.functional_net(f.unrealized_fx), 40_000);
    assert_eq!(f.functional_net(f.inventory), 1_650_000);

    // Attempting period-end revaluation on Inventory Lots (1400) refuses — lots are never revalued.
    let lot_reval = prepare_fx_revaluation(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
        &FxRevaluationRequest {
            period: f.h.march.clone(),
            source_account: f.inventory,
            rate_document: close_rate_oid,
            entity: None,
            item_allocation: false,
        },
        &mut budget,
    )
    .unwrap();
    assert!(
        lot_reval.is_err(),
        "inventory lots are non-monetary and must never be revalued at period end"
    );
    assert!(f.verify_fx(f.h.db.frontier().unwrap()).is_green());
}

#[test]
fn replay_reproduces_each_basis_from_its_rate_document() {
    let mut f = FxPurchaseFixture::new();
    let spec = f.book_spec();
    let prepay_date = DateDay::from_ymd(2026, 3, 4).unwrap();
    let recog_date = DateDay::from_ymd(2026, 3, 12).unwrap();
    let settle_date = DateDay::from_ymd(2026, 3, 22).unwrap();
    let close_date = DateDay::from_ymd(2026, 3, 31).unwrap();

    let (customs_rate, customs_doc) = f.add_eur_rate(
        (118, 100),
        DateDay::from_ymd(2026, 3, 11).unwrap(),
        FxRatePurpose::SpotClose,
        "Official Customs Rate 1.18",
        1_700_000_000_000_000_049,
    );
    let (prepay_rate, _) = f.add_eur_rate(
        (104, 100),
        prepay_date,
        FxRatePurpose::SpotClose,
        "Prepayment SpotClose 1.04",
        1_700_000_000_000_000_050,
    );
    let (recog_rate, recog_doc) = f.add_eur_rate(
        (110, 100),
        recog_date,
        FxRatePurpose::SpotClose,
        "Recognition SpotClose 1.10",
        1_700_000_000_000_000_051,
    );
    let (settle_rate, _) = f.add_eur_rate(
        (114, 100),
        settle_date,
        FxRatePurpose::Settlement,
        "Settlement Rate 1.14",
        1_700_000_000_000_000_052,
    );
    let (close_rate, _) = f.add_eur_rate(
        (116, 100),
        close_date,
        FxRatePurpose::PeriodClose,
        "Close Rate 1.16",
        1_700_000_000_000_000_053,
    );

    let stripped = f.h.root.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    // 1. Prepayment at 1.04 (EUR 2,000 -> $2,080).
    let mut prepay_tmpl = f.h.proposal(vec![], b"replay-prepay", EntryClass::ORIGINAL);
    prepay_tmpl.effective_date = prepay_date;
    let prepay = plan_foreign_prepayment(
        &mut budget,
        prepay_tmpl,
        &ForeignPrepaymentRequest {
            prepayment_account: f.prepaid,
            foreign_cash_account: f.eur_cash,
            conversion_account: f.conversion,
            foreign_amount: Amount::new(f.eur, 200_000),
            dimensions: vec![],
        },
        &prepay_rate,
        &spec,
        &f.h.book.units,
    )
    .unwrap();
    let prepay_ref = f.post_original(prepay.proposal);

    // 2. Purchase recognition (EUR 10,000: EUR 2,000 prepaid @ 1.04 + EUR 8,000 payable @ 1.10).
    let mut recog_tmpl = f.h.proposal(vec![], b"replay-recog", EntryClass::ORIGINAL);
    recog_tmpl.effective_date = recog_date;
    let recog = plan_foreign_purchase_recognition(
        &mut budget,
        recog_tmpl,
        &ForeignPurchaseRecognitionRequest {
            lot_account: f.inventory,
            payable_account: f.payable,
            conversion_account: f.conversion,
            total_foreign_invoice: Amount::new(f.eur, 1_000_000),
            prepayment: Some(PrepaymentApplication {
                prepayment_entry: prepay_ref,
                prepayment_ordinal: prepay.prepayment_leg_ordinal,
                prepayment_account: f.prepaid,
                foreign_covered: Amount::new(f.eur, 200_000),
                historical_base: prepay.historical_base,
                prepayment_rate_evidence: prepay.rate_evidence,
            }),
            dimensions: vec![],
        },
        Some(&recog_rate),
        &spec,
        &f.h.book.units,
    )
    .unwrap();
    let payable_ord = recog.payable_leg_ordinal.unwrap();
    let recog_ref = f.post_original(recog.proposal);

    // 3. Partial settlement of EUR 3,000 @ 1.14 (leaves EUR 5,000 open for period-end revaluation).
    let mut settle_tmpl = f.h.proposal(vec![], b"replay-settle", EntryClass::ORIGINAL);
    settle_tmpl.effective_date = settle_date;
    let settled = prepare_fx_settlement(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
        &FxSettlementRequest {
            target: recog_ref,
            target_ordinal: payable_ord,
            amount: Amount::new(f.eur, 300_000),
            settlement_amount: Amount::new(f.h.usd, 342_000),
            settlement_account: f.h.cash,
            conversion_account: f.conversion,
            realized_fx_account: f.realized_fx,
            rate_document: settle_rate
                .evidence_ref(f.h.book.book_id)
                .unwrap()
                .document_oid,
        },
        settle_tmpl,
        &mut budget,
    )
    .unwrap()
    .unwrap();
    f.post_original(settled.into_proposal());

    // 4. Period-end revaluation of remaining EUR 5,000 @ 1.16 ($5,500 -> $5,800, delta -$300).
    let reval = prepare_fx_revaluation(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
        &FxRevaluationRequest {
            period: f.h.march.clone(),
            source_account: f.payable,
            rate_document: close_rate
                .evidence_ref(f.h.book.book_id)
                .unwrap()
                .document_oid,
            entity: None,
            item_allocation: false,
        },
        &mut budget,
    )
    .unwrap()
    .unwrap();
    let mut reval_tmpl =
        f.h.proposal(vec![], b"replay-reval", EntryClass::REVALUATION);
    reval_tmpl.effective_date = close_date;
    reval_tmpl.effective_period = Some(PeriodRef {
        calendar: f.h.book.calendar.id.clone(),
        code: f.h.march.clone(),
    });
    f.h.post(f.h.request(reval.proposal(reval_tmpl).unwrap(), &["read", "post"]))
        .unwrap();

    // Replay verifies every FX basis independently from its retained Rate document:
    // (a) Customs basis reproduced byte-for-byte from the retained customs Rate document in storage;
    let stored_customs_record = document_record(&f.h.db, &customs_doc.oid())
        .unwrap()
        .expect("retained customs rate document");
    let Storage::Inline(customs_bytes) = stored_customs_record.storage else {
        panic!("expected inline customs rate document");
    };
    let replayed_customs_rate = FxRateDocument::decode(&customs_bytes).unwrap();
    assert_eq!(replayed_customs_rate, customs_rate);
    let replayed_customs_basis = derive_customs_basis(
        &mut budget,
        Amount::new(f.eur, 1_000_000),
        &replayed_customs_rate,
        &spec,
        &f.h.book.units,
    )
    .unwrap();
    assert_eq!(
        replayed_customs_basis.customs_value,
        Amount::new(f.h.usd, 1_180_000)
    );
    // (b) Prepayment SpotClose, Recognition SpotClose, SettlementCarryingBasis, and PeriodEndRevaluation.
    let clean_frontier = f.h.db.frontier().unwrap();
    let verification = f.verify_fx(clean_frontier);
    assert!(verification.is_green(), "{:?}", verification.drift);
    assert_eq!(verification.checked.get("SpotClose"), Some(&2));
    assert_eq!(
        verification.checked.get("SettlementCarryingBasis"),
        Some(&1)
    );
    assert_eq!(verification.checked.get("PeriodEndRevaluation"), Some(&1));

    // Negative control: mutating the retained recognition Rate document breaks replay at
    // the new frontier while the historical prefix remains green.
    let mut forged_rate = recog_rate;
    forged_rate.rate_num = 111;
    let forged_doc = forged_rate
        .document(f.h.book.book_id, PRINCIPAL, HUMAN_UPLOAD)
        .unwrap();
    let mut damage = fgdb::WriteBatch::new(relation::IN_BOOK);
    let vid = document_vid(&recog_doc.oid());
    damage.set_vertex_property(
        vid,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(forged_doc.canonical_bytes().unwrap()).unwrap()),
    );
    damage.set_vertex_property(
        vid,
        property::FA_DIGEST,
        Some(CanonicalScalar::bytes(forged_doc.doc_commit().to_vec()).unwrap()),
    );
    f.h.write_raw(damage);

    let after_tamper = f.verify_fx(f.h.db.frontier().unwrap());
    assert!(
        !after_tamper.is_green(),
        "tampering with a cited Rate document must surface drift on replay"
    );
    assert!(
        after_tamper.drift.iter().any(|d| d.entry == recog_ref.vid),
        "{:?}",
        after_tamper.drift
    );
    assert!(
        f.verify_fx(clean_frontier).is_green(),
        "historical prefix prior to tampering must continue to replay green"
    );
}
