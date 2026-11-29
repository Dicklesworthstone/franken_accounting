//! Cost-of-goods relief derived atomically on each sales invoice (bead `fa-txgy.5`).
//!
//! Proves that a typed sales invoice derives its cost-of-goods and inventory
//! relief legs from capitalized lot cost (including all seven landed-cost
//! components) in the **same posting** as the revenue legs:
//! - FIFO relieves the oldest capitalized lot cost first;
//! - SpecificId relieves strictly the named acquisition lot;
//! - every capitalized landed-cost component enters lot cost and is relieved;
//! - any hand-typed relief or tampered COGS/inventory leg refuses (`FA-REF-071`);
//! - an Agent can plan such an invoice into a confined draft and an independent
//!   approver promotes its exact planned relief;
//! - promotion refuses (`FA-REF-034`) if lot history changes after planning, and
//!   never silently chooses different lots.

use super::*;
use fa_canon::landed_cost::{
    LandedCostAllocationSpec, LandedCostBasis, LandedCostComponentKind, LandedCostComponentSpec,
    LandedCostContainer, LandedCostInputs, LandedCostLot, LandedCostRule, LandedCostRuleSpec,
    LandedCostValueSpec, evaluate_landed_cost,
};
use fa_journal::chart::lots::{LotPolicy, LotPolicyRequest, set_lot_policy};
use fa_journal::disposal::{
    LotDisposalRequest, PreparedLotDisposal, capitalized_lot_acquisition_legs,
    prepare_invoice_with_lot_relief, prepare_invoice_with_lot_relief_in_draft,
    prepare_invoice_with_lot_relief_targets_in_draft,
};
use fa_journal::draft::admit_sources;
use fa_journal::refusal::code;
use fa_money::{AccountingRegime, LotLaw, RoundingLaw};

struct InvoiceReliefFixture {
    h: Harness,
    inventory: VId,
    quantity_offset: VId,
    cogs: VId,
    ap: VId,
    clearing_accounts: [VId; 7],
    unit_qty: UnitId,
}

impl InvoiceReliefFixture {
    fn new(law: LotLaw) -> Self {
        let mut h = harness();
        let unit_qty = h.book.units.lookup("SHARE").unwrap();
        let accounts = [
            (
                "1400",
                "Inventory Lots",
                fa_model::AccountType::ASSET,
                0,
                UnitPolicy::AnyUnit,
            ),
            (
                "1499",
                "Inventory Qty Offset",
                fa_model::AccountType::ASSET,
                1,
                UnitPolicy::Single(unit_qty),
            ),
            (
                "5100",
                "Cost of Goods Sold",
                fa_model::AccountType::EXPENSE,
                0,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2000",
                "Trade Accounts Payable",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2110",
                "Ocean Freight Clearing",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2120",
                "Insurance Clearing",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2130",
                "Duty Clearing",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2140",
                "Customs Fees Clearing",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2150",
                "Brokerage Clearing",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2160",
                "Drayage Clearing",
                fa_model::AccountType::LIABILITY,
                1,
                UnitPolicy::Single(h.usd),
            ),
            (
                "2170",
                "Warehousing Clearing",
                fa_model::AccountType::LIABILITY,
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
            .proposal(vec![], b"invoice-relief-chart", EntryClass::ORIGINAL)
            .description;
        h.runtime
            .block_on(install_chart(
                &mut h.db,
                &cx,
                &h.book,
                &accounts,
                PRINCIPAL,
                day,
                b"invoice-relief-chart",
                description.clone(),
                &Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap(),
            ))
            .unwrap()
            .unwrap();

        let inventory = account_vid(h.book.book_id, "1400");
        let quantity_offset = account_vid(h.book.book_id, "1499");
        let cogs = account_vid(h.book.book_id, "5100");
        let ap = account_vid(h.book.book_id, "2000");
        let clearing_accounts = [
            account_vid(h.book.book_id, "2110"),
            account_vid(h.book.book_id, "2120"),
            account_vid(h.book.book_id, "2130"),
            account_vid(h.book.book_id, "2140"),
            account_vid(h.book.book_id, "2150"),
            account_vid(h.book.book_id, "2160"),
            account_vid(h.book.book_id, "2170"),
        ];

        h.runtime
            .block_on(set_lot_policy(
                &mut h.db,
                &cx,
                &h.book,
                &Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap(),
                LotPolicyRequest {
                    principal: PRINCIPAL,
                    policy: LotPolicy {
                        account: inventory,
                        law,
                        regime: AccountingRegime::UsGaap,
                        rounding_law: RoundingLaw::HalfEven,
                    },
                    effective_date: day,
                    idempotency_key: b"invoice-relief-lot-policy".to_vec(),
                    description,
                    approvals: vec![],
                },
            ))
            .unwrap()
            .unwrap();

        Self {
            h,
            inventory,
            quantity_offset,
            cogs,
            ap,
            clearing_accounts,
            unit_qty,
        }
    }

    fn post_posting(&mut self, proposal: EntryPayload) -> Result<Posted, Refusal> {
        self.h.post(PostRequest {
            proposal,
            approvals: vec![],
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
        })
    }

    fn acquire_lot(
        &mut self,
        key: &[u8],
        effective_date: DateDay,
        quantity: i128,
        purchase_cost: i128,
        landed_credits: &[(VId, Amount)],
    ) -> EntryRef {
        let legs = capitalized_lot_acquisition_legs(
            self.inventory,
            self.quantity_offset,
            Amount::new(self.unit_qty, quantity),
            self.ap,
            Amount::new(self.h.usd, purchase_cost),
            landed_credits,
            &[],
        )
        .unwrap();
        let mut proposal = self.h.proposal(legs, key, EntryClass::ORIGINAL);
        proposal.effective_date = effective_date;
        self.post_posting(proposal).unwrap().entry_ref()
    }

    fn invoice_template(
        &self,
        key: &[u8],
        effective_date: DateDay,
        revenue_amount: i128,
    ) -> EntryPayload {
        let mut proposal = self.h.proposal(
            vec![
                LegPayload::simple(
                    Side::Debit,
                    self.h.receivable,
                    Amount::new(self.h.usd, revenue_amount),
                ),
                LegPayload::simple(
                    Side::Credit,
                    self.h.revenue,
                    Amount::new(self.h.usd, revenue_amount),
                ),
            ],
            key,
            EntryClass::ORIGINAL,
        );
        proposal.effective_date = effective_date;
        proposal
    }

    fn disposal_request(
        &self,
        quantity: i128,
        specific_ids: Vec<(EntryRef, u16)>,
    ) -> LotDisposalRequest {
        LotDisposalRequest {
            account: self.inventory,
            dimensions: vec![],
            quantity: Amount::new(self.unit_qty, quantity),
            quantity_offset_account: self.quantity_offset,
            cost_offset_account: self.cogs,
            specific_ids,
        }
    }

    fn prepare_invoice(
        &self,
        key: &[u8],
        effective_date: DateDay,
        revenue_amount: i128,
        quantity: i128,
        specific_ids: Vec<(EntryRef, u16)>,
    ) -> Result<PreparedLotDisposal, Refusal> {
        prepare_invoice_with_lot_relief(
            &self.h.db,
            &self.h.ctx(),
            &self.h.book,
            &Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
            &self.disposal_request(quantity, specific_ids),
            self.invoice_template(key, effective_date, revenue_amount),
        )
        .unwrap()
    }

    fn account_net(&self, account: VId, unit: UnitId) -> i128 {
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
fn fifo_invoice_relieves_the_oldest_capitalized_lot_cost() {
    let mut f = InvoiceReliefFixture::new(LotLaw::Fifo);
    let lot1_date = DateDay::from_ymd(2026, 3, 2).unwrap();
    let lot2_date = DateDay::from_ymd(2026, 3, 6).unwrap();
    let sale_date = DateDay::from_ymd(2026, 3, 15).unwrap();

    // Lot 1 (older): 10 units @ $12.00 capitalized ($10.00 purchase + $2.00 freight) = $120.00.
    let lot1 = f.acquire_lot(
        b"fifo-lot-1",
        lot1_date,
        10,
        10_000,
        &[(f.clearing_accounts[0], Amount::new(f.h.usd, 2_000))],
    );
    // Lot 2 (newer): 10 units @ $20.00 capitalized ($16.00 purchase + $4.00 freight) = $200.00.
    let lot2 = f.acquire_lot(
        b"fifo-lot-2",
        lot2_date,
        10,
        16_000,
        &[(f.clearing_accounts[0], Amount::new(f.h.usd, 4_000))],
    );

    // Sales invoice for 12 units @ $30.00 ($360.00 revenue) relieves ALL 10 units of Lot 1 ($120.00)
    // plus 2 units of Lot 2 ($40.00) = $160.00 COGS in ONE atomic posting alongside revenue!
    let prepared = f
        .prepare_invoice(b"fifo-invoice-1", sale_date, 36_000, 12, vec![])
        .expect("prepare FIFO invoice");
    assert_eq!(prepared.outcome().total_relieved_cost, 16_000);
    let proposal = prepared.into_proposal();
    // Single atomic posting has 2 revenue legs + 4 derived relief legs = 6 legs total.
    assert_eq!(proposal.legs.len(), 6);

    let before = f.h.db.frontier().unwrap();
    let posted = f.post_posting(proposal).expect("post FIFO invoice");
    assert_eq!(posted.recorded_at().0, before.0 + 1);

    // Revenue, AR, COGS, and Inventory all updated atomically in one commit.
    assert_eq!(f.account_net(f.h.receivable, f.h.usd), 36_000);
    assert_eq!(f.account_net(f.h.revenue, f.h.usd), -36_000);
    assert_eq!(f.account_net(f.cogs, f.h.usd), 16_000);
    assert_eq!(f.account_net(f.inventory, f.h.usd), 16_000); // 8 units of Lot 2 @ $20.00
    assert_eq!(f.account_net(f.inventory, f.unit_qty), 8);
    assert_eq!(f.h.applied_to(lot1.vid, 0), 10);
    assert_eq!(f.h.applied_to(lot1.vid, 2), 12_000);
    assert_eq!(f.h.applied_to(lot2.vid, 0), 2);
    assert_eq!(f.h.applied_to(lot2.vid, 2), 4_000);
}

#[test]
fn specific_id_invoice_relieves_only_the_named_lot() {
    let mut f = InvoiceReliefFixture::new(LotLaw::SpecificId);
    let lot1_date = DateDay::from_ymd(2026, 3, 2).unwrap();
    let lot2_date = DateDay::from_ymd(2026, 3, 6).unwrap();
    let sale_date = DateDay::from_ymd(2026, 3, 18).unwrap();

    // Lot 1 (older): 10 units @ $10.00 = $100.00.
    let lot1 = f.acquire_lot(b"spec-lot-1", lot1_date, 10, 10_000, &[]);
    // Lot 2 (newer): 10 units @ $25.00 ($20.00 purchase + $5.00 duty) = $250.00.
    let lot2 = f.acquire_lot(
        b"spec-lot-2",
        lot2_date,
        10,
        20_000,
        &[(f.clearing_accounts[2], Amount::new(f.h.usd, 5_000))],
    );

    // Invoice explicitly names ONLY Lot 2 (4 units -> $100.00 COGS), leaving Lot 1 completely untouched!
    let prepared = f
        .prepare_invoice(b"spec-invoice-1", sale_date, 15_000, 4, vec![(lot2, 0)])
        .expect("prepare SpecificId invoice");
    assert_eq!(prepared.outcome().total_relieved_cost, 10_000);
    f.post_posting(prepared.into_proposal())
        .expect("post SpecificId invoice");

    assert_eq!(f.account_net(f.h.receivable, f.h.usd), 15_000);
    assert_eq!(f.account_net(f.h.revenue, f.h.usd), -15_000);
    assert_eq!(f.account_net(f.cogs, f.h.usd), 10_000);
    assert_eq!(f.h.applied_to(lot1.vid, 0), 0);
    assert_eq!(f.h.applied_to(lot1.vid, 2), 0);
    assert_eq!(f.h.applied_to(lot2.vid, 0), 4);
    assert_eq!(f.h.applied_to(lot2.vid, 2), 10_000);
    assert_eq!(f.account_net(f.inventory, f.h.usd), 25_000); // $100 Lot 1 + $150 remaining Lot 2
}

#[test]
fn relief_includes_every_capitalized_landed_cost_component() {
    let mut f = InvoiceReliefFixture::new(LotLaw::Fifo);
    let acq_date = DateDay::from_ymd(2026, 3, 5).unwrap();
    let sale_date = DateDay::from_ymd(2026, 3, 20).unwrap();

    // Derive all seven capitalized landed-cost components through fa-canon::landed_cost.
    let rule = LandedCostRule::compile(LandedCostRuleSpec {
        name: "seven_components_for_invoice_relief".into(),
        version: 1,
        unit: f.h.usd,
        inventory_account: "1400".into(),
        lot_dimension: "lot".into(),
        components: vec![
            LandedCostComponentSpec {
                name: "ocean_freight".into(),
                kind: LandedCostComponentKind::OceanFreight,
                clearing_account: "2110".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Weight,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "insurance".into(),
                kind: LandedCostComponentKind::Insurance,
                clearing_account: "2120".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Value,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "duty".into(),
                kind: LandedCostComponentKind::Duty,
                clearing_account: "2130".into(),
                value_spec: LandedCostValueSpec::DeclaredRate {
                    rounding: RoundingLaw::HalfEven,
                },
                basis: LandedCostBasis::Value,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "customs_fees".into(),
                kind: LandedCostComponentKind::CustomsFees,
                clearing_account: "2140".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Quantity,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "brokerage".into(),
                kind: LandedCostComponentKind::Brokerage,
                clearing_account: "2150".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Quantity,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "drayage".into(),
                kind: LandedCostComponentKind::Drayage,
                clearing_account: "2160".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Weight,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "warehousing".into(),
                kind: LandedCostComponentKind::Warehousing,
                clearing_account: "2170".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Quantity,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
        ],
    })
    .unwrap();

    let fob_lot = Amount::new(f.h.usd, 1_000_000); // $10,000.00 FOB for 100 units
    let container = LandedCostContainer {
        container_id: "CONT-2026-INV-01".into(),
        effective_date: acq_date,
        lots: vec![LandedCostLot {
            lot_code: "LOT-FULL-7".into(),
            inventory_account: None,
            quantity: 100,
            weight: 2_000,
            fob_value: fob_lot,
        }],
    };
    let mut lc_inputs = LandedCostInputs::new();
    lc_inputs
        .insert_amount(
            "ocean_freight",
            Oid([0x11; 32]),
            Amount::new(f.h.usd, 120_000),
        )
        .insert_amount("insurance", Oid([0x12; 32]), Amount::new(f.h.usd, 25_000))
        .insert_rate("duty", Oid([0x13; 32]), 8, 100, fob_lot) // $800.00 (80_000 cents)
        .insert_amount(
            "customs_fees",
            Oid([0x14; 32]),
            Amount::new(f.h.usd, 15_000),
        )
        .insert_amount("brokerage", Oid([0x15; 32]), Amount::new(f.h.usd, 30_000))
        .insert_amount("drayage", Oid([0x16; 32]), Amount::new(f.h.usd, 40_000))
        .insert_amount("warehousing", Oid([0x17; 32]), Amount::new(f.h.usd, 20_000));

    let derivation = evaluate_landed_cost(&rule, &container, &lc_inputs).unwrap();
    // Sum of all 7 landed-cost components = 120_000 + 25_000 + 80_000 + 15_000 + 30_000 + 40_000 + 20_000 = 330_000 ($3,300.00).
    assert_eq!(derivation.total_capitalized, Amount::new(f.h.usd, 330_000));
    assert_eq!(derivation.components.len(), 7);

    let landed_credits: Vec<(VId, Amount)> = derivation
        .components
        .iter()
        .enumerate()
        .map(|(idx, comp)| (f.clearing_accounts[idx], comp.source_amount))
        .collect();

    // Total capitalized lot cost = $10,000.00 purchase + $3,300.00 (all 7 landed-cost components) = $13,300.00 ($133.00/unit).
    let lot_ref = f.acquire_lot(
        b"lot-all-7-lc",
        acq_date,
        100,
        fob_lot.mantissa,
        &landed_credits,
    );

    // Every single one of the 7 landed-cost clearing accounts holds its exact source credit.
    for (idx, comp) in derivation.components.iter().enumerate() {
        assert_eq!(
            f.account_net(f.clearing_accounts[idx], f.h.usd),
            -comp.source_amount.mantissa,
            "clearing account for {} must carry exact credited component amount",
            comp.component_name
        );
    }

    // Sell 25 of the 100 units -> COGS MUST equal 25 * $133.00 = $3,325.00 (332_500 cents),
    // which includes exactly 25% of purchase + 25% of ALL 7 landed-cost components!
    let prepared = f
        .prepare_invoice(b"inv-all-7-lc", sale_date, 500_000, 25, vec![])
        .expect("prepare invoice over 7-component lot");
    assert_eq!(prepared.outcome().total_relieved_cost, 332_500);
    f.post_posting(prepared.into_proposal())
        .expect("post invoice over 7-component lot");

    assert_eq!(f.account_net(f.cogs, f.h.usd), 332_500);
    assert_eq!(f.account_net(f.inventory, f.h.usd), 997_500); // 75 * $133.00
    assert_eq!(f.h.applied_to(lot_ref.vid, 0), 25);
    assert_eq!(f.h.applied_to(lot_ref.vid, 2), 332_500);
}

#[test]
fn hand_typed_leg_that_differs_from_the_law_refuses() {
    let mut f = InvoiceReliefFixture::new(LotLaw::Fifo);
    let acq_date = DateDay::from_ymd(2026, 3, 2).unwrap();
    let sale_date = DateDay::from_ymd(2026, 3, 15).unwrap();
    f.acquire_lot(b"tamper-lot-1", acq_date, 10, 10_000, &[]);

    let valid = f
        .prepare_invoice(b"tamper-invoice", sale_date, 15_000, 5, vec![])
        .expect("prepare valid invoice")
        .into_proposal();

    // 1. Hand-edited COGS / inventory cost reduced by 1 cent on the derived relief legs refuses.
    let mut wrong_cost = valid.clone();
    for leg in &mut wrong_cost.legs[2..] {
        if leg.amount.unit == f.h.usd {
            leg.amount.mantissa -= 1;
            if let Some(s) = leg.settles.first_mut() {
                s.amount.mantissa -= 1;
            }
        }
    }
    wrong_cost.unit_totals = EntryPayload::fold_unit_totals(&wrong_cost.legs).unwrap();

    // 2. Hand-typed invoice crediting governed inventory without a LotDisposalBasis extension refuses.
    let mut stripped_basis = valid.clone();
    stripped_basis.extensions.clear();

    // 3. Hand-typed invoice sneaking a balanced COGS/inventory adjustment in the companion prefix refuses.
    let mut smuggled_prefix = valid.clone();
    smuggled_prefix.legs.insert(
        0,
        LegPayload::simple(Side::Debit, f.cogs, Amount::new(f.h.usd, 100)),
    );
    smuggled_prefix.legs.insert(
        1,
        LegPayload::simple(Side::Credit, f.inventory, Amount::new(f.h.usd, 100)),
    );
    smuggled_prefix.unit_totals = EntryPayload::fold_unit_totals(&smuggled_prefix.legs).unwrap();

    // 4. Hand-typed invoice without settles on inventory refuses.
    let mut no_settles = stripped_basis.clone();
    for leg in &mut no_settles.legs {
        leg.settles.clear();
    }

    let head = f.h.db.frontier().unwrap();
    let rows = f.h.db.vertices().unwrap();
    for tampered in [wrong_cost, stripped_basis, smuggled_prefix, no_settles] {
        let refusal = f
            .post_posting(tampered)
            .expect_err("tampered invoice must refuse");
        assert_eq!(refusal.code, code::SETTLE_SHAPE, "{refusal}");
        assert_eq!(refusal.exit, exit::REFUSAL);
        assert_eq!(f.h.db.frontier().unwrap(), head);
        assert_eq!(f.h.db.vertices().unwrap(), rows);
    }

    // The untouched law-derived invoice posts cleanly.
    f.post_posting(valid).expect("untouched invoice posts");
}

#[test]
fn drafted_invoice_promotes_with_its_planned_relief() {
    for (law, expected_cogs) in [(LotLaw::Fifo, 12_000), (LotLaw::SpecificId, 20_000)] {
        let mut f = InvoiceReliefFixture::new(law);
        let lot1_date = DateDay::from_ymd(2026, 3, 2).unwrap();
        let lot2_date = DateDay::from_ymd(2026, 3, 6).unwrap();
        let sale_date = DateDay::from_ymd(2026, 3, 18).unwrap();

        let lot1 = f.acquire_lot(b"draft-ok-lot-1", lot1_date, 10, 12_000, &[]);
        let lot2 = f.acquire_lot(b"draft-ok-lot-2", lot2_date, 10, 20_000, &[]);

        let draft_name = "agent-sales-invoice-relief";
        let agent_cap = Capability::new(
            AGENT,
            fa_policy::Profile::Agent,
            &[fa_policy::Op::Post],
            PRINCIPAL,
        )
        .unwrap()
        .on_branch(fa_model::draft_branch(f.h.book.book_id, draft_name))
        .unwrap()
        .with_ceiling(f.unit_qty, 10)
        .unwrap()
        .with_ceiling(f.h.usd, 50_000)
        .unwrap();

        f.h.open_draft(agent_cap.clone(), draft_name).unwrap();
        let admission = admit_sources(&f.h.db, &f.h.book, &agent_cap, draft_name)
            .unwrap()
            .unwrap();

        let mut template = f.invoice_template(b"agent-draft-invoice", sale_date, 30_000);
        template.principal_ref = AGENT;
        let prepared = match law {
            LotLaw::Fifo => prepare_invoice_with_lot_relief_in_draft(
                &f.h.db,
                &f.h.ctx(),
                &f.h.book,
                &admission,
                &f.disposal_request(10, vec![]),
                template,
            )
            .unwrap()
            .expect("prepare FIFO invoice in draft"),
            LotLaw::SpecificId => prepare_invoice_with_lot_relief_targets_in_draft(
                &f.h.db,
                &f.h.ctx(),
                &f.h.book,
                &admission,
                &f.disposal_request(10, vec![]),
                &[(lot2.vid, 0)],
                template,
            )
            .unwrap()
            .expect("prepare SpecificId invoice in draft"),
            _ => unreachable!(),
        };
        assert_eq!(prepared.outcome().total_relieved_cost, expected_cogs);
        let proposal = prepared.into_proposal();

        // Trunk is untouched while planned on the Agent's draft.
        let planned = f.h.plan_draft(agent_cap, draft_name, proposal).unwrap();
        let reviewed = planned.plan.as_ref().unwrap().members()[0].entry.clone();
        assert_eq!(f.account_net(f.h.revenue, f.h.usd), 0);
        assert_eq!(f.account_net(f.cogs, f.h.usd), 0);

        // Independent human approver promotes the exact reviewed invoice + COGS relief.
        let promoted = f.h.promote(f.h.approver_capability(), draft_name).unwrap();
        assert_eq!(promoted.entries.len(), 1);
        assert_eq!(promoted.entries[0].entry_digest, reviewed.entry_digest);
        assert_eq!(
            read_entry(&f.h.db, promoted.entries[0].vid)
                .unwrap()
                .unwrap()
                .0,
            reviewed
        );
        assert_eq!(f.account_net(f.h.receivable, f.h.usd), 30_000);
        assert_eq!(f.account_net(f.h.revenue, f.h.usd), -30_000);
        assert_eq!(f.account_net(f.cogs, f.h.usd), expected_cogs);
        if law == LotLaw::Fifo {
            assert_eq!(f.h.applied_to(lot1.vid, 0), 10);
            assert_eq!(f.h.applied_to(lot2.vid, 0), 0);
        } else {
            assert_eq!(f.h.applied_to(lot1.vid, 0), 0);
            assert_eq!(f.h.applied_to(lot2.vid, 0), 10);
        }
    }
}

#[test]
fn drafted_invoice_refuses_promotion_after_its_lots_change() {
    for change_kind in ["intervening_acquisition", "intervening_disposal"] {
        let mut f = InvoiceReliefFixture::new(LotLaw::Fifo);
        let lot1_date = DateDay::from_ymd(2026, 3, 2).unwrap();
        let lot2_date = DateDay::from_ymd(2026, 3, 6).unwrap();
        let sale_date = DateDay::from_ymd(2026, 3, 18).unwrap();

        let lot1 = f.acquire_lot(b"stale-lot-1", lot1_date, 10, 10_000, &[]);
        let lot2 = f.acquire_lot(b"stale-lot-2", lot2_date, 10, 20_000, &[]);

        let draft_name = "agent-stale-invoice";
        let agent_cap = Capability::new(
            AGENT,
            fa_policy::Profile::Agent,
            &[fa_policy::Op::Post],
            PRINCIPAL,
        )
        .unwrap()
        .on_branch(fa_model::draft_branch(f.h.book.book_id, draft_name))
        .unwrap()
        .with_ceiling(f.unit_qty, 10)
        .unwrap()
        .with_ceiling(f.h.usd, 50_000)
        .unwrap();

        f.h.open_draft(agent_cap.clone(), draft_name).unwrap();
        let admission = admit_sources(&f.h.db, &f.h.book, &agent_cap, draft_name)
            .unwrap()
            .unwrap();
        let mut template = f.invoice_template(b"stale-draft-invoice", sale_date, 25_000);
        template.principal_ref = AGENT;
        let planned_proposal = prepare_invoice_with_lot_relief_in_draft(
            &f.h.db,
            &f.h.ctx(),
            &f.h.book,
            &admission,
            &f.disposal_request(6, vec![]),
            template,
        )
        .unwrap()
        .expect("prepare draft invoice")
        .into_proposal();
        f.h.plan_draft(agent_cap, draft_name, planned_proposal)
            .unwrap();

        // Mutate the lot population on trunk AFTER the Agent planned the draft.
        if change_kind == "intervening_acquisition" {
            f.acquire_lot(
                b"late-earlier-lot",
                DateDay::from_ymd(2026, 3, 1).unwrap(),
                5,
                4_000,
                &[],
            );
        } else {
            let other = f
                .prepare_invoice(b"competing-invoice", sale_date, 20_000, 8, vec![])
                .unwrap()
                .into_proposal();
            f.post_posting(other).unwrap();
        }

        let head = f.h.db.frontier().unwrap();
        let rows = f.h.db.vertices().unwrap();
        let lot1_applied_before = f.h.applied_to(lot1.vid, 0);
        let lot2_applied_before = f.h.applied_to(lot2.vid, 0);

        let refusal =
            f.h.promote(f.h.approver_capability(), draft_name)
                .expect_err("promotion must refuse after lot history changes");
        assert_eq!(
            refusal.code,
            code::PLAN_INVALIDATED,
            "{change_kind}: {refusal}"
        );
        assert_eq!(refusal.exit, exit::CONFLICT);
        assert_eq!(f.h.db.frontier().unwrap(), head);
        assert_eq!(f.h.db.vertices().unwrap(), rows);
        assert_eq!(f.h.applied_to(lot1.vid, 0), lot1_applied_before);
        assert_eq!(f.h.applied_to(lot2.vid, 0), lot2_applied_before);
        assert_eq!(f.h.draft(draft_name).state, DraftState::Open);
    }
}

#[test]
fn invoice_relief_supports_idempotent_retry_reversal_and_unit_guard() {
    let mut f = InvoiceReliefFixture::new(LotLaw::Fifo);
    let lot1 = f.acquire_lot(
        b"retry-lot-1",
        DateDay::from_ymd(2026, 3, 2).unwrap(),
        10,
        10_000,
        &[],
    );
    let sale_date = DateDay::from_ymd(2026, 3, 12).unwrap();

    // Negative control: capitalized_lot_acquisition_legs refuses when quantity.unit == purchase_cost.unit.
    let same_unit_err = capitalized_lot_acquisition_legs(
        f.inventory,
        f.quantity_offset,
        Amount::new(f.h.usd, 10),
        f.ap,
        Amount::new(f.h.usd, 10_000),
        &[],
        &[],
    )
    .expect_err("quantity unit equal to cost unit must refuse");
    assert_eq!(same_unit_err.code, code::SETTLE_SHAPE);

    // 1. Prepare and commit an invoice relieving 4 units ($4,000 cost) from lot1.
    let prepared = f
        .prepare_invoice(b"retry-inv-1", sale_date, 15_000, 4, vec![])
        .unwrap();
    let proposal = prepared.into_proposal();
    let committed = f.post_posting(proposal.clone()).unwrap();
    assert_eq!(f.h.applied_to(lot1.vid, 0), 4);
    assert_eq!(f.h.applied_to(lot1.vid, 2), 4_000);

    // 2. Post another invoice relieving 3 more units so open lots change, then
    //    replay the exact original invoice proposal -> exact idempotent retry returns the same receipt!
    let second = f
        .prepare_invoice(b"retry-inv-2", sale_date, 12_000, 3, vec![])
        .unwrap();
    f.post_posting(second.into_proposal()).unwrap();
    assert_eq!(f.h.applied_to(lot1.vid, 0), 7);

    let replayed = f.post_posting(proposal.clone()).unwrap();
    assert_eq!(replayed.entry_ref(), committed.entry_ref());
    assert_eq!(f.h.applied_to(lot1.vid, 0), 7);
    assert_eq!(f.h.applied_to(lot1.vid, 2), 7_000);

    // 3. Reverse the first invoice via exact side swap (preserving typed settlements &
    //    lot-disposal extension) -> restores both revenue/AR and lot1 open qty/cost!
    let mut reversal = proposal;
    reversal.class = EntryClass::REVERSAL;
    reversal.effective_date = DateDay::from_ymd(2026, 3, 15).unwrap();
    reversal.idempotency_key = b"retry-inv-1-rev".to_vec();
    reversal.supersession = vec![fa_model::Supersession {
        kind: fa_model::SupersessionKind::Reverses,
        target: committed.entry_ref(),
        reason_code: 1,
    }];
    for leg in &mut reversal.legs {
        leg.side = match leg.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
        leg.settles.clear();
    }
    reversal.unit_totals = EntryPayload::fold_unit_totals(&reversal.legs).unwrap();
    f.post_posting(reversal).unwrap();
    // Only retry-inv-2's 3 units / $3,000 remain relieved on lot1!
    assert_eq!(f.h.applied_to(lot1.vid, 0), 3);
    assert_eq!(f.h.applied_to(lot1.vid, 2), 3_000);
}
