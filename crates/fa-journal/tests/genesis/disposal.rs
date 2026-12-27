//! Governed lots reach the real admission pipeline, including prepared races.

use super::*;
use fa_journal::chart::lots::{
    LotPolicy, LotPolicyRequest, lot_policy_proposal, policy_at, set_lot_policy,
    set_lot_policy_proposal,
};
use fa_journal::disposal::{LotDisposalRequest, PreparedLotDisposal, prepare_lot_disposal};
use fa_money::{AccountingRegime, LotLaw, RoundingLaw};
use fa_reference::lots::{RefLot, RefRounding, relieve_lots_oracle};

#[path = "disposal/batches.rs"]
mod batches;
#[path = "disposal/draft_sources.rs"]
mod draft_sources;

struct Fixture {
    h: Harness,
    inventory: VId,
    quantity_offset: VId,
    cost_offset: VId,
    share: UnitId,
    dimensions: [Vec<(u32, VId)>; 2],
    acquisitions: [EntryRef; 2],
}

fn posting(proposal: EntryPayload) -> PostRequest {
    PostRequest {
        proposal,
        approvals: vec![],
        plan_certificate: None,
        capability: Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
    }
}

impl Fixture {
    fn new(law: LotLaw) -> Self {
        Self::configured(harness(), law, [Vec::new(), Vec::new()])
    }

    fn dimensioned(law: LotLaw) -> Self {
        let mut h = harness_with_entities(
            ["north", "south"]
                .map(|code| LegalEntitySpec {
                    code: code.into(),
                    name: code.into(),
                    functional_unit: UnitId(0),
                })
                .to_vec(),
        );
        let dimensions = ["north", "south"].map(|code| {
            let spec = fa_journal::dimension::DimensionValueSpec {
                dimension: "cost_center".into(),
                code: code.into(),
                name: code.into(),
                parent: None,
                valid_from: None,
                valid_to: None,
            };
            let cx = h.ctx();
            let description = h.statement("Declare lot cost center", 93);
            let value = h
                .runtime
                .block_on(fa_journal::dimension::create_dimension_value(
                    &mut h.db,
                    &cx,
                    &h.book,
                    &spec,
                    PRINCIPAL,
                    format!("lot-cost-center-{code}").as_bytes(),
                    description,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                ))
                .unwrap()
                .unwrap()
                .value
                .vid;
            vec![
                (
                    fa_model::LEGAL_ENTITY_DIMENSION,
                    fa_model::entity_value_vid(h.book.book_id, code),
                ),
                (2, value),
            ]
        });
        Self::configured(h, law, dimensions)
    }

    fn configured(mut h: Harness, law: LotLaw, dimensions: [Vec<(u32, VId)>; 2]) -> Self {
        let share = h.book.units.lookup("SHARE").unwrap();
        let accounts = [
            ("1400", fa_model::AccountType::ASSET, 0, UnitPolicy::AnyUnit),
            (
                "1499",
                fa_model::AccountType::ASSET,
                1,
                UnitPolicy::Single(share),
            ),
            (
                "5100",
                fa_model::AccountType::EXPENSE,
                0,
                UnitPolicy::Single(h.usd),
            ),
        ]
        .into_iter()
        .map(|(code, kind, normal, unit_policy)| AccountSpec {
            code: code.into(),
            name: code.into(),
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
            .proposal(vec![], b"lot-chart", EntryClass::ORIGINAL)
            .description;
        h.runtime
            .block_on(install_chart(
                &mut h.db,
                &cx,
                &h.book,
                &accounts,
                PRINCIPAL,
                day,
                b"lot-chart",
                description,
                &Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap(),
            ))
            .unwrap()
            .unwrap();
        let inventory = account_vid(h.book.book_id, "1400");
        let quantity_offset = account_vid(h.book.book_id, "1499");
        let cost_offset = account_vid(h.book.book_id, "5100");
        let policy = LotPolicy {
            account: inventory,
            law,
            regime: AccountingRegime::UsGaap,
            rounding_law: RoundingLaw::HalfEven,
        };
        let policy_request = LotPolicyRequest {
            principal: PRINCIPAL,
            policy,
            effective_date: day,
            idempotency_key: b"lot-policy".to_vec(),
            description: h
                .proposal(vec![], b"lot-policy", EntryClass::ORIGINAL)
                .description,
            approvals: vec![],
        };
        h.runtime
            .block_on(set_lot_policy(
                &mut h.db,
                &cx,
                &h.book,
                &Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap(),
                policy_request,
            ))
            .unwrap()
            .unwrap();
        let acquisitions = [
            (b"lot-one".as_slice(), 100, &dimensions[0]),
            (b"lot-two".as_slice(), 20, &dimensions[1]),
        ]
        .map(|(key, cost, dimensions)| {
            let mut legs = vec![
                LegPayload::simple(Side::Debit, inventory, Amount::new(share, 10)),
                LegPayload::simple(Side::Credit, quantity_offset, Amount::new(share, 10)),
                LegPayload::simple(Side::Debit, inventory, Amount::new(h.usd, cost)),
                LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, cost)),
            ];
            for leg in &mut legs {
                leg.dimension_set = dimensions.clone();
            }
            let proposal = h.proposal(legs, key, EntryClass::ORIGINAL);
            h.post(posting(proposal)).unwrap().entry_ref()
        });
        Self {
            h,
            inventory,
            quantity_offset,
            cost_offset,
            share,
            dimensions,
            acquisitions,
        }
    }

    fn request(&self, quantity: i128) -> LotDisposalRequest {
        LotDisposalRequest {
            account: self.inventory,
            dimensions: self.dimensions[0].clone(),
            quantity: Amount::new(self.share, quantity),
            quantity_offset_account: self.quantity_offset,
            cost_offset_account: self.cost_offset,
            specific_ids: vec![],
        }
    }

    fn prepare(&self, quantity: i128, key: &[u8]) -> Result<PreparedLotDisposal, Refusal> {
        self.prepare_request(&self.request(quantity), key)
    }

    fn prepare_request(
        &self,
        request: &LotDisposalRequest,
        key: &[u8],
    ) -> Result<PreparedLotDisposal, Refusal> {
        self.prepare_on(self.h.day(), request, key)
    }

    fn prepare_on(
        &self,
        day: DateDay,
        request: &LotDisposalRequest,
        key: &[u8],
    ) -> Result<PreparedLotDisposal, Refusal> {
        let mut template = self.h.proposal(vec![], key, EntryClass::ORIGINAL);
        template.effective_date = day;
        prepare_lot_disposal(
            &self.h.db,
            &self.h.ctx(),
            &self.h.book,
            &Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
            request,
            template,
        )
        .unwrap()
    }

    fn sell_on(&mut self, day: DateDay, quantity: i128, key: &[u8]) -> (EntryPayload, EntryRef) {
        let proposal = self
            .prepare_on(day, &self.request(quantity), key)
            .unwrap()
            .into_proposal();
        let posted = self.h.post(posting(proposal.clone())).unwrap();
        (proposal, posted.entry_ref())
    }

    fn buy(&mut self, key: &[u8], quantity: i128, cost: i128) -> EntryRef {
        self.buy_on(self.h.day(), key, quantity, cost)
    }

    fn buy_on(&mut self, day: DateDay, key: &[u8], quantity: i128, cost: i128) -> EntryRef {
        let mut proposal = self.h.proposal(
            vec![
                LegPayload::simple(
                    Side::Debit,
                    self.inventory,
                    Amount::new(self.share, quantity),
                ),
                LegPayload::simple(
                    Side::Credit,
                    self.quantity_offset,
                    Amount::new(self.share, quantity),
                ),
                LegPayload::simple(Side::Debit, self.inventory, Amount::new(self.h.usd, cost)),
                LegPayload::simple(Side::Credit, self.h.cash, Amount::new(self.h.usd, cost)),
            ],
            key,
            EntryClass::ORIGINAL,
        );
        proposal.effective_date = day;
        for leg in &mut proposal.legs {
            leg.dimension_set = self.dimensions[0].clone();
        }
        self.h.post(posting(proposal)).unwrap().entry_ref()
    }
}

fn march(day: u8) -> DateDay {
    DateDay::from_ymd(2026, 3, day).unwrap()
}

/// The entry a refused disposal names as standing in its way, and its date.
fn named_in_the_way(refusal: &Refusal) -> Option<(String, String)> {
    let at = |wanted: &str| {
        refusal
            .location()
            .iter()
            .find(|(key, _)| *key == wanted)
            .map(|(_, value)| match value {
                Locus::Text(text) => text.clone(),
                Locus::Index(index) => index.to_string(),
                Locus::Object { code, .. } => code.clone(),
                Locus::Missing { said, .. } => said.clone(),
            })
    };
    Some((at("later_entry")?, at("later_date")?))
}

fn undo(proposal: &EntryPayload, target: EntryRef, key: &[u8]) -> EntryPayload {
    let mut reversed = proposal.clone();
    reversed.class = EntryClass::REVERSAL;
    reversed.idempotency_key = key.to_vec();
    reversed.supersession = vec![Supersession {
        kind: SupersessionKind::Reverses,
        target,
        reason_code: 1,
    }];
    for leg in &mut reversed.legs {
        leg.side = leg.side.flipped();
        leg.settles.clear();
    }
    reversed.unit_totals = EntryPayload::fold_unit_totals(&reversed.legs).unwrap();
    reversed
}

fn tamper_lot_entry(h: &mut Harness, victim: EntryRef, mode: &str) {
    let before = h.db.frontier().unwrap();
    let original_row = h.db.vertex(victim.vid).unwrap().unwrap();
    let (original, _) = fa_journal::post::read_entry_at(&h.db, victim.vid, before)
        .unwrap()
        .unwrap();
    let mut damage = fgdb::WriteBatch::new(relation::IN_BOOK);
    match mode {
        "retire" => {
            damage.delete_vertex(victim.vid);
        }
        "relabel" => {
            damage.set_vertex_label(victim.vid, fa_model::symbols::label::ENTRY, false);
        }
        "rewrite" | "restore" => {
            // The replacement is canonically sealed and all of its Entry
            // mirrors agree. Payload validation alone cannot detect that it
            // was substituted after the original native creation.
            let mut proposal = original.proposal.clone();
            assert!(proposal.document_date.is_none());
            proposal.document_date = Some(h.day());
            let changed = proposal
                .seal(original.approvals.clone(), original.plan_certificate)
                .unwrap();
            assert_ne!(changed.entry_digest, original.entry_digest);
            for (key, value) in fa_model::entry_mirrors(&changed).unwrap() {
                damage.set_vertex_property(victim.vid, key, Some(value));
            }
        }
        _ => panic!("unknown lot history fault"),
    }
    h.write_raw(damage);
    if mode == "restore" {
        let mut restoration = fgdb::WriteBatch::new(relation::IN_BOOK);
        for (key, value) in fa_model::entry_mirrors(&original).unwrap() {
            restoration.set_vertex_property(victim.vid, key, Some(value));
        }
        h.write_raw(restoration);
        assert_eq!(
            h.db.vertex(victim.vid).unwrap().unwrap().props,
            original_row.props
        );
        assert_eq!(
            fa_journal::post::read_entry_at(&h.db, victim.vid, h.db.frontier().unwrap())
                .unwrap()
                .unwrap()
                .0,
            original
        );
    }
}

#[test]
fn lot_disposal_authenticates_complete_selected_entry_history() {
    for (law, expected_cost) in [(LotLaw::Fifo, 50), (LotLaw::WeightedAverage, 30)] {
        for source in [false, true] {
            for mode in ["retire", "relabel", "rewrite", "restore"] {
                let mut f = Fixture::new(law);
                let unrelated = f.h.proposal(
                    f.h.rent_legs(1),
                    b"unrelated-before-disposal",
                    EntryClass::ORIGINAL,
                );
                let unrelated = f.h.post(posting(unrelated)).unwrap().entry_ref();
                let prepared = f.prepare(5, b"history-bound-disposal").unwrap();
                assert_eq!(prepared.outcome().total_relieved_cost, expected_cost);
                let victim = if source { f.acquisitions[0] } else { unrelated };
                tamper_lot_entry(&mut f.h, victim, mode);
                let case = format!("law={law:?}, source={source}, mode={mode}");
                let at = f.h.db.frontier().unwrap();
                let rows = f.h.db.vertices().unwrap();
                let result = prepare_lot_disposal(
                    &f.h.db,
                    &f.h.ctx(),
                    &f.h.book,
                    &Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
                    &f.request(5),
                    f.h.proposal(vec![], b"history-bound-disposal", EntryClass::ORIGINAL),
                )
                .map(|outcome| outcome.map(|_| ()));
                assert!(
                    matches!(&result, Err(KernelError::Corrupt(_))),
                    "{case}: {result:?}"
                );

                if !source {
                    // An intact target and a caller-updated observation
                    // prefix must not bypass the same proof at publication.
                    let mut proposal = prepared.into_proposal();
                    let mut basis = proposal.lot_disposal_basis().unwrap().unwrap();
                    basis.known_at = at;
                    proposal.set_lot_disposal_basis(&basis).unwrap();
                    let cx = f.h.ctx();
                    let result = prepare_post(&mut f.h.db, &cx, &f.h.book, posting(proposal))
                        .map(|outcome| outcome.map(|_| ()));
                    assert!(
                        matches!(&result, Err(KernelError::Corrupt(_))),
                        "{case}: native admission: {result:?}"
                    );
                }
                assert_eq!(f.h.db.frontier().unwrap(), at, "{case}");
                assert_eq!(f.h.db.vertices().unwrap(), rows, "{case}");
            }
        }
    }
}

#[test]
fn lot_disposal_retry_keeps_its_intact_historical_prefix() {
    for law in [LotLaw::Fifo, LotLaw::WeightedAverage] {
        for mode in ["retire", "relabel", "rewrite", "restore"] {
            let mut f = Fixture::new(law);
            let prepared = f.prepare(5, b"historical-disposal").unwrap();
            let selected = prepared.basis().known_at;
            let posted = f.h.post(posting(prepared.proposal().clone())).unwrap();
            assert!(posted.recorded_at() > selected);
            let victim = f.acquisitions[0];
            tamper_lot_entry(&mut f.h, victim, mode);
            let at = f.h.db.frontier().unwrap();
            let rows = f.h.db.vertices().unwrap();
            let fresh = prepare_lot_disposal(
                &f.h.db,
                &f.h.ctx(),
                &f.h.book,
                &Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
                &f.request(5),
                f.h.proposal(vec![], b"new-disposal-after-damage", EntryClass::ORIGINAL),
            )
            .map(|outcome| outcome.map(|_| ()));
            assert!(
                matches!(&fresh, Err(KernelError::Corrupt(_))),
                "law={law:?}, mode={mode}: {fresh:?}"
            );
            // The recorded identity selects the original intact basis. A
            // later head failure neither changes its relief nor poisons a
            // subsequent historical computation.
            for _ in 0..2 {
                let retry = f.prepare(5, b"historical-disposal").unwrap();
                assert_eq!(retry, prepared, "law={law:?}, mode={mode}");
                assert_eq!(retry.basis().known_at, selected);
            }
            assert_eq!(f.h.db.frontier().unwrap(), at);
            assert_eq!(f.h.db.vertices().unwrap(), rows);
        }
    }
}

#[test]
fn lot_disposal_keeps_authority_and_request_refusals_before_integrity_checks() {
    let mut f = Fixture::new(LotLaw::SpecificId);
    let mut request = f.request(5);
    request.specific_ids = vec![(f.acquisitions[0], 0)];
    assert_eq!(
        f.prepare_request(&request, b"valid-specific-before-damage")
            .unwrap()
            .outcome()
            .total_relieved_cost,
        50
    );
    let unrelated = f.h.proposal(
        f.h.rent_legs(1),
        b"unrelated-authority-control",
        EntryClass::ORIGINAL,
    );
    let victim = f.h.post(posting(unrelated)).unwrap().entry_ref();
    tamper_lot_entry(&mut f.h, victim, "retire");
    let at = f.h.db.frontier().unwrap();
    let rows = f.h.db.vertices().unwrap();
    let template =
        f.h.proposal(vec![], b"refusal-before-integrity", EntryClass::ORIGINAL);
    let denied = prepare_lot_disposal(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        &request,
        template.clone(),
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(denied.exit, 7);
    let capability = Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap();
    let mut empty = request.clone();
    empty.quantity.mantissa = 0;
    let refusal = prepare_lot_disposal(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &capability,
        &empty,
        template.clone(),
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::SETTLE_SHAPE);
    let mut forged = request.clone();
    forged.specific_ids[0].0.entry_digest = [0; 32];
    let refusal = prepare_lot_disposal(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &capability,
        &forged,
        template.clone(),
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::SETTLE_SHAPE);
    assert!(refusal.message.contains("SpecificId names"), "{refusal}");
    let valid = prepare_lot_disposal(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &capability,
        &request,
        template,
    )
    .map(|outcome| outcome.map(|_| ()));
    assert!(matches!(valid, Err(KernelError::Corrupt(_))));
    assert_eq!(f.h.db.frontier().unwrap(), at);
    assert_eq!(f.h.db.vertices().unwrap(), rows);
}

#[test]
fn fifo_disposal_derives_relief_from_the_oldest_layer() {
    for (law, expected_cost) in [
        (LotLaw::Fifo, 104),
        (LotLaw::Lifo, 40),
        (LotLaw::WeightedAverage, 72),
        (LotLaw::SpecificId, 40),
    ] {
        let mut f = Fixture::new(law);
        let mut request = f.request(12);
        if law == LotLaw::SpecificId {
            request.specific_ids = vec![(f.acquisitions[1], 0), (f.acquisitions[0], 0)];
        }
        let before = f.h.db.frontier().unwrap();
        let rows = f.h.db.vertices().unwrap();
        let prepared = f.prepare_request(&request, b"dispose-12").unwrap();
        assert_eq!(prepared.outcome().total_relieved_cost, expected_cost);
        assert_eq!(f.h.db.frontier().unwrap(), before);
        assert_eq!(f.h.db.vertices().unwrap(), rows);
        let reference = f
            .acquisitions
            .iter()
            .zip([100, 20])
            .map(|(entry, cost)| {
                let (_, at) = fa_journal::post::read_entry_at(&f.h.db, entry.vid, before)
                    .unwrap()
                    .unwrap();
                RefLot {
                    entry_id: entry.vid.0,
                    ordinal: 0,
                    effective_day: f.h.day().0,
                    recorded_seq: at.0,
                    quantity_unit: f.share.0,
                    open_quantity: 10,
                    cost_unit: f.h.usd.0,
                    open_cost: cost,
                }
            })
            .collect::<Vec<_>>();
        let explicit = request
            .specific_ids
            .iter()
            .map(|(entry, ordinal)| (entry.vid.0, *ordinal))
            .collect::<Vec<_>>();
        let oracle = relieve_lots_oracle(
            &reference,
            f.share.0,
            12,
            law.name(),
            Some("US-GAAP"),
            RefRounding::HalfEven,
            &explicit,
        )
        .unwrap();
        assert_eq!(prepared.outcome().total_relieved_cost, oracle.total_cost);
        let posted = f.h.post(posting(prepared.into_proposal())).unwrap();
        assert!(matches!(posted, Posted::Committed { .. }));
        assert_eq!(
            f.h.applied_to(f.acquisitions[0].vid, 0)
                .checked_add(f.h.applied_to(f.acquisitions[1].vid, 0))
                .unwrap(),
            12
        );
        assert_eq!(
            f.h.applied_to(f.acquisitions[0].vid, 2)
                .checked_add(f.h.applied_to(f.acquisitions[1].vid, 2))
                .unwrap(),
            expected_cost
        );
    }
}

#[test]
fn hand_typed_relief_that_differs_from_the_lot_law_is_refused() {
    let mut f = Fixture::new(LotLaw::Fifo);
    let valid = f.prepare(12, b"tampered-disposal").unwrap().into_proposal();
    let mut wrong_cost = valid.clone();
    for leg in wrong_cost
        .legs
        .iter_mut()
        .filter(|leg| leg.amount.unit == f.h.usd)
    {
        leg.amount.mantissa = leg.amount.mantissa.checked_sub(1).unwrap();
        if let Some(settlement) = leg.settles.first_mut() {
            settlement.amount.mantissa = settlement.amount.mantissa.checked_sub(1).unwrap();
        }
    }
    wrong_cost.unit_totals = EntryPayload::fold_unit_totals(&wrong_cost.legs).unwrap();
    let mut unbound = valid.clone();
    unbound.extensions.clear();
    let mut hidden = unbound.clone();
    for leg in &mut hidden.legs {
        leg.settles.clear();
    }
    let before = f.h.db.frontier().unwrap();
    let rows = f.h.db.vertices().unwrap();
    for proposal in [wrong_cost, unbound, hidden] {
        let refusal = f.h.post(posting(proposal)).unwrap_err();
        assert_eq!(refusal.code, "FA-REF-071");
        assert_eq!(f.h.db.frontier().unwrap(), before);
        assert_eq!(f.h.db.vertices().unwrap(), rows);
    }
    f.h.post(posting(valid)).unwrap();
}

#[test]
fn weighted_average_cost_only_layers_survive_posting_reversal_and_final_relief() {
    let mut f = Fixture::new(LotLaw::WeightedAverage);
    let first = f.prepare(10, b"first-wac").unwrap();
    assert_eq!(first.outcome().total_relieved_cost, 60);
    let first_proposal = first.into_proposal();
    let first_posted = f.h.post(posting(first_proposal.clone())).unwrap();
    assert_eq!(f.h.applied_to(f.acquisitions[0].vid, 0), 10);
    assert_eq!(f.h.applied_to(f.acquisitions[0].vid, 2), 60);
    let last = f.prepare(10, b"last-wac").unwrap();
    assert_eq!(last.outcome().total_relieved_cost, 60);
    assert!(
        last.outcome()
            .slices
            .iter()
            .any(|slice| slice.relieved_quantity == 0 && slice.relieved_cost == 40)
    );
    let last_proposal = last.into_proposal();
    let last_posted = f.h.post(posting(last_proposal.clone())).unwrap();
    for (entry, cost) in f.acquisitions.iter().zip([100, 20]) {
        assert_eq!(f.h.applied_to(entry.vid, 0), 10);
        assert_eq!(f.h.applied_to(entry.vid, 2), cost);
    }
    f.h.post(posting(undo(
        &last_proposal,
        last_posted.entry_ref(),
        b"undo-last-wac",
    )))
    .unwrap();
    let redone = f.prepare(10, b"redo-last-wac").unwrap();
    assert_eq!(redone.outcome().total_relieved_cost, 60);
    f.h.post(posting(undo(
        &first_proposal,
        first_posted.entry_ref(),
        b"undo-first-wac",
    )))
    .unwrap();
    for entry in f.acquisitions {
        assert_eq!(f.h.applied_to(entry.vid, 0), 0);
        assert_eq!(f.h.applied_to(entry.vid, 2), 0);
    }
}

#[test]
fn concurrent_prepared_disposals_cannot_relieve_the_same_inventory_twice() {
    let mut f = Fixture::new(LotLaw::Fifo);
    let first = f.prepare(15, b"first-racer").unwrap().into_proposal();
    let second = f.prepare(15, b"second-racer").unwrap().into_proposal();
    let cx = f.h.ctx();
    let PostPreparation::Ready(first) = prepare_post(&mut f.h.db, &cx, &f.h.book, posting(first))
        .unwrap()
        .unwrap()
    else {
        panic!("first plan");
    };
    let PostPreparation::Ready(second) = prepare_post(&mut f.h.db, &cx, &f.h.book, posting(second))
        .unwrap()
        .unwrap()
    else {
        panic!("second plan");
    };
    f.h.runtime
        .block_on(first.commit(&mut f.h.db, &cx))
        .unwrap()
        .unwrap();
    let after_first = f.h.db.frontier().unwrap();
    let refusal =
        f.h.runtime
            .block_on(second.commit(&mut f.h.db, &cx))
            .unwrap()
            .unwrap_err();
    assert_eq!(refusal.exit, 6);
    assert_eq!(f.h.db.frontier().unwrap(), after_first);
    assert_eq!(
        f.h.applied_to(f.acquisitions[0].vid, 0)
            .checked_add(f.h.applied_to(f.acquisitions[1].vid, 0))
            .unwrap(),
        15
    );
}

#[test]
fn intervening_acquisition_invalidates_a_reviewed_disposal_but_exact_retry_is_stable() {
    let mut f = Fixture::new(LotLaw::Fifo);
    let stale = f.prepare(12, b"stale-lot-basis").unwrap().into_proposal();
    f.buy(b"new-acquisition", 10, 1);
    let before = f.h.db.frontier().unwrap();
    let refusal = f.h.post(posting(stale)).unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
    assert_eq!(f.h.db.frontier().unwrap(), before);
    let original = f.prepare(12, b"stable-disposal").unwrap().into_proposal();
    let posted = f.h.post(posting(original.clone())).unwrap();
    f.buy(b"later-acquisition", 1, 1);
    let retry = f.prepare(12, b"stable-disposal").unwrap().into_proposal();
    assert_eq!(retry, original);
    let before_retry = f.h.db.frontier().unwrap();
    let repeated = f.h.post(posting(retry)).unwrap();
    assert!(matches!(repeated, Posted::AlreadyRecorded { .. }));
    assert_eq!(repeated.entry_ref(), posted.entry_ref());
    assert_eq!(f.h.db.frontier().unwrap(), before_retry);
}

#[test]
fn specific_id_requires_real_digest_bound_targets_and_current_read_authority() {
    let f = Fixture::new(LotLaw::SpecificId);
    let mut request = f.request(5);
    let before = f.h.db.frontier().unwrap();
    for target in [
        EntryRef {
            vid: VId(9999),
            entry_digest: [1; 32],
        },
        EntryRef {
            vid: f.acquisitions[0].vid,
            entry_digest: [0; 32],
        },
    ] {
        request.specific_ids = vec![(target, 0)];
        assert_eq!(
            f.prepare_request(&request, b"bad-specific-id")
                .unwrap_err()
                .code,
            "FA-REF-071"
        );
    }
    request.specific_ids = vec![(f.acquisitions[0], 0)];
    let denied = prepare_lot_disposal(
        &f.h.db,
        &f.h.ctx(),
        &f.h.book,
        &Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        &request,
        f.h.proposal(vec![], b"no-read-authority", EntryClass::ORIGINAL),
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(denied.exit, 7);
    assert_eq!(f.h.db.frontier().unwrap(), before);
    assert_eq!(
        f.prepare_request(&request, b"good-specific-id")
            .unwrap()
            .outcome()
            .total_relieved_cost,
        50
    );
}

#[test]
fn changing_lot_policy_requires_dual_control_and_backdating_cannot_restore_the_old_law() {
    let mut f = Fixture::new(LotLaw::Fifo);
    let old_at = f.h.db.frontier().unwrap();
    let old_policy = policy_at(&f.h.db, &f.h.book, f.inventory, old_at)
        .unwrap()
        .unwrap();
    let mut new_policy = old_policy.policy.clone();
    new_policy.law = LotLaw::Lifo;
    let proposal = lot_policy_proposal(
        &f.h.book,
        PRINCIPAL,
        &new_policy,
        f.h.day(),
        b"change-lot-law",
        f.h.proposal(vec![], b"policy-description", EntryClass::ORIGINAL)
            .description,
    )
    .unwrap();
    let cx = f.h.ctx();
    let capability = Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap();
    let refusal =
        f.h.runtime
            .block_on(set_lot_policy_proposal(
                &mut f.h.db,
                &cx,
                &f.h.book,
                &capability,
                proposal.clone(),
                vec![],
            ))
            .unwrap()
            .unwrap_err();
    assert_eq!(refusal.exit, 7);
    assert_eq!(f.h.db.frontier().unwrap(), old_at);
    let digest = proposal.proposal_digest().unwrap();
    let approvals = vec![
        f.h.approve_digest(VId(70), digest).unwrap(),
        f.h.approve_digest(VId(71), digest).unwrap(),
    ];
    f.h.runtime
        .block_on(set_lot_policy_proposal(
            &mut f.h.db,
            &cx,
            &f.h.book,
            &capability,
            proposal,
            approvals,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        policy_at(&f.h.db, &f.h.book, f.inventory, old_at)
            .unwrap()
            .unwrap(),
        old_policy
    );
    // The new disposal has the acquisitions' old effective date, but is
    // governed by the latest recorded policy, not a caller-selected old law.
    let next = f.prepare(12, b"dispose-under-current-law").unwrap();
    assert_eq!(next.basis().law, LotLaw::Lifo);
    assert_eq!(next.outcome().total_relieved_cost, 40);
}

/// fa-r8zg.51: only a debit account holds lots, so a policy keeps an account's
/// normal side before anything is posted to it.
#[test]
fn a_lot_policy_keeps_the_side_of_an_account_nothing_is_posted_to() {
    let mut h = harness();
    let cx = h.ctx();
    let day = h.day();
    let capability = Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap();
    let spec = AccountSpec {
        code: "1450".into(),
        name: "Spare parts".into(),
        account_type: fa_model::AccountType::ASSET.0,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::AnyUnit,
        parent_code: None,
        limit: None,
    };
    let description = h.statement("open an inventory account", 71);
    let opened = h
        .runtime
        .block_on(open_account(
            &mut h.db,
            &cx,
            &h.book,
            &spec,
            day,
            None,
            PRINCIPAL,
            day,
            b"open-1450",
            description,
            &capability,
        ))
        .unwrap()
        .unwrap();
    let policy = LotPolicyRequest {
        principal: PRINCIPAL,
        policy: LotPolicy {
            account: opened.account_vid,
            law: LotLaw::Fifo,
            regime: AccountingRegime::UsGaap,
            rounding_law: RoundingLaw::HalfEven,
        },
        effective_date: day,
        idempotency_key: b"parts-policy".to_vec(),
        description: h.statement("govern the parts", 72),
        approvals: vec![],
    };
    h.runtime
        .block_on(set_lot_policy(&mut h.db, &cx, &h.book, &capability, policy))
        .unwrap()
        .unwrap();
    let head = h.db.frontier().unwrap();
    let description = h.statement("turn the parts account", 73);
    let refusal = h
        .runtime
        .block_on(correct_account_side(
            &mut h.db,
            &cx,
            &h.book,
            "1450",
            Side::Credit,
            PRINCIPAL,
            day,
            b"turn-1450",
            description,
            &capability,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (refusal.code, refusal.exit),
        (
            fa_journal::refusal::code::SIDE_IN_USE,
            fa_journal::refusal::exit::REFUSAL
        )
    );
    assert!(refusal.message.contains("a lot policy governs it"));
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn governed_inventory_rejects_unpaired_cost_adjustments() {
    let mut f = Fixture::new(LotLaw::Fifo);
    let proposal = f.h.proposal(
        vec![
            LegPayload::simple(Side::Debit, f.cost_offset, Amount::new(f.h.usd, 1)),
            LegPayload::simple(Side::Credit, f.inventory, Amount::new(f.h.usd, 1)),
        ],
        b"arbitrary-cost-plug",
        EntryClass::ORIGINAL,
    );
    let before = f.h.db.frontier().unwrap();
    assert_eq!(f.h.post(posting(proposal)).unwrap_err().code, "FA-REF-071");
    assert_eq!(f.h.db.frontier().unwrap(), before);
}

#[test]
fn missing_policy_projection_cannot_turn_a_governed_account_into_an_unrestricted_one() {
    let mut f = Fixture::new(LotLaw::Fifo);
    let mut fault = fgdb::WriteBatch::new(relation::IN_BOOK);
    fault.delete_vertex(fa_journal::chart::lots::policy_vid(
        f.h.book.book_id,
        f.inventory,
    ));
    f.h.write_raw(fault);
    let proposal = f.h.proposal(
        vec![
            LegPayload::simple(Side::Debit, f.cost_offset, Amount::new(f.h.usd, 1)),
            LegPayload::simple(Side::Credit, f.inventory, Amount::new(f.h.usd, 1)),
        ],
        b"damaged-policy-bypass",
        EntryClass::ORIGINAL,
    );
    let before = f.h.db.frontier().unwrap();
    let cx = f.h.ctx();
    let result = prepare_post(&mut f.h.db, &cx, &f.h.book, posting(proposal));
    assert!(matches!(result, Err(KernelError::Corrupt(_))));
    assert_eq!(f.h.db.frontier().unwrap(), before);
}

/// A seeded splitmix64 stream, so a failing history replays from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }

    /// Uniform in `1..=max`.
    fn upto(&mut self, max: i128) -> i128 {
        let draw = self.next() % u64::try_from(max).unwrap();
        i128::from(draw).checked_add(1).unwrap()
    }
}

/// One acquisition as the test models it: what was bought and what is still
/// open. The laws that relieve lot by lot move the open amounts by the
/// oracle's relief. WeightedAverage relieves a pool, so the oracle fixes only
/// its totals and the lots follow the slices the kernel made of them.
struct ModelLot {
    entry: EntryRef,
    day: DateDay,
    recorded: u64,
    bought: (i128, i128),
    open: (i128, i128),
}

/// A posted disposal the history may later reverse.
struct ModelDisposal {
    proposal: EntryPayload,
    entry: EntryRef,
    relief: Vec<(usize, i128, i128)>,
    pooled: (i128, i128),
}

struct History {
    f: Fixture,
    law: LotLaw,
    lots: Vec<ModelLot>,
    live: Vec<ModelDisposal>,
    pool: (i128, i128),
}

impl History {
    fn new(law: LotLaw) -> Self {
        let f = Fixture::new(law);
        let mut history = Self {
            law,
            lots: Vec::new(),
            live: Vec::new(),
            pool: (0, 0),
            f,
        };
        for (entry, cost) in history.f.acquisitions.into_iter().zip([100, 20]) {
            history.bought(entry, 10, cost);
        }
        history
    }

    fn bought(&mut self, entry: EntryRef, quantity: i128, cost: i128) {
        let at = self.f.h.db.frontier().unwrap();
        let (stored, recorded) = fa_journal::post::read_entry_at(&self.f.h.db, entry.vid, at)
            .unwrap()
            .unwrap();
        self.lots.push(ModelLot {
            entry,
            day: stored.proposal.effective_date,
            recorded: recorded.0,
            bought: (quantity, cost),
            open: (quantity, cost),
        });
        self.pool = (
            self.pool.0.checked_add(quantity).unwrap(),
            self.pool.1.checked_add(cost).unwrap(),
        );
    }

    /// What was on hand on `day`: the open part of every lot bought by then.
    fn on_hand(&self, day: DateDay) -> (i128, i128) {
        self.lots
            .iter()
            .filter(|lot| lot.day <= day)
            .fold((0, 0), |sum, lot| {
                (
                    sum.0.checked_add(lot.open.0).unwrap(),
                    sum.1.checked_add(lot.open.1).unwrap(),
                )
            })
    }

    /// The latest standing disposal dated after `day` that took goods which
    /// were on hand on `day`.
    fn in_the_way(&self, day: DateDay) -> Option<(DateDay, VId)> {
        self.live
            .iter()
            .filter(|sale| {
                sale.proposal.effective_date > day
                    && sale
                        .relief
                        .iter()
                        .any(|&(index, _, _)| self.lots[index].day <= day)
            })
            .map(|sale| (sale.proposal.effective_date, sale.entry.vid))
            .max()
    }

    fn reference_lot(
        &self,
        entry_id: u128,
        day: DateDay,
        recorded: u64,
        open: (i128, i128),
    ) -> RefLot {
        RefLot {
            entry_id,
            ordinal: 0,
            effective_day: day.0,
            recorded_seq: recorded,
            quantity_unit: self.f.share.0,
            open_quantity: open.0,
            cost_unit: self.f.h.usd.0,
            open_cost: open.1,
        }
    }

    /// The oracle's relief for `quantity` on `day`: the lots on hand then one
    /// by one, or for WeightedAverage all of them as one lot, which is the
    /// law's definition (pooled cost times quantity over pooled quantity, the
    /// remainder in full on exhaustion).
    fn oracle(
        &self,
        day: DateDay,
        quantity: i128,
        targets: &[usize],
    ) -> (i128, Vec<(usize, i128, i128)>) {
        if self.law == LotLaw::WeightedAverage {
            let pooled = self.reference_lot(0, day, 0, self.on_hand(day));
            let outcome = relieve_lots_oracle(
                &[pooled],
                self.f.share.0,
                quantity,
                self.law.name(),
                Some("US-GAAP"),
                RefRounding::HalfEven,
                &[],
            )
            .unwrap();
            return (outcome.total_cost, Vec::new());
        }
        let reference = self
            .lots
            .iter()
            .filter(|lot| lot.open.0 > 0 && lot.day <= day)
            .map(|lot| self.reference_lot(lot.entry.vid.0, lot.day, lot.recorded, lot.open))
            .collect::<Vec<_>>();
        let explicit = targets
            .iter()
            .map(|&index| (self.lots[index].entry.vid.0, 0))
            .collect::<Vec<_>>();
        let outcome = relieve_lots_oracle(
            &reference,
            self.f.share.0,
            quantity,
            self.law.name(),
            Some("US-GAAP"),
            RefRounding::HalfEven,
            &explicit,
        )
        .unwrap();
        let mut relief = outcome
            .slices
            .iter()
            .filter(|slice| slice.quantity_relieved != 0 || slice.cost_relieved != 0)
            .map(|slice| {
                let index = self
                    .lots
                    .iter()
                    .position(|lot| lot.entry.vid.0 == slice.entry_id)
                    .unwrap();
                (index, slice.quantity_relieved, slice.cost_relieved)
            })
            .collect::<Vec<_>>();
        relief.sort_unstable();
        (outcome.total_cost, relief)
    }

    /// Prepares a disposal, checks the kernel's derivation against the
    /// oracle, posts it and moves the model.
    fn dispose(
        &mut self,
        day: DateDay,
        quantity: i128,
        targets: Vec<usize>,
        key: &str,
        context: &str,
    ) {
        let mut request = self.f.request(quantity);
        request.specific_ids = targets
            .iter()
            .map(|&index| (self.lots[index].entry, 0))
            .collect();
        let (total, relief) = self.oracle(day, quantity, &targets);
        let prepared = self.f.prepare_on(day, &request, key.as_bytes());
        assert!(
            prepared.is_ok(),
            "{context}: prepare refused {:?}",
            prepared.as_ref().err()
        );
        let prepared = prepared.unwrap();
        let outcome = prepared.outcome().clone();
        assert_eq!(outcome.law, self.law, "{context}");
        assert_eq!(outcome.requested_quantity, quantity, "{context}");
        // The open lots the law considers: SpecificId's selected targets,
        // every lot on hand that day (WeightedAverage's pool) otherwise.
        let considered = if self.law == LotLaw::SpecificId {
            targets.iter().fold((0_i128, 0_i128), |sum, &index| {
                let open = self.lots[index].open;
                (
                    sum.0.checked_add(open.0).unwrap(),
                    sum.1.checked_add(open.1).unwrap(),
                )
            })
        } else {
            self.on_hand(day)
        };
        assert_eq!(
            (outcome.total_open_quantity, outcome.total_open_cost),
            considered,
            "{context}: open lots the law considers"
        );
        assert_eq!(outcome.total_relieved_cost, total, "{context}");
        let mut derived = outcome
            .slices
            .iter()
            .filter(|slice| slice.relieved_quantity != 0 || slice.relieved_cost != 0)
            .map(|slice| {
                let index = self
                    .lots
                    .iter()
                    .position(|lot| lot.entry.vid.0 == slice.entry_id)
                    .unwrap();
                (index, slice.relieved_quantity, slice.relieved_cost)
            })
            .collect::<Vec<_>>();
        derived.sort_unstable();
        let relief = if self.law == LotLaw::WeightedAverage {
            let sum = derived.iter().fold((0_i128, 0_i128), |sum, slice| {
                (
                    sum.0.checked_add(slice.1).unwrap(),
                    sum.1.checked_add(slice.2).unwrap(),
                )
            });
            assert_eq!(sum, (quantity, total), "{context}: pooled relief");
            derived
        } else {
            assert_eq!(derived, relief, "{context}: per-lot relief");
            relief
        };
        for &(index, _, _) in &relief {
            assert!(
                self.lots[index].day <= day,
                "{context}: relieved goods bought after the sale"
            );
        }
        let proposal = prepared.into_proposal();
        let posted = self.f.h.post(posting(proposal.clone())).unwrap();
        assert!(matches!(posted, Posted::Committed { .. }), "{context}");
        for &(index, q, c) in &relief {
            let lot = &mut self.lots[index];
            lot.open = (
                lot.open.0.checked_sub(q).unwrap(),
                lot.open.1.checked_sub(c).unwrap(),
            );
        }
        self.pool = (
            self.pool.0.checked_sub(quantity).unwrap(),
            self.pool.1.checked_sub(total).unwrap(),
        );
        self.live.push(ModelDisposal {
            proposal,
            entry: posted.entry_ref(),
            relief,
            pooled: (quantity, total),
        });
    }

    fn reverse(&mut self, index: usize, key: &str, context: &str) {
        let disposal = self.live.remove(index);
        let reversal = undo(&disposal.proposal, disposal.entry, key.as_bytes());
        let posted = self.f.h.post(posting(reversal)).unwrap();
        assert!(matches!(posted, Posted::Committed { .. }), "{context}");
        for (index, q, c) in disposal.relief {
            let lot = &mut self.lots[index];
            lot.open = (
                lot.open.0.checked_add(q).unwrap(),
                lot.open.1.checked_add(c).unwrap(),
            );
        }
        self.pool = (
            self.pool.0.checked_add(disposal.pooled.0).unwrap(),
            self.pool.1.checked_add(disposal.pooled.1).unwrap(),
        );
    }

    /// The book's recorded applications against the model: every lot's, and
    /// the totals.
    fn check_applications(&self, context: &str) {
        let mut applied = (0_i128, 0_i128);
        let mut bought = (0_i128, 0_i128);
        for lot in &self.lots {
            let quantity = self.f.h.applied_to(lot.entry.vid, 0);
            let cost = self.f.h.applied_to(lot.entry.vid, 2);
            assert_eq!(
                (quantity, cost),
                (
                    lot.bought.0.checked_sub(lot.open.0).unwrap(),
                    lot.bought.1.checked_sub(lot.open.1).unwrap()
                ),
                "{context}: applications to lot {:032x}",
                lot.entry.vid.0
            );
            applied = (
                applied.0.checked_add(quantity).unwrap(),
                applied.1.checked_add(cost).unwrap(),
            );
            bought = (
                bought.0.checked_add(lot.bought.0).unwrap(),
                bought.1.checked_add(lot.bought.1).unwrap(),
            );
        }
        assert_eq!(
            (
                bought.0.checked_sub(applied.0).unwrap(),
                bought.1.checked_sub(applied.1).unwrap()
            ),
            self.pool,
            "{context}: open pool"
        );
    }

    /// SpecificId selections for `quantity`: lots on hand on `day` in a seeded
    /// order until they cover it. Other laws take none.
    fn targets(&self, rng: &mut Rng, day: DateDay, quantity: i128) -> Vec<usize> {
        if self.law != LotLaw::SpecificId {
            return Vec::new();
        }
        let mut candidates = (0..self.lots.len())
            .filter(|&index| self.lots[index].open.0 > 0 && self.lots[index].day <= day)
            .collect::<Vec<_>>();
        for last in (1..candidates.len()).rev() {
            let pick = rng.below(last + 1);
            candidates.swap(last, pick);
        }
        let mut covered = 0_i128;
        let mut targets = Vec::new();
        for index in candidates {
            if covered >= quantity {
                break;
            }
            covered = covered.checked_add(self.lots[index].open.0).unwrap();
            targets.push(index);
        }
        targets
    }
}

#[test]
fn lot_relief_matches_reference_over_generated_histories() {
    for law in [
        LotLaw::Fifo,
        LotLaw::Lifo,
        LotLaw::WeightedAverage,
        LotLaw::SpecificId,
    ] {
        for seed in [3_u64, 0x51ed_2701, 0x9812_73bb, 0xc0ff_ee11] {
            let mut rng = Rng(seed);
            let mut history = History::new(law);
            let tag = format!("{}-{seed:x}", law.name());
            for step in 0..14 {
                let context = format!("{} seed {seed:#x} step {step}", law.name());
                let action = rng.next() % 8;
                if (3..=6).contains(&action) && history.pool.0 > 0 {
                    let day = history.f.h.day();
                    let quantity = rng.upto(history.pool.0);
                    let targets = history.targets(&mut rng, day, quantity);
                    history.dispose(
                        day,
                        quantity,
                        targets,
                        &format!("{tag}-{step}-dispose"),
                        &context,
                    );
                } else if action == 7 && !history.live.is_empty() {
                    let index = rng.below(history.live.len());
                    history.reverse(index, &format!("{tag}-{step}-reverse"), &context);
                } else {
                    let (quantity, cost) = (rng.upto(12), rng.upto(999));
                    let key = format!("{tag}-{step}-buy");
                    let entry = history.f.buy(key.as_bytes(), quantity, cost);
                    history.bought(entry, quantity, cost);
                }
                history.check_applications(&context);
            }
            // Relieving every open unit relieves exactly the open cost, so
            // over the whole history each lot gives up all it was bought at.
            let context = format!("{} seed {seed:#x} exhaustion", law.name());
            if history.pool.0 > 0 {
                let (day, remaining) = (history.f.h.day(), history.pool);
                let targets = history.targets(&mut rng, day, remaining.0);
                history.dispose(
                    day,
                    remaining.0,
                    targets,
                    &format!("{tag}-exhaust"),
                    &context,
                );
                assert_eq!(history.live.last().unwrap().pooled, remaining, "{context}");
            }
            history.check_applications(&context);
            for lot in &history.lots {
                assert_eq!(
                    (
                        history.f.h.applied_to(lot.entry.vid, 0),
                        history.f.h.applied_to(lot.entry.vid, 2)
                    ),
                    lot.bought,
                    "{context}: lot {:032x} fully relieved",
                    lot.entry.vid.0
                );
            }
        }
    }
}

/// Purchases and sales are entered in one order and dated in another.
#[test]
fn out_of_order_lot_relief_matches_reference_over_generated_histories() {
    let (mut later_goods_left_out, mut refused) = (0, 0);
    for law in [
        LotLaw::Fifo,
        LotLaw::Lifo,
        LotLaw::WeightedAverage,
        LotLaw::SpecificId,
    ] {
        for seed in [7_u64, 0x2bad_5eed, 0xfeed_f00d] {
            let mut rng = Rng(seed);
            let mut history = History::new(law);
            let tag = format!("{}-dated-{seed:x}", law.name());
            for step in 0..18 {
                let context = format!("{} seed {seed:#x} step {step}", law.name());
                let action = rng.next() % 8;
                let day = history
                    .f
                    .h
                    .day()
                    .add_days(i32::try_from(rng.below(17)).unwrap())
                    .unwrap();
                let on_hand = history.on_hand(day).0;
                if (3..=6).contains(&action)
                    && let Some((later, entry)) = history.in_the_way(day)
                {
                    let before = history.f.h.db.frontier().unwrap();
                    let refusal = history
                        .f
                        .prepare_on(day, &history.f.request(1), b"in-the-way")
                        .unwrap_err();
                    assert_eq!(refusal.code, fa_journal::refusal::code::SETTLE_SHAPE);
                    assert_eq!(
                        named_in_the_way(&refusal),
                        Some((format!("{:032x}", entry.0), later.render())),
                        "{context}: {}",
                        refusal.message
                    );
                    assert_eq!(history.f.h.db.frontier().unwrap(), before, "{context}");
                    refused += 1;
                } else if (3..=6).contains(&action) && on_hand > 0 {
                    later_goods_left_out +=
                        usize::from(history.lots.iter().any(|lot| lot.day > day));
                    let quantity = rng.upto(on_hand);
                    let targets = history.targets(&mut rng, day, quantity);
                    let key = format!("{tag}-{step}-dispose");
                    history.dispose(day, quantity, targets, &key, &context);
                } else if action == 7 && !history.live.is_empty() {
                    let index = rng.below(history.live.len());
                    history.reverse(index, &format!("{tag}-{step}-reverse"), &context);
                } else {
                    let (quantity, cost) = (rng.upto(12), rng.upto(999));
                    let key = format!("{tag}-{step}-buy");
                    let entry = history.f.buy_on(day, key.as_bytes(), quantity, cost);
                    history.bought(entry, quantity, cost);
                }
                history.check_applications(&context);
            }
        }
    }
    // Both situations this test is about must really have come up.
    assert!(
        later_goods_left_out >= 12 && refused >= 12,
        "{later_goods_left_out} sales before a later purchase, {refused} before a later sale"
    );
}

#[test]
fn a_disposal_draws_only_on_goods_on_hand_on_its_date() {
    // On hand on 15 March: 10 bought for 100, then 10 bought for 20. The
    // purchase of the 20th is entered before the sale of the 18th.
    for (law, cost) in [
        (LotLaw::Fifo, 104),
        (LotLaw::Lifo, 40),
        (LotLaw::WeightedAverage, 72),
        (LotLaw::SpecificId, 40),
    ] {
        let mut f = Fixture::new(law);
        let later = f.buy_on(march(20), b"bought-later", 10, 500);
        let mut request = f.request(12);
        if law == LotLaw::SpecificId {
            // Naming goods that were not there yet is refused.
            request.specific_ids = vec![(f.acquisitions[1], 0), (later, 0)];
            let refusal = f.prepare_on(march(18), &request, b"not-yet").unwrap_err();
            assert!(
                refusal.message.contains("dated after this disposal"),
                "{}",
                refusal.message
            );
            request.specific_ids = vec![(f.acquisitions[1], 0), (f.acquisitions[0], 0)];
        }
        let prepared = f.prepare_on(march(18), &request, b"sale").unwrap();
        assert_eq!(prepared.outcome().total_relieved_cost, cost, "{law:?}");
        f.h.post(posting(prepared.into_proposal())).unwrap();
        assert_eq!(f.h.applied_to(later.vid, 0), 0, "{law:?}");
        assert_eq!(f.h.applied_to(later.vid, 2), 0, "{law:?}");
        if law == LotLaw::SpecificId {
            continue;
        }

        // 8 are left on the 18th. The 10 of the 20th do not cover a shortage
        // then, and do from the 20th on.
        let short = f
            .prepare_on(march(18), &f.request(9), b"short")
            .unwrap_err();
        assert!(
            short
                .message
                .contains("only 0.000008 SHARE is open on 2026-03-18"),
            "{law:?}: {}",
            short.message
        );
        f.sell_on(march(20), 9, b"covered");
    }
}

#[test]
fn a_later_relief_blocks_an_earlier_disposal_until_it_is_reversed() {
    let mut f = Fixture::new(LotLaw::Fifo);
    let (later, later_ref) = f.sell_on(march(25), 5, b"sale-of-the-25th");
    let before = f.h.db.frontier().unwrap();
    let refusal = f
        .prepare_on(march(18), &f.request(5), b"sale-of-the-18th")
        .unwrap_err();
    assert_eq!(refusal.exit, exit::REFUSAL);
    let id = format!("{:032x}", later_ref.vid.0);
    assert_eq!(
        named_in_the_way(&refusal),
        Some((id.clone(), "2026-03-25".into()))
    );
    assert!(
        refusal.message.contains("2026-03-18") && refusal.message.contains(&id),
        "{}",
        refusal.message
    );
    assert!(
        refusal.fix.starts_with(&format!("`fa entry show {id}`"))
            && refusal.fix.contains("reverse every relief"),
        "{}",
        refusal.fix
    );
    assert_eq!(f.h.db.frontier().unwrap(), before);

    // The way out it names: reverse the later sale, enter both in date order.
    f.h.post(posting(undo(&later, later_ref, b"undo-the-25th")))
        .unwrap();
    f.sell_on(march(18), 5, b"sale-of-the-18th");
    f.sell_on(march(25), 5, b"sale-of-the-25th-again");
    assert_eq!(f.h.applied_to(f.acquisitions[0].vid, 0), 10);

    // A purchase undone on the 22nd still stood on the 18th, so what was on
    // hand then cannot be read from today's lots.
    let mut f = Fixture::new(LotLaw::Fifo);
    let entry = fa_journal::post::read_entry(&f.h.db, f.acquisitions[1].vid)
        .unwrap()
        .unwrap()
        .0
        .proposal;
    let mut undone = undo(&entry, f.acquisitions[1], b"undo-a-purchase");
    undone.effective_date = march(22);
    let undone = f.h.post(posting(undone)).unwrap().entry_ref();
    let refusal = f
        .prepare_on(march(18), &f.request(1), b"before-the-undo")
        .unwrap_err();
    assert_eq!(
        named_in_the_way(&refusal),
        Some((format!("{:032x}", undone.vid.0), "2026-03-22".into()))
    );
    assert!(
        refusal
            .message
            .contains(&format!("{:032x}", f.acquisitions[1].vid.0)),
        "{}",
        refusal.message
    );
    f.sell_on(march(22), 10, b"after-the-undo");
}

#[test]
fn dimensioned_lot_relief_keeps_entities_and_cost_centers_separate_through_undo_and_retry() {
    for law in [LotLaw::Fifo, LotLaw::WeightedAverage, LotLaw::SpecificId] {
        let mut f = Fixture::dimensioned(law);
        let mut first = f.request(6);
        if law == LotLaw::SpecificId {
            first.specific_ids = vec![(f.acquisitions[0], 0)];
        }
        let before = f.h.db.frontier().unwrap();
        let prepared = f.prepare_request(&first, b"north-disposal").unwrap();
        assert_eq!(f.h.db.frontier().unwrap(), before);
        assert_eq!(prepared.outcome().total_relieved_cost, 60);
        assert!(
            prepared
                .proposal()
                .legs
                .iter()
                .all(|leg| leg.dimension_set == f.dimensions[0])
        );
        let posted = f.h.post(posting(prepared.proposal().clone())).unwrap();
        assert_eq!(f.h.applied_to(f.acquisitions[0].vid, 0), 6);
        assert_eq!(f.h.applied_to(f.acquisitions[0].vid, 2), 60);
        assert_eq!(f.h.applied_to(f.acquisitions[1].vid, 0), 0);
        assert_eq!(f.h.applied_to(f.acquisitions[1].vid, 2), 0);

        let mut second = f.request(6);
        second.dimensions = f.dimensions[1].clone();
        if law == LotLaw::SpecificId {
            second.specific_ids = vec![(f.acquisitions[1], 0)];
        }
        let south = f.prepare_request(&second, b"south-disposal").unwrap();
        assert_eq!(south.outcome().total_relieved_cost, 12);
        f.h.post(posting(south.into_proposal())).unwrap();
        assert_eq!(f.h.applied_to(f.acquisitions[1].vid, 0), 6);
        assert_eq!(f.h.applied_to(f.acquisitions[1].vid, 2), 12);

        let at = f.h.db.frontier().unwrap();
        let retry = f.prepare_request(&first, b"north-disposal").unwrap();
        assert_eq!(retry, prepared);
        assert_eq!(
            f.h.post(posting(retry.into_proposal()))
                .unwrap()
                .entry_ref(),
            posted.entry_ref(),
        );
        assert_eq!(f.h.db.frontier().unwrap(), at);
        let reversal = undo(
            prepared.proposal(),
            posted.entry_ref(),
            b"undo-north-disposal",
        );
        f.h.post(posting(reversal)).unwrap();
        assert_eq!(f.h.applied_to(f.acquisitions[0].vid, 0), 0);
        assert_eq!(f.h.applied_to(f.acquisitions[0].vid, 2), 0);
        assert_eq!(f.h.applied_to(f.acquisitions[1].vid, 0), 6);
        assert_eq!(f.h.applied_to(f.acquisitions[1].vid, 2), 12);
        assert_eq!(
            f.prepare_request(&first, b"north-after-undo")
                .unwrap()
                .outcome()
                .total_relieved_cost,
            60,
        );
        let mut partial = first;
        partial.dimensions.truncate(1);
        assert!(f.prepare_request(&partial, b"partial-partition").is_err());
        partial.dimensions.clear();
        assert!(
            f.prepare_request(&partial, b"unqualified-partition")
                .is_err()
        );
    }
}

#[test]
fn dimensioned_acquisitions_pair_costs_by_partition_and_refuse_cross_partition_sources() {
    let mut f = Fixture::dimensioned(LotLaw::SpecificId);
    let mut legs = vec![
        LegPayload::simple(Side::Debit, f.inventory, Amount::new(f.share, 2)),
        LegPayload::simple(Side::Credit, f.quantity_offset, Amount::new(f.share, 2)),
        LegPayload::simple(Side::Debit, f.inventory, Amount::new(f.share, 3)),
        LegPayload::simple(Side::Credit, f.quantity_offset, Amount::new(f.share, 3)),
        // The south cost deliberately precedes the north cost.
        LegPayload::simple(Side::Debit, f.inventory, Amount::new(f.h.usd, 90)),
        LegPayload::simple(Side::Credit, f.h.cash, Amount::new(f.h.usd, 90)),
        LegPayload::simple(Side::Debit, f.inventory, Amount::new(f.h.usd, 10)),
        LegPayload::simple(Side::Credit, f.h.cash, Amount::new(f.h.usd, 10)),
    ];
    for (leg, partition) in legs.iter_mut().zip([0, 0, 1, 1, 1, 1, 0, 0]) {
        leg.dimension_set = f.dimensions[partition].clone();
    }
    let acquisition =
        f.h.proposal(legs, b"mixed-acquisition", EntryClass::ORIGINAL);
    let mut mismatched = acquisition.clone();
    mismatched.idempotency_key = b"mismatched-acquisition".to_vec();
    // Preserve the legal entity and every monetary balance. Only the cost
    // center differs, so ordinary balance law cannot establish the pairing.
    for leg in &mut mismatched.legs[6..8] {
        leg.dimension_set[1] = f.dimensions[1][1];
    }
    let before = f.h.db.frontier().unwrap();
    let refusal = f.h.post(posting(mismatched)).unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::SETTLE_SHAPE);
    assert!(refusal.message.contains("identical complete dimensions"));
    assert_eq!(f.h.db.frontier().unwrap(), before);
    let acquired = f.h.post(posting(acquisition)).unwrap().entry_ref();

    let mut request = f.request(1);
    request.specific_ids = vec![(acquired, 0)];
    let prepared = f.prepare_request(&request, b"mixed-north-relief").unwrap();
    assert_eq!(prepared.outcome().total_relieved_cost, 5);
    assert_eq!(prepared.proposal().legs[2].settles[0].ordinal, 6);
    let mut cross_partition = request.clone();
    cross_partition.specific_ids[0].1 = 2;
    let at = f.h.db.frontier().unwrap();
    assert!(
        f.prepare_request(&cross_partition, b"wrong-selected-partition")
            .is_err()
    );
    let mut forged = prepared.proposal().clone();
    for leg in &mut forged.legs {
        leg.dimension_set = f.dimensions[1].clone();
    }
    assert!(f.h.post(posting(forged)).is_err());
    assert_eq!(f.h.db.frontier().unwrap(), at);
    assert_eq!(f.h.applied_to(acquired.vid, 0), 0);
    assert_eq!(f.h.applied_to(acquired.vid, 6), 0);
    f.h.post(posting(prepared.into_proposal())).unwrap();
    assert_eq!(f.h.applied_to(acquired.vid, 0), 1);
    assert_eq!(f.h.applied_to(acquired.vid, 6), 5);
    assert_eq!(f.h.applied_to(acquired.vid, 2), 0);
    assert_eq!(f.h.applied_to(acquired.vid, 4), 0);

    request.dimensions = f.dimensions[1].clone();
    request.specific_ids[0].1 = 2;
    let south = f.prepare_request(&request, b"mixed-south-relief").unwrap();
    assert_eq!(south.outcome().total_relieved_cost, 30);
    assert_eq!(south.proposal().legs[2].settles[0].ordinal, 4);
}

// Lot policies participate in the common successful-intent key namespace.

fn lot_policy_key_harness() -> Harness {
    let mut h = harness();
    let account = AccountSpec {
        code: "1400".into(),
        name: "Inventory".into(),
        account_type: fa_model::AccountType::ASSET.0,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::AnyUnit,
        parent_code: None,
        limit: None,
    };
    let cx = h.ctx();
    let day = h.day();
    let description = h.statement("Lot account", 111);
    h.runtime
        .block_on(install_chart(
            &mut h.db,
            &cx,
            &h.book,
            &[account],
            PRINCIPAL,
            day,
            b"lot-key-chart",
            description,
            &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        ))
        .unwrap()
        .unwrap();
    h
}

fn lot_policy_key_request(h: &Harness, key: &[u8]) -> LotPolicyRequest {
    LotPolicyRequest {
        principal: PRINCIPAL,
        policy: LotPolicy {
            account: account_vid(h.book.book_id, "1400"),
            law: LotLaw::Fifo,
            regime: AccountingRegime::UsGaap,
            rounding_law: RoundingLaw::HalfEven,
        },
        effective_date: h.day(),
        idempotency_key: key.to_vec(),
        description: h.statement("Lot policy", 112),
        approvals: Vec::new(),
    }
}

fn record_key_policy(
    h: &mut Harness,
    request: &LotPolicyRequest,
) -> Result<fa_journal::chart::lots::LotPolicyRecorded, Refusal> {
    let cx = h.ctx();
    h.runtime
        .block_on(set_lot_policy(
            &mut h.db,
            &cx,
            &h.book,
            &Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap(),
            request.clone(),
        ))
        .expect("lot-policy kernel")
}

fn lot_policy_outcome(h: &Harness, request: &LotPolicyRequest) -> VId {
    fa_model::intent_outcome_vid(
        h.book.book_id,
        &request.principal.0.to_le_bytes(),
        &request.idempotency_key,
    )
}

#[test]
fn lot_policy_keys_conflict_with_posting_families_in_both_orders() {
    for family in ["original", "reversal", "resolution", "batch"] {
        for policy_first in [false, true] {
            let mut h = lot_policy_key_harness();
            let source = h.proposal(h.rent_legs(100), b"lot-key-source", EntryClass::ORIGINAL);
            let target = h.post(h.request(source, &["post"])).unwrap().entry_ref();
            let pending = h.pending(h.rent_legs(200), b"lot-key-hold");
            let hold = h.post(h.request(pending, &["post"])).unwrap().entry_ref();
            let key = b"shared-lot-policy-key";
            let request = lot_policy_key_request(&h, key);
            if policy_first {
                record_key_policy(&mut h, &request).unwrap();
            }
            let before = h.db.frontier().unwrap();
            let vertices = h.db.vertices().unwrap();
            let result = match family {
                "original" => {
                    let proposal = h.proposal(h.rent_legs(300), key, EntryClass::ORIGINAL);
                    h.post(h.request(proposal, &["post"])).map(|_| ())
                }
                "reversal" => {
                    let proposal = h.reversal_of_entry(target, key);
                    h.post(h.request(proposal, &["post"])).map(|_| ())
                }
                "resolution" => {
                    let proposal = h.resolution_posts(hold, h.rent_legs(150), vec![0, 1], key);
                    h.post(h.request(proposal, &["post"])).map(|_| ())
                }
                "batch" => {
                    let member = h.proposal(
                        h.rent_legs(300),
                        b"lot-key-batch-member",
                        EntryClass::ORIGINAL,
                    );
                    h.post_batch(h.batch(key, vec![member])).map(|_| ())
                }
                _ => unreachable!(),
            };
            if policy_first {
                let refusal = result.unwrap_err();
                assert_eq!((refusal.code, refusal.exit), ("FA-REF-032", 6), "{family}");
                assert_eq!(h.db.frontier().unwrap(), before);
                assert_eq!(h.db.vertices().unwrap(), vertices);
            } else {
                result.unwrap();
                let before = h.db.frontier().unwrap();
                let vertices = h.db.vertices().unwrap();
                let refusal = record_key_policy(&mut h, &request).unwrap_err();
                assert_eq!((refusal.code, refusal.exit), ("FA-REF-032", 6), "{family}");
                assert_eq!(h.db.frontier().unwrap(), before);
                assert_eq!(h.db.vertices().unwrap(), vertices);
            }
        }
    }
    // A different SchemaControl at the normal identity is also a conflict,
    // rather than corruption while decoding it as a lot-policy body.
    let mut h = lot_policy_key_harness();
    let request = lot_policy_key_request(&h, b"lot-key-chart");
    let before = h.db.frontier().unwrap();
    let vertices = h.db.vertices().unwrap();
    let refusal = record_key_policy(&mut h, &request).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-032", 6));
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), vertices);
}

#[test]
fn lot_policy_claims_publish_with_policy_state_and_retries_stay_immutable() {
    use fa_journal::chart::lots::LotPolicyRecorded;
    use fa_model::symbols::label;

    let mut h = lot_policy_key_harness();
    let request = lot_policy_key_request(&h, b"claimed-lot-policy");
    let before = h.db.frontier().unwrap();
    let count = h.db.vertices().unwrap().len();
    let edges = h.db.edges_at(before).unwrap().len();
    let recorded = record_key_policy(&mut h, &request).unwrap();
    assert!(!recorded.already_recorded);
    assert_eq!(recorded.recorded_at.0, before.0 + 1);
    assert_eq!(h.db.vertices().unwrap().len(), count + 4);
    assert_eq!(h.db.edges_at(recorded.recorded_at).unwrap().len(), edges);
    let entry = h.db.vertex(recorded.entry.vid).unwrap().unwrap();
    let claim =
        h.db.vertex(lot_policy_outcome(&h, &request))
            .unwrap()
            .unwrap();
    assert_eq!(claim.labels, vec![label::INTENT_OUTCOME]);
    assert_eq!(claim.created_at, entry.created_at);
    assert_eq!(
        fa_journal::rows::prop(&claim, property::TARGET_REF),
        Some(&CanonicalScalar::bytes(recorded.entry.vid.0.to_le_bytes().to_vec()).unwrap())
    );
    let original_policy = policy_at(&h.db, &h.book, request.policy.account, recorded.recorded_at)
        .unwrap()
        .unwrap();
    assert_eq!(original_policy.entry, recorded.entry);
    assert_eq!(original_policy.policy, request.policy);

    let mut changed = request.clone();
    changed.idempotency_key = b"changed-claimed-lot-policy".to_vec();
    changed.policy.law = LotLaw::Lifo;
    let proposal = lot_policy_proposal(
        &h.book,
        changed.principal,
        &changed.policy,
        changed.effective_date,
        &changed.idempotency_key,
        changed.description.clone(),
    )
    .unwrap();
    let digest = proposal.proposal_digest().unwrap();
    changed.approvals = vec![
        h.approve_digest(VId(70), digest).unwrap(),
        h.approve_digest(VId(71), digest).unwrap(),
    ];
    let before = h.db.frontier().unwrap();
    let count = h.db.vertices().unwrap().len();
    let edges = h.db.edges_at(before).unwrap().len();
    let updated = record_key_policy(&mut h, &changed).unwrap();
    assert_eq!(updated.recorded_at.0, before.0 + 1);
    assert_eq!(h.db.vertices().unwrap().len(), count + 2);
    assert_eq!(h.db.edges_at(updated.recorded_at).unwrap().len(), edges);
    let changed_claim =
        h.db.vertex(lot_policy_outcome(&h, &changed))
            .unwrap()
            .unwrap();
    assert_eq!(changed_claim.created_at, updated.recorded_at);
    assert_eq!(
        policy_at(&h.db, &h.book, request.policy.account, recorded.recorded_at)
            .unwrap()
            .unwrap(),
        original_policy
    );
    assert_eq!(
        policy_at(&h.db, &h.book, request.policy.account, updated.recorded_at)
            .unwrap()
            .unwrap()
            .policy,
        changed.policy
    );

    let before = h.db.frontier().unwrap();
    let vertices = h.db.vertices().unwrap();
    let expected = LotPolicyRecorded {
        already_recorded: true,
        ..recorded
    };
    assert_eq!(record_key_policy(&mut h, &request).unwrap(), expected);
    let mut resealed = request.clone();
    resealed.description = h.statement("Lot policy", 113);
    assert_eq!(record_key_policy(&mut h, &resealed).unwrap(), expected);
    assert_eq!(
        record_key_policy(&mut h, &changed).unwrap(),
        LotPolicyRecorded {
            already_recorded: true,
            ..updated
        }
    );
    for mismatch in [
        LotPolicyRequest {
            effective_date: DateDay::from_ymd(2026, 3, 16).unwrap(),
            ..request.clone()
        },
        LotPolicyRequest {
            description: h.statement("Different lot policy request", 114),
            ..request.clone()
        },
        LotPolicyRequest {
            policy: changed.policy.clone(),
            ..request.clone()
        },
        LotPolicyRequest {
            approvals: Vec::new(),
            ..changed
        },
    ] {
        let refusal = record_key_policy(&mut h, &mismatch).unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-032", 6));
    }
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), vertices);
    assert_eq!(h.db.vertex(expected.entry.vid).unwrap().unwrap(), entry);
    assert_eq!(h.db.vertex(claim.vid).unwrap().unwrap(), claim);
}

#[test]
fn lot_policy_retry_rejects_deleted_or_rewritten_atomic_claims() {
    for fault in [
        "delete-claim",
        "retarget-claim",
        "restore-claim",
        "restore-entry",
    ] {
        let mut h = lot_policy_key_harness();
        let request = lot_policy_key_request(&h, b"intact-lot-policy");
        let recorded = record_key_policy(&mut h, &request).unwrap();
        let outcome = lot_policy_outcome(&h, &request);
        let victim = if fault == "restore-entry" {
            recorded.entry.vid
        } else {
            outcome
        };
        let original = h.db.vertex(victim).unwrap().unwrap();
        let mut damage = fgdb::WriteBatch::new(relation::IN_BOOK);
        match fault {
            "delete-claim" => {
                assert!(
                    h.db.vertex_at(outcome, recorded.recorded_at)
                        .unwrap()
                        .is_some()
                );
                damage.delete_vertex(outcome);
            }
            "retarget-claim" => {
                damage.set_vertex_property(
                    outcome,
                    property::TARGET_REF,
                    Some(CanonicalScalar::bytes(VId(0xfeed).0.to_le_bytes().to_vec()).unwrap()),
                );
            }
            _ => {
                damage.set_vertex_property(
                    victim,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(vec![0xff]).unwrap()),
                );
            }
        }
        h.write_raw(damage);
        if fault.starts_with("restore-") {
            let mut restore = fgdb::WriteBatch::new(relation::IN_BOOK);
            for (key, value) in scalar_props(&original.props).unwrap() {
                restore.set_vertex_property(victim, key, Some(value));
            }
            h.write_raw(restore);
        }
        let before = h.db.frontier().unwrap();
        let vertices = h.db.vertices().unwrap();
        let refusal = record_key_policy(&mut h, &request).unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-032", 6), "{fault}");
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(h.db.vertices().unwrap(), vertices);
    }
}

#[test]
fn prepared_reversal_cannot_spend_a_lot_policy_key() {
    let mut h = lot_policy_key_harness();
    let source = h.proposal(h.rent_legs(100), b"lot-race-source", EntryClass::ORIGINAL);
    let target = h.post(h.request(source, &["post"])).unwrap().entry_ref();
    let key = b"lot-policy-race";
    let request = lot_policy_key_request(&h, key);
    let reversal = h.request(h.reversal_of_entry(target, key), &["post"]);
    let cx = h.ctx();
    let PostPreparation::Ready(prepared) = prepare_post(&mut h.db, &cx, &h.book, reversal)
        .unwrap()
        .unwrap()
    else {
        panic!("fresh reversal")
    };
    let epoch = security_policy_epoch(&h.db).unwrap();
    record_key_policy(&mut h, &request).unwrap();
    assert_eq!(security_policy_epoch(&h.db).unwrap(), epoch);
    let before = h.db.frontier().unwrap();
    let vertices = h.db.vertices().unwrap();
    let refusal = h
        .runtime
        .block_on(prepared.commit(&mut h.db, &cx))
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.exit, 6);
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), vertices);
    assert!(h.db.vertex(reversal_vid(target.vid)).unwrap().is_none());
}

#[test]
fn lot_policy_authority_precedes_occupied_claim_observation() {
    let mut h = lot_policy_key_harness();
    let request = lot_policy_key_request(&h, b"protected-lot-policy");
    record_key_policy(&mut h, &request).unwrap();
    let outcome = lot_policy_outcome(&h, &request);
    let mut damage = fgdb::WriteBatch::new(relation::IN_BOOK);
    damage.set_vertex_property(
        outcome,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(b"FA-ENTRY-OUTCOME\0".to_vec()).unwrap()),
    );
    h.write_raw(damage);
    let before = h.db.frontier().unwrap();
    let vertices = h.db.vertices().unwrap();
    let authority = Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap();
    let scoped = authority.clone().for_periods(&[h.march.as_str()]).unwrap();
    let cx = h.ctx();
    for capability in [
        Capability::embedded(PRINCIPAL, &["read"]).unwrap(),
        Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        scoped,
    ] {
        let refusal = h
            .runtime
            .block_on(set_lot_policy(
                &mut h.db,
                &cx,
                &h.book,
                &capability,
                request.clone(),
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.exit, 7);
    }
    assert!(
        h.runtime
            .block_on(set_lot_policy(&mut h.db, &cx, &h.book, &authority, request,))
            .is_err(),
        "an authorized observer reaches the planted malformed claim"
    );
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), vertices);
}

/// fa-udh9: the inventory account's lot policy relieves its open lots there,
/// so while lots are open the account stays a posting leaf.
#[test]
fn an_account_with_open_lots_under_its_policy_cannot_become_a_summary() {
    let mut f = Fixture::new(LotLaw::Fifo);
    let refused =
        f.h.try_promote("1400", "2026-12-31")
            .expect_err("its lots are open");
    assert_eq!(
        refused.code,
        fa_journal::refusal::code::NOT_A_LEAF,
        "{refused:?}"
    );
    assert!(
        refused
            .message
            .contains("its lot policy, with lots still open"),
        "{}",
        refused.message
    );
    // Disposing of lots is a business event, so the refusal names none: only
    // how to keep the account a posting leaf.
    assert!(!refused.fix.contains("fa dispose"), "{}", refused.fix);
    assert!(
        refused.fix.contains("keep `1400` as a posting leaf"),
        "{}",
        refused.fix
    );
}
