//! Native atomic intercompany pairs on the actual posting transaction.
use super::*;

fn entities() -> Vec<LegalEntitySpec> {
    ["A", "B"]
        .into_iter()
        .map(|code| LegalEntitySpec {
            code: code.into(),
            name: code.into(),
            functional_unit: UnitId(0),
        })
        .collect()
}

fn paired(h: &Harness, key: &[u8], pair_key: &str) -> EntryPayload {
    let mut legs = vec![
        LegPayload::simple(Side::Debit, h.receivable, Amount::new(h.usd, 100)),
        LegPayload::simple(Side::Credit, h.revenue, Amount::new(h.usd, 100)),
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 100)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 100)),
    ];
    for (leg, entity) in legs.iter_mut().zip(["A", "A", "B", "B"]) {
        leg.dimension_set = vec![(
            fa_model::LEGAL_ENTITY_DIMENSION,
            fa_model::entity_value_vid(h.book.book_id, entity),
        )];
    }
    let mut proposal = h.proposal(legs, key, EntryClass::ORIGINAL);
    proposal
        .set_intercompany_pairs(&fa_model::IntercompanyPairs {
            pairs: vec![fa_model::IntercompanyPair {
                pair_key: pair_key.into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: None,
            }],
        })
        .unwrap();
    proposal
}

fn pairs(h: &Harness) -> Vec<fgdb_types::EId> {
    h.db.edges_at(h.db.frontier().unwrap())
        .unwrap()
        .iter()
        .filter(|edge| edge.entry.relation == relation::INTERCOMPANY_WITH)
        .map(|edge| edge.entry.eid)
        .collect()
}

fn reverse_pair(h: &Harness, target: EntryRef, key: &[u8]) -> EntryPayload {
    let (entry, _) = read_entry(&h.db, target.vid).unwrap().unwrap();
    let mut legs = entry.proposal.legs.clone();
    for leg in &mut legs {
        leg.side = leg.side.flipped();
        leg.settles.clear();
    }
    let mut reversal = h.proposal(legs, key, EntryClass::REVERSAL);
    reversal.supersession = vec![Supersession {
        target,
        kind: SupersessionKind::Reverses,
        reason_code: 1,
    }];
    reversal
        .set_intercompany_pairs(&entry.proposal.intercompany_pairs().unwrap().unwrap())
        .unwrap();
    reversal
}

#[test]
fn atomic_pair_posts_once_and_binds_key_and_members_before_approval() {
    let mut h = harness_with_entities(entities());
    let proposal = paired(&h, b"sale", "sale-A-B");
    let digest = proposal.proposal_digest().unwrap();
    let mut changed = proposal.clone();
    let mut declaration = changed.intercompany_pairs().unwrap().unwrap();
    declaration.pairs[0].pair_key = "different-sale".into();
    changed.set_intercompany_pairs(&declaration).unwrap();
    assert_ne!(changed.proposal_digest().unwrap(), digest);
    assert_ne!(
        changed.semantic_digest(&h.book.seal_key).unwrap(),
        proposal.semantic_digest(&h.book.seal_key).unwrap()
    );
    declaration.pairs[0].left_leg = 0;
    declaration.pairs[0].right_leg = 3;
    changed.set_intercompany_pairs(&declaration).unwrap();
    assert_ne!(changed.proposal_digest().unwrap(), digest);

    let before = h.db.frontier().unwrap();
    let posted = h.post(h.request(proposal.clone(), &["post"])).unwrap();
    assert_eq!(posted.recorded_at().0, before.0 + 1);
    let ids = pairs(&h);
    assert_eq!(ids.len(), 1);
    let edge = h.db.edge(ids[0]).unwrap().unwrap();
    assert_eq!(edge.entry.created_at, posted.recorded_at());
    assert_eq!(edge.entry.src, leg_vid(posted.entry_ref().vid, 1));
    assert_eq!(edge.entry.dst, leg_vid(posted.entry_ref().vid, 2));
    assert_eq!(
        fa_journal::rows::scalar_props(&edge.props),
        Some(vec![(
            property::CODE,
            CanonicalScalar::ucs_basic_text("sale-A-B").unwrap()
        )])
    );
    let report = verify_projections(&h.db, &h.book, None).unwrap();
    assert!(report.is_green(), "{report:?}");
    assert!(matches!(
        h.post(h.request(proposal, &["post"])).unwrap(),
        Posted::AlreadyRecorded { .. }
    ));
    assert_eq!(h.db.frontier().unwrap(), posted.recorded_at());
    assert_eq!(pairs(&h), ids);
    assert_eq!(
        h.post(h.request(changed, &["post"])).unwrap_err().exit,
        exit::CONFLICT
    );
    let reused = paired(&h, b"new-entry-key", "sale-A-B");
    let refusal = h.post(h.request(reused, &["post"])).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-032", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), posted.recorded_at());
}

#[test]
fn mismatched_pairs_and_cross_entity_netting_refuse_without_any_write() {
    let mut h = harness_with_entities(entities());
    let base = paired(&h, b"bad-pair", "sale-A-B");
    let frontier = h.db.frontier().unwrap();
    for plant in 0..5 {
        let mut proposal = base.clone();
        match plant {
            // Each entity still balances; only the declared pair differs.
            0 => {
                proposal.legs[2].amount.mantissa = 200;
                proposal.legs[3].amount.mantissa = 200;
            }
            1 => {
                for leg in &mut proposal.legs {
                    leg.dimension_set[0].1 = fa_model::entity_value_vid(h.book.book_id, "A");
                }
            }
            // Global totals still balance, but entities may not net each other.
            2 => {
                proposal.legs[0].dimension_set[0].1 =
                    fa_model::entity_value_vid(h.book.book_id, "B");
                proposal.legs[3].dimension_set[0].1 =
                    fa_model::entity_value_vid(h.book.book_id, "A");
            }
            3 => {
                proposal
                    .set_intercompany_pairs(&fa_model::IntercompanyPairs {
                        pairs: vec![fa_model::IntercompanyPair {
                            pair_key: "same-side".into(),
                            left_leg: 0,
                            right_leg: 2,
                            difference_leg: None,
                        }],
                    })
                    .unwrap();
            }
            _ => {
                let eur = h.book.units.lookup("EUR").unwrap();
                for leg in &mut proposal.legs {
                    leg.amount.unit = eur;
                }
            }
        }
        proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
        let refusal = h.post(h.request(proposal, &["post"])).unwrap_err();
        assert_eq!(refusal.exit, exit::REFUSAL, "plant {plant}: {refusal}");
        assert_eq!(fa_journal::refusal::code::INTERCOMPANY_PAIR, "FA-REF-209");
        let expected = match plant {
            2 => "FA-REF-001",
            4 => "FA-REF-102",
            _ => fa_journal::refusal::code::INTERCOMPANY_PAIR,
        };
        assert_eq!(refusal.code, expected, "plant {plant}: {refusal}");
        assert_eq!(h.db.frontier().unwrap(), frontier, "plant {plant}");
        assert!(pairs(&h).is_empty());
    }
    // Refusal did not consume either the post key or the pair key.
    h.post(h.request(base, &["post"])).unwrap();
}

#[test]
fn approvals_bind_intercompany_keys_and_reciprocal_member_selection() {
    let mut h = harness_with_entities(entities());
    let march = h.march.clone();
    h.transition(&march, PeriodTransition::Close, b"close-for-pair")
        .unwrap();
    let mut proposal = paired(&h, b"approved-pair", "approved-sale");
    proposal.class = EntryClass::ADJUSTING;
    let approval = h.approve_transition(proposal.proposal_digest().unwrap());
    let before = h.db.frontier().unwrap();
    for change_key in [true, false] {
        let mut changed = proposal.clone();
        let mut declaration = changed.intercompany_pairs().unwrap().unwrap();
        if change_key {
            declaration.pairs[0].pair_key = "unapproved-sale".into();
        } else {
            declaration.pairs[0].left_leg = 0;
            declaration.pairs[0].right_leg = 3;
        }
        changed.set_intercompany_pairs(&declaration).unwrap();
        let mut request = h.request(changed, &["post", "post_closed"]);
        request.approvals = vec![approval];
        let refusal = h.post(request).unwrap_err();
        assert_eq!(
            refusal.code,
            fa_policy::denial::code::APPROVAL_BINDING,
            "{refusal}"
        );
        assert_eq!(h.db.frontier().unwrap(), before);
    }
    let mut request = h.request(proposal, &["post", "post_closed"]);
    request.approvals = vec![approval];
    h.post(request).unwrap();
}

#[test]
fn reversals_preserve_pairs_without_releasing_keys_and_projection_tamper_is_visible() {
    let mut h = harness_with_entities(entities());
    let original = h
        .post(h.request(paired(&h, b"original", "pair-for-life"), &["post"]))
        .unwrap();
    let original_edge = pairs(&h)[0];
    let mut tip = original.entry_ref();
    for index in 0..3 {
        let proposal = reverse_pair(&h, tip, format!("reverse-{index}").as_bytes());
        for plant in 0..3 {
            let mut altered = proposal.clone();
            if plant == 0 {
                altered
                    .extensions
                    .retain(|(tag, _)| *tag != fa_model::entry::INTERCOMPANY_PAIRS_EXTENSION);
            } else {
                let mut terms = altered.intercompany_pairs().unwrap().unwrap();
                if plant == 1 {
                    terms.pairs[0].pair_key = "reversal-cannot-rebind-key".into();
                } else {
                    terms.pairs[0].left_leg = 0;
                    terms.pairs[0].right_leg = 3;
                }
                altered.set_intercompany_pairs(&terms).unwrap();
            }
            let before = h.db.frontier().unwrap();
            let refusal = h.post(h.request(altered, &["post"])).unwrap_err();
            assert_eq!(refusal.code, "FA-REF-051", "{refusal}");
            assert_eq!(h.db.frontier().unwrap(), before);
        }
        tip = h.post(h.request(proposal, &["post"])).unwrap().entry_ref();
        assert!(h.db.edge(original_edge).unwrap().is_some());
        assert_eq!(pairs(&h).len(), index + 2);
        let refusal = h
            .post(h.request(paired(&h, b"another", "pair-for-life"), &["post"]))
            .unwrap_err();
        assert_eq!(refusal.exit, exit::CONFLICT);
        let report = verify_projections(&h.db, &h.book, None).unwrap();
        assert!(report.is_green(), "{report:?}");
    }
    let intact = h.db.frontier().unwrap();
    let mut corrupt = fgdb::WriteBatch::new(relation::INTERCOMPANY_WITH);
    corrupt.delete_edge(original_edge);
    h.write_raw(corrupt);
    let report = verify_projections(&h.db, &h.book, None).unwrap();
    assert!(!report.is_green());
    assert!(
        report
            .drift
            .iter()
            .any(|row| row.contains("missing INTERCOMPANY_WITH"))
    );
    assert!(
        verify_projections(&h.db, &h.book, Some(intact))
            .unwrap()
            .is_green()
    );
}

#[test]
fn duplicate_pair_in_atomic_batch_rolls_back_all_members_and_claims() {
    for reverse_order in [false, true] {
        let mut h = harness_with_entities(entities());
        let first = paired(&h, b"batch-first", "same-pair");
        let second = paired(&h, b"batch-second", "same-pair");
        let before = h.db.frontier().unwrap();
        let mut members = vec![first.clone(), second];
        if reverse_order {
            members.reverse();
        }
        let batch = h.batch(b"two-claims", members);
        let refusal = h.post_batch(batch).unwrap_err();
        assert_eq!(refusal.exit, exit::CONFLICT, "{refusal}");
        assert_eq!(h.db.frontier().unwrap(), before);
        assert!(pairs(&h).is_empty());
        let vid = h.member_ref(&first).vid;
        assert!(read_entry(&h.db, vid).unwrap().is_none());
        for ordinal in 0..4 {
            assert!(h.db.vertex(leg_vid(vid, ordinal)).unwrap().is_none());
        }
        let second = paired(&h, b"batch-second", "different-pair");
        h.post_batch(h.batch(b"two-claims", vec![first, second]))
            .unwrap();
        assert_eq!(pairs(&h).len(), 2);
        assert!(verify_projections(&h.db, &h.book, None).unwrap().is_green());
    }
}

#[test]
fn competing_pair_claims_have_one_winner_in_both_commit_orders() {
    for reverse_order in [false, true] {
        let mut h = harness_with_entities(entities());
        let mut prepare = |key: &[u8]| {
            let proposal = paired(&h, key, "raced-pair");
            let request = h.request(proposal, &["post"]);
            let ctx = h.ctx();
            match prepare_post(&mut h.db, &ctx, &h.book, request)
                .unwrap()
                .unwrap()
            {
                PostPreparation::Ready(prepared) => prepared,
                PostPreparation::AlreadyRecorded(_) => panic!("distinct entry must be fresh"),
            }
        };
        let first = prepare(b"race-a");
        let second = prepare(b"race-b");
        let (winner, loser) = if reverse_order {
            (second, first)
        } else {
            (first, second)
        };
        let ctx = h.ctx();
        let posted = h
            .runtime
            .block_on(winner.commit(&mut h.db, &ctx))
            .unwrap()
            .unwrap();
        let refusal = h
            .runtime
            .block_on(loser.commit(&mut h.db, &ctx))
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.exit, exit::CONFLICT, "{refusal}");
        assert_eq!(h.db.frontier().unwrap(), posted.recorded_at());
        assert_eq!(pairs(&h).len(), 1);
        assert!(verify_projections(&h.db, &h.book, None).unwrap().is_green());
    }
}

#[test]
fn scoped_fresh_claims_refuse_before_global_key_lookup_but_exact_retries_work() {
    let mut h = harness_with_entities(entities());
    let original = paired(&h, b"namespace-owner", "claimed-key");
    h.post(h.request(original.clone(), &["post"])).unwrap();
    let before = h.db.frontier().unwrap();
    let before_pairs = pairs(&h);
    for (key, pair_key) in [
        (b"scoped-new".as_slice(), "unused-key"),
        (b"scoped-taken".as_slice(), "claimed-key"),
    ] {
        let proposal = paired(&h, key, pair_key);
        let mut request = h.request(proposal, &["post"]);
        request.capability = request.capability.for_periods(&[h.march.as_str()]).unwrap();
        let refusal = h.post(request).unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", exit::SAFETY));
        assert!(refusal.message.contains("unscoped capability"), "{refusal}");
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(pairs(&h), before_pairs);
    }
    let mut retry = h.request(original, &["post"]);
    retry.capability = retry.capability.for_periods(&[h.march.as_str()]).unwrap();
    assert!(matches!(
        h.post(retry).unwrap(),
        Posted::AlreadyRecorded { .. }
    ));
    assert_eq!(h.db.frontier().unwrap(), before);
}

fn setup_fx_intercompany_harness() -> (
    Harness,
    UnitId,
    VId,
    VId,
    VId,
    VId,
    fa_journal::fx::FxRateDocument,
) {
    use fa_journal::account_role::{AccountRoleSpec, record_account_role};
    use fa_journal::fx::{FxRateDocument, FxRatePurpose, FxRateTerms};
    use fa_money::RoundingLaw;

    let mut h = harness_with_entities(
        ["A", "B", "C"]
            .into_iter()
            .map(|code| LegalEntitySpec {
                code: code.into(),
                name: code.into(),
                functional_unit: UnitId(0),
            })
            .collect(),
    );
    let eur = h.book.units.lookup("EUR").unwrap();
    let specs = vec![
        AccountSpec {
            code: "1290".into(),
            name: "FX IC Receivable".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4090".into(),
            name: "FX IC Revenue".into(),
            account_type: 4,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "6990".into(),
            name: "IC FX Difference".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(h.usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "6991".into(),
            name: "Unroled Expense".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(h.usd),
            parent_code: None,
            limit: None,
        },
    ];
    let ctx = h.ctx();
    let schema_cap = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
    let day = h.day();
    let description = h.statement("fx intercompany accounts", 81);
    let installed = h
        .runtime
        .block_on(install_chart(
            &mut h.db,
            &ctx,
            &h.book,
            &specs,
            PRINCIPAL,
            day,
            b"fx-ic-chart",
            description,
            &schema_cap,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(installed.accounts, specs.len());
    let [fx_ar, fx_rev, ic_diff, unroled] =
        ["1290", "4090", "6990", "6991"].map(|code| account_vid(h.book.book_id, code));
    let role_spec = AccountRoleSpec {
        account: ic_diff,
        role: "intercompany_difference".into(),
        assigned: true,
    };
    let description = h.statement("assign intercompany_difference", 82);
    h.runtime
        .block_on(record_account_role(
            &mut h.db,
            &ctx,
            &h.book,
            &role_spec,
            PRINCIPAL,
            b"role-ic-diff",
            description,
            &schema_cap,
        ))
        .unwrap()
        .unwrap();
    let rate = FxRateDocument::new(
        FxRateTerms {
            base_unit: h.usd,
            quote_unit: eur,
            rate_num: 110,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        h.day(),
        1_700_000_000_000_000_000,
        FxRatePurpose::SpotClose,
        "FX IC test spot rate EUR/USD = 1.10",
    )
    .unwrap();
    h.add_document(
        &rate
            .document(h.book.book_id, PRINCIPAL, HUMAN_UPLOAD)
            .unwrap(),
    )
    .unwrap();
    (h, eur, fx_ar, fx_rev, ic_diff, unroled, rate)
}

fn value_fx_entry(
    h: &Harness,
    proposal: EntryPayload,
    rate: &fa_journal::fx::FxRateDocument,
) -> EntryPayload {
    use fa_journal::fx::{FxLawId, value_proposal};
    use fa_money::rate::{ArithmeticBudget, BudgetLimits};

    let root = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&root, BudgetLimits::uniform(1_000_000, 0), 4096);
    let spec = fa_journal::genesis::read_book_spec(&h.db).unwrap().unwrap();
    value_proposal(
        &mut budget,
        proposal,
        &spec,
        &h.book.units,
        FxLawId::SpotClose,
        std::slice::from_ref(rate),
    )
    .unwrap()
}

fn entity_dim(h: &Harness, code: &str) -> Vec<(u32, VId)> {
    vec![(
        fa_model::LEGAL_ENTITY_DIMENSION,
        fa_model::entity_value_vid(h.book.book_id, code),
    )]
}

#[test]
fn fx_matched_pair_and_difference_leg_post_verify_and_reverse_cleanly() {
    let (mut h, eur, fx_ar, fx_rev, ic_diff, _unroled, rate) = setup_fx_intercompany_harness();

    // 1. Exact FX match (100.00 EUR @ 1.10 = 110.00 USD vs 110.00 USD), no difference_leg.
    let mut exact_legs = vec![
        LegPayload::simple(Side::Debit, fx_ar, Amount::new(eur, 10_000)),
        LegPayload::simple(Side::Credit, fx_rev, Amount::new(eur, 10_000)),
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 11_000)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 11_000)),
    ];
    for (leg, ent) in exact_legs.iter_mut().zip(["A", "A", "B", "B"]) {
        leg.dimension_set = entity_dim(&h, ent);
    }
    let mut exact = value_fx_entry(
        &h,
        h.proposal(exact_legs, b"fx-exact", EntryClass::ORIGINAL),
        &rate,
    );
    exact
        .set_intercompany_pairs(&fa_model::IntercompanyPairs {
            pairs: vec![fa_model::IntercompanyPair {
                pair_key: "fx-exact-A-B".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: None,
            }],
        })
        .unwrap();
    let posted_exact = h.post(h.request(exact, &["post"])).unwrap();
    assert!(verify_projections(&h.db, &h.book, None).unwrap().is_green());
    assert_eq!(pairs(&h).len(), 1);

    // 2. FX match with exact difference_leg: A bills 100.00 EUR (= 110.00 USD);
    //    B books 112.00 USD expense, 110.00 USD cash, and 2.00 USD credit to ic_diff.
    let mut diff_legs = vec![
        LegPayload::simple(Side::Debit, fx_ar, Amount::new(eur, 10_000)),
        LegPayload::simple(Side::Credit, fx_rev, Amount::new(eur, 10_000)),
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 11_200)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 11_000)),
        LegPayload::simple(Side::Credit, ic_diff, Amount::new(h.usd, 200)),
    ];
    for (leg, ent) in diff_legs.iter_mut().zip(["A", "A", "B", "B", "B"]) {
        leg.dimension_set = entity_dim(&h, ent);
    }
    let mut with_diff = value_fx_entry(
        &h,
        h.proposal(diff_legs, b"fx-diff", EntryClass::ORIGINAL),
        &rate,
    );
    with_diff
        .set_intercompany_pairs(&fa_model::IntercompanyPairs {
            pairs: vec![fa_model::IntercompanyPair {
                pair_key: "fx-diff-A-B".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: Some(4),
            }],
        })
        .unwrap();
    let posted_diff = h.post(h.request(with_diff.clone(), &["post"])).unwrap();
    assert_ne!(posted_diff.entry_ref(), posted_exact.entry_ref());
    assert_eq!(pairs(&h).len(), 2);
    assert!(verify_projections(&h.db, &h.book, None).unwrap().is_green());

    // Exact retry returns AlreadyRecorded without writing.
    let head_after = h.db.frontier().unwrap();
    assert!(matches!(
        h.post(h.request(with_diff, &["post"])).unwrap(),
        Posted::AlreadyRecorded { .. }
    ));
    assert_eq!(h.db.frontier().unwrap(), head_after);

    // Exact reversal preserves v2 declaration + base_totals and keeps key spent.
    let (orig, _) = read_entry(&h.db, posted_diff.entry_ref().vid)
        .unwrap()
        .unwrap();
    let mut rev = reverse_pair(&h, posted_diff.entry_ref(), b"fx-diff-rev");
    rev.base_totals = orig.proposal.base_totals.clone();
    rev.evidence = orig.proposal.evidence.clone();
    h.post(h.request(rev, &["post"])).unwrap();
    assert_eq!(pairs(&h).len(), 3);
    assert!(verify_projections(&h.db, &h.book, None).unwrap().is_green());
}

#[test]
fn fx_intercompany_pair_refuses_missing_wrong_or_unroled_difference_leg_without_write() {
    let (mut h, eur, fx_ar, fx_rev, ic_diff, unroled, rate) = setup_fx_intercompany_harness();
    let frontier = h.db.frontier().unwrap();

    let build = |h: &Harness,
                 key: &[u8],
                 legs: Vec<(Side, VId, Amount, &str)>,
                 pair: fa_model::IntercompanyPair| {
        let raw_legs: Vec<LegPayload> = legs
            .into_iter()
            .map(|(side, acct, amt, ent)| {
                let mut l = LegPayload::simple(side, acct, amt);
                l.dimension_set = entity_dim(h, ent);
                l
            })
            .collect();
        let mut p = value_fx_entry(h, h.proposal(raw_legs, key, EntryClass::ORIGINAL), &rate);
        p.set_intercompany_pairs(&fa_model::IntercompanyPairs { pairs: vec![pair] })
            .unwrap();
        p
    };

    let cases = [
        // 0: FX difference (110 vs 112) without any difference_leg.
        build(
            &h,
            b"neg-missing-diff",
            vec![
                (Side::Debit, fx_ar, Amount::new(eur, 10_000), "A"),
                (Side::Credit, fx_rev, Amount::new(eur, 10_000), "A"),
                (Side::Debit, h.rent, Amount::new(h.usd, 11_200), "B"),
                (Side::Credit, h.cash, Amount::new(h.usd, 11_200), "B"),
            ],
            fa_model::IntercompanyPair {
                pair_key: "neg-0".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: None,
            },
        ),
        // 1: difference_leg targets an account WITHOUT the intercompany_difference role.
        build(
            &h,
            b"neg-unroled",
            vec![
                (Side::Debit, fx_ar, Amount::new(eur, 10_000), "A"),
                (Side::Credit, fx_rev, Amount::new(eur, 10_000), "A"),
                (Side::Debit, h.rent, Amount::new(h.usd, 11_200), "B"),
                (Side::Credit, h.cash, Amount::new(h.usd, 11_000), "B"),
                (Side::Credit, unroled, Amount::new(h.usd, 200), "B"),
            ],
            fa_model::IntercompanyPair {
                pair_key: "neg-1".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: Some(4),
            },
        ),
        // 2: difference_leg off by 1 minor unit (1.99 instead of 2.00).
        build(
            &h,
            b"neg-off-by-one",
            vec![
                (Side::Debit, fx_ar, Amount::new(eur, 10_000), "A"),
                (Side::Credit, fx_rev, Amount::new(eur, 10_000), "A"),
                (Side::Debit, h.rent, Amount::new(h.usd, 11_200), "B"),
                (Side::Credit, h.cash, Amount::new(h.usd, 11_001), "B"),
                (Side::Credit, ic_diff, Amount::new(h.usd, 199), "B"),
            ],
            fa_model::IntercompanyPair {
                pair_key: "neg-2".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: Some(4),
            },
        ),
        // 3: difference_leg on wrong side (Debit instead of Credit).
        build(
            &h,
            b"neg-wrong-side",
            vec![
                (Side::Debit, fx_ar, Amount::new(eur, 10_000), "A"),
                (Side::Credit, fx_rev, Amount::new(eur, 10_000), "A"),
                (Side::Debit, h.rent, Amount::new(h.usd, 11_200), "B"),
                (Side::Debit, ic_diff, Amount::new(h.usd, 200), "B"),
                (Side::Credit, h.cash, Amount::new(h.usd, 11_400), "B"),
            ],
            fa_model::IntercompanyPair {
                pair_key: "neg-3".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: Some(3),
            },
        ),
        // 4: spurious difference_leg on exact-match FX pair (110 vs 110).
        build(
            &h,
            b"neg-spurious-diff",
            vec![
                (Side::Debit, fx_ar, Amount::new(eur, 10_000), "A"),
                (Side::Credit, fx_rev, Amount::new(eur, 10_000), "A"),
                (Side::Debit, h.rent, Amount::new(h.usd, 11_000), "B"),
                (Side::Credit, h.cash, Amount::new(h.usd, 10_900), "B"),
                (Side::Credit, ic_diff, Amount::new(h.usd, 100), "B"),
            ],
            fa_model::IntercompanyPair {
                pair_key: "neg-4".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: Some(4),
            },
        ),
        // 5: difference_leg parked on a third legal entity C.
        build(
            &h,
            b"neg-third-entity",
            vec![
                (Side::Debit, fx_ar, Amount::new(eur, 10_000), "A"),
                (Side::Credit, fx_rev, Amount::new(eur, 10_000), "A"),
                (Side::Debit, h.rent, Amount::new(h.usd, 11_200), "B"),
                (Side::Credit, h.cash, Amount::new(h.usd, 11_200), "B"),
                (Side::Debit, h.cash, Amount::new(h.usd, 200), "C"),
                (Side::Credit, ic_diff, Amount::new(h.usd, 200), "C"),
            ],
            fa_model::IntercompanyPair {
                pair_key: "neg-5".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: Some(5),
            },
        ),
    ];

    for (idx, proposal) in cases.into_iter().enumerate() {
        let refusal = h.post(h.request(proposal, &["post"])).unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            ("FA-REF-209", exit::REFUSAL),
            "case {idx}: {refusal}"
        );
        if idx == 0 {
            assert!(
                refusal.detail.as_ref().unwrap().at.contains(&(
                    "difference_base_mantissa",
                    fa_journal::Locus::Text("200".into()),
                )),
                "{refusal:?}"
            );
        }
        assert_eq!(h.db.frontier().unwrap(), frontier, "case {idx}");
        assert!(pairs(&h).is_empty(), "case {idx}");
    }
}
