//! Genesis FX law, FX purchase, invoice relief, and settlement scaling tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/application_differences.rs"]
mod application_difference_tests;
#[path = "genesis/fx_law.rs"]
mod fx_law_tests;
#[path = "genesis/fx_purchase_tests.rs"]
mod fx_purchase_tests;
#[path = "genesis/invoice_relief_tests.rs"]
mod invoice_relief_tests;
#[path = "genesis/proportional.rs"]
mod proportional_tests;
#[path = "genesis/settlement_scaling.rs"]
mod settlement_scaling_tests;

#[path = "support/foreign_money.rs"]
mod foreign_money;

use fa_journal::fx::FxRateDocument;
use fx_law_tests::{euro_sale, try_valued, valued, valued_source};

/// Record `proposal` as it was possible before fa-r8zg.32.
fn recorded_unvalued(h: &mut Harness, proposal: EntryPayload) -> EntryRef {
    let (cx, request) = (h.ctx(), h.request(proposal, &["post"]));
    h.runtime
        .block_on(foreign_money::post_unvalued(
            &mut h.db, &cx, &h.book, request,
        ))
        .entry_ref()
}

/// fa-r8zg.32: no functional report and no year-end close can read foreign
/// money without its value, so it does not get into the journal.
#[test]
fn a_foreign_currency_entry_without_a_valuation_is_refused_with_a_working_fix() {
    let (mut h, rate, sale) = valued_source();
    let rate = FxRateDocument::decode(&rate.bytes).unwrap();
    let entries = |h: &Harness| {
        [
            euro_sale(h, 100, b"unvalued", EntryClass::ORIGINAL),
            euro_sale(h, 100, b"unvalued-accrual", EntryClass::ADJUSTING),
        ]
    };
    let euro = euro_sale(&h, 100, b"", EntryClass::ORIGINAL).legs;
    let hold = h.pending(euro, b"unvalued-hold");
    let head = h.db.frontier().unwrap();
    for proposal in entries(&h).into_iter().chain([hold]) {
        let refused = h.post(h.request(proposal, &["post"])).unwrap_err();
        assert_eq!(
            (refused.code, refused.exit),
            ("FA-REF-222", exit::REFUSAL),
            "{refused}"
        );
        for word in ["leg 0", "EUR", "USD"] {
            assert!(refused.message.contains(word), "{refused}");
        }
        for step in [
            "`fa fx rate add --from-json <rate.json>`",
            "`--fx-rate D:<oid>`",
            r#""fx":{"law":"SpotClose","rates":["D:<oid>"]}"#,
        ] {
            assert!(refused.fix.contains(step), "{refused}");
        }
        assert_eq!(h.db.frontier().unwrap(), head, "nothing is recorded");
    }

    // The rate values the money of an entry that moves shares too; the
    // shares carry no value and stay out of the totals (fa-grdf).
    let mut mixed = euro_sale(&h, 100, b"euros-for-shares", EntryClass::ORIGINAL);
    let share = h.book.units.lookup("SHARE").unwrap();
    for leg in mixed.legs.clone() {
        let shares = Amount::new(share, 5);
        let leg = LegPayload::simple(leg.side, leg.account_ref, shares);
        mixed.legs.push(leg);
    }
    mixed.unit_totals = EntryPayload::fold_unit_totals(&mixed.legs).unwrap();
    let mixed = try_valued(&h, mixed, rate.clone()).unwrap();
    let dollars = Some(Amount::new(h.usd, 110));
    assert_eq!(
        mixed
            .legs
            .iter()
            .map(|leg| leg.base_amount)
            .collect::<Vec<_>>(),
        [dollars, dollars, None, None]
    );
    let totals = mixed.base_totals.unwrap();
    assert_eq!(
        (totals.debits, totals.credits, totals.residual),
        (110, 110, None)
    );

    // The way it names: the same entries with the day's rate.
    for proposal in entries(&h) {
        let proposal = valued(&h, proposal, rate.clone());
        assert!(committed(&h.post(h.request(proposal, &["post"])).unwrap()).is_some());
    }

    // A corrected foreign entry takes the rate of its own day as well.
    let corrected = euro_sale(&h, 250, b"corrected", EntryClass::ORIGINAL);
    let corrected = replacement_proposal(sale, corrected);
    let (sold, _) = read_entry(&h.db, sale.vid).unwrap().unwrap();
    let mut reversal = h.reversal_of_entry(sale, b"take-back");
    for (leg, sold) in reversal.legs.iter_mut().zip(&sold.proposal.legs) {
        leg.base_amount = sold.base_amount;
    }
    reversal.base_totals = sold.proposal.base_totals;
    reversal.evidence = sold.proposal.evidence;
    let pair = |h: &mut Harness, replacement: EntryPayload| {
        let reversal = h.request(reversal.clone(), &["post"]);
        let replacement = h.request(replacement, &["post"]);
        let ctx = h.ctx();
        h.runtime
            .block_on(fa_journal::post::post_replacement_pair(
                &mut h.db,
                &ctx,
                &h.book,
                reversal,
                replacement,
                None,
            ))
            .unwrap()
    };
    let refused = pair(&mut h, corrected.clone()).unwrap_err();
    assert_eq!(refused.code, "FA-REF-222", "{refused}");
    let corrected = valued(&h, corrected, rate);
    let (_, replacement) = pair(&mut h, corrected).unwrap();
    let (stored, _) = read_entry(&h.db, replacement.entry_ref().vid)
        .unwrap()
        .unwrap();
    let base: Vec<_> = stored
        .proposal
        .legs
        .iter()
        .map(|leg| leg.base_amount.unwrap())
        .collect();
    assert_eq!(base, [Amount::new(h.usd, 275); 2], "2.50 EUR at 1.10");
}

/// What an older book already holds stays usable: a repeat returns the entry,
/// a reversal cancels it at whatever rate, and a hold can be released or used.
#[test]
fn foreign_entries_recorded_without_a_value_can_be_repeated_reversed_and_released() {
    let (mut h, _, _) = valued_source();
    let old = euro_sale(&h, 100, b"old-sale", EntryClass::ORIGINAL);
    let sale = recorded_unvalued(&mut h, old.clone());
    let euro = euro_sale(&h, 100, b"", EntryClass::ORIGINAL).legs;
    let used = h.pending(euro.clone(), b"old-hold");
    let used = recorded_unvalued(&mut h, used);
    let released = h.pending(euro.clone(), b"old-hold-released");
    let released = recorded_unvalued(&mut h, released);

    let head = h.db.frontier().unwrap();
    let again = h.post(h.request(old, &["post"])).unwrap();
    assert!(matches!(again, Posted::AlreadyRecorded { .. }), "{again:?}");
    assert_eq!(again.entry_ref(), sale);
    assert_eq!(h.db.frontier().unwrap(), head);

    for proposal in [
        h.reversal_of_entry(sale, b"old-sale-back"),
        h.resolution_posts(used, euro, vec![0, 1], b"old-hold-used"),
        h.resolution_voids(released, b"old-hold-void"),
    ] {
        let posted = h.post(h.request(proposal, &["post"])).unwrap();
        assert!(committed(&posted).is_some(), "{posted:?}");
    }
}

/// The accounts of shares bought in euros: shares held with their cost in
/// dollars (`1300`), the shares received (`1310`), and the conversion account
/// (`2991`) that takes the euros paid and gives the dollars of their cost.
fn install_share_accounts(h: &mut Harness) {
    let share = h.book.units.lookup("SHARE").unwrap();
    let accounts = [
        ("1300", fa_model::AccountType::ASSET, 0, UnitPolicy::AnyUnit),
        (
            "1310",
            fa_model::AccountType::ASSET,
            0,
            UnitPolicy::Single(share),
        ),
        (
            "2991",
            fa_model::AccountType::LIABILITY,
            1,
            UnitPolicy::AnyCurrency,
        ),
    ]
    .into_iter()
    .map(|(code, kind, normal_balance, unit_policy)| AccountSpec {
        code: code.into(),
        name: code.into(),
        account_type: kind.0,
        normal_balance,
        is_leaf: true,
        unit_policy,
        parent_code: None,
        limit: None,
    })
    .collect::<Vec<_>>();
    let (cx, date) = (h.ctx(), h.day());
    let description = h
        .proposal(vec![], b"share-chart", EntryClass::ORIGINAL)
        .description;
    h.runtime
        .block_on(install_chart(
            &mut h.db,
            &cx,
            &h.book,
            &accounts,
            PRINCIPAL,
            date,
            b"share-chart",
            description,
            &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        ))
        .unwrap()
        .unwrap();
}

/// 10 shares bought for €10.00, without a value: the shares and their cost of
/// $11.00 on `1300`, the euros paid from `1288` through `2991`.
fn shares_for_euros(h: &Harness, key: &[u8]) -> EntryPayload {
    let unit = |code| h.book.units.lookup(code).unwrap();
    let leg = |side, code, unit, mantissa| {
        LegPayload::simple(
            side,
            account_vid(h.book.book_id, code),
            Amount::new(unit, mantissa),
        )
    };
    h.proposal(
        vec![
            leg(Side::Debit, "1300", unit("SHARE"), 10),
            leg(Side::Credit, "1310", unit("SHARE"), 10),
            leg(Side::Debit, "1300", h.usd, 1100),
            leg(Side::Credit, "2991", h.usd, 1100),
            leg(Side::Debit, "2991", unit("EUR"), 1000),
            leg(Side::Credit, "1288", unit("EUR"), 1000),
        ],
        key,
        EntryClass::ORIGINAL,
    )
}

/// fa-grdf: shares bought in euros are one entry. The day's rate values its
/// money, the shares carry no value and balance in shares, the reference
/// oracle values the entry the same way, and the recorded entry verifies.
#[test]
fn a_purchase_of_shares_in_euros_is_one_entry_that_values_only_its_money() {
    use fa_reference::fx::{OracleFxLeg, OracleRateQuote, value_entry_legs};
    use std::collections::{BTreeMap, BTreeSet};

    let (mut h, rate, _) = valued_source();
    let rate = FxRateDocument::decode(&rate.bytes).unwrap();
    install_share_accounts(&mut h);
    let purchase = valued(&h, shares_for_euros(&h, b"shares-for-euros"), rate);
    let cost = Some(Amount::new(h.usd, 1100));
    let values = purchase
        .legs
        .iter()
        .map(|leg| leg.base_amount)
        .collect::<Vec<_>>();
    assert_eq!(values, [None, None, cost, cost, cost, cost]);
    let totals = purchase.base_totals.clone().unwrap();
    assert_eq!(
        (totals.debits, totals.credits, totals.residual),
        (2200, 2200, None)
    );

    // The reference oracle, with its own arithmetic, values it the same way.
    let unit = |code| h.book.units.lookup(code).unwrap().0;
    let legs = purchase
        .legs
        .iter()
        .map(|leg| OracleFxLeg {
            side: match leg.side {
                Side::Debit => fa_reference::Side::Debit,
                Side::Credit => fa_reference::Side::Credit,
            },
            account: leg.account_ref.0,
            unit: leg.amount.unit.0,
            mantissa: leg.amount.mantissa,
            entity: None,
        })
        .collect::<Vec<_>>();
    let quote = OracleRateQuote {
        quote_unit: unit("EUR"),
        quote_scale: 2,
        rate_num: 11,
        rate_den: 10,
        rounding_law: "HalfEven".into(),
    };
    let oracle = value_entry_legs(
        &legs,
        &BTreeSet::from([unit("SHARE")]),
        h.usd.0,
        2,
        &BTreeMap::from([(unit("EUR"), quote)]),
    )
    .unwrap();
    assert_eq!(
        oracle.base_mantissas,
        values
            .iter()
            .map(|value| value.map(|value| value.mantissa))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        (oracle.base_debits, oracle.base_credits, oracle.residual),
        (2200, 2200, None)
    );

    let posted = h.post(h.request(purchase, &["post"])).unwrap();
    assert!(committed(&posted).is_some(), "{posted:?}");
    let (cx, at) = (h.ctx(), h.db.frontier().unwrap());
    let verified = cx
        .query()
        .with_restriction(|| fa_journal::fx::verify_fx_conversions(&h.db, &cx, &h.book, at))
        .unwrap();
    assert!(verified.is_green(), "{verified:?}");
}

/// fa-grdf: a quantity carries no value. A share leg that carries one, a law
/// that carries recorded money only, and a rate that prices shares are each
/// refused, and nothing is recorded.
#[test]
fn a_quantity_leg_with_a_value_in_the_book_currency_is_refused() {
    use fa_journal::fx::{FxLawId, FxRatePurpose, FxRateTerms};

    let (mut h, rate, _) = valued_source();
    let rate = FxRateDocument::decode(&rate.bytes).unwrap();
    install_share_accounts(&mut h);
    let purchase = valued(&h, shares_for_euros(&h, b"valued-shares"), rate);
    let head = h.db.frontier().unwrap();

    let mut priced = purchase.clone();
    let cost = Amount::new(h.usd, 1100);
    priced.legs[0].base_amount = Some(cost);
    priced.legs[1].base_amount = Some(cost);
    let totals = priced.base_totals.as_mut().unwrap();
    (totals.debits, totals.credits) = (3300, 3300);
    let refused = h.post(h.request(priced, &["post"])).unwrap_err();
    assert!(
        refused
            .message
            .contains("leg 0 is in SHARE, a quantity, and carries a value"),
        "{refused}"
    );

    // A carrying law is admitted with whole-book read before its legs are
    // checked, since it reads its sources, so this post holds read.
    let mut carried = purchase;
    carried.base_totals.as_mut().unwrap().fx_law_oid = FxLawId::SettlementCarryingBasis.oid();
    let refused = h.post(h.request(carried, &["read", "post"])).unwrap_err();
    assert!(
        refused
            .message
            .contains("FX law SettlementCarryingBasis carries recorded money only"),
        "{refused}"
    );

    // A price of shares is not an exchange rate.
    let price = FxRateDocument::new(
        FxRateTerms {
            base_unit: h.usd,
            quote_unit: h.book.units.lookup("SHARE").unwrap(),
            rate_num: 110,
            rate_den: 1,
            rounding: fa_money::RoundingLaw::HalfEven,
        },
        h.day(),
        1,
        FxRatePurpose::SpotClose,
        "A share price",
    )
    .unwrap();
    let refused = try_valued(&h, shares_for_euros(&h, b"priced-shares"), price).unwrap_err();
    assert!(
        refused
            .message
            .contains("rate document quotes SHARE, a quantity"),
        "{refused}"
    );
    assert_eq!(h.db.frontier().unwrap(), head, "nothing is recorded");
}

/// fa-grdf: the lot law of a governed account takes no valued entry yet
/// (fa-nr9h). The refusal says so and names the two entries that work: the
/// shares and their cost in dollars as one native entry, then the euros paid
/// through the conversion account as a valued one.
#[test]
fn a_governed_lot_account_takes_shares_bought_in_euros_as_two_entries() {
    use fa_journal::chart::lots::{LotPolicy, LotPolicyRequest, set_lot_policy};
    use fa_money::{AccountingRegime, LotLaw, RoundingLaw};

    let (mut h, rate, _) = valued_source();
    let rate = FxRateDocument::decode(&rate.bytes).unwrap();
    install_share_accounts(&mut h);
    let policy = LotPolicyRequest {
        principal: PRINCIPAL,
        policy: LotPolicy {
            account: account_vid(h.book.book_id, "1300"),
            law: LotLaw::Fifo,
            regime: AccountingRegime::UsGaap,
            rounding_law: RoundingLaw::HalfEven,
        },
        effective_date: h.day(),
        idempotency_key: b"share-lot-policy".to_vec(),
        description: h
            .proposal(vec![], b"share-lot-policy", EntryClass::ORIGINAL)
            .description,
        approvals: vec![],
    };
    let cx = h.ctx();
    h.runtime
        .block_on(set_lot_policy(
            &mut h.db,
            &cx,
            &h.book,
            &Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap(),
            policy,
        ))
        .unwrap()
        .unwrap();

    let head = h.db.frontier().unwrap();
    let purchase = valued(&h, shares_for_euros(&h, b"governed-shares"), rate.clone());
    let refused = h.post(h.request(purchase, &["read", "post"])).unwrap_err();
    assert!(
        refused
            .message
            .contains("a governed lot account takes no leg of an entry valued under an FX law"),
        "{refused}"
    );
    assert!(refused.fix.contains("as one native entry"), "{refused}");
    assert_eq!(h.db.frontier().unwrap(), head, "nothing is recorded");

    // The fix it names: the shares and their cost, then the euros.
    let mut legs = shares_for_euros(&h, b"governed-shares-lot").legs;
    let euros = legs.split_off(4);
    let lot = h.proposal(legs, b"governed-shares-lot", EntryClass::ORIGINAL);
    let posted = h.post(h.request(lot, &["read", "post"])).unwrap();
    assert!(committed(&posted).is_some(), "{posted:?}");
    let exchange = h.proposal(euros, b"governed-shares-euros", EntryClass::ORIGINAL);
    let exchange = valued(&h, exchange, rate);
    let posted = h.post(h.request(exchange, &["read", "post"])).unwrap();
    assert!(committed(&posted).is_some(), "{posted:?}");
}
