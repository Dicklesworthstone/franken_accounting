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

    // No rate values shares, so an entry that moves them too is split.
    let mut mixed = euro_sale(&h, 100, b"euros-for-shares", EntryClass::ORIGINAL);
    let share = h.book.units.lookup("SHARE").unwrap();
    for leg in mixed.legs.clone() {
        let shares = Amount::new(share, 5);
        let leg = LegPayload::simple(leg.side, leg.account_ref, shares);
        mixed.legs.push(leg);
    }
    mixed.unit_totals = EntryPayload::fold_unit_totals(&mixed.legs).unwrap();
    let refused = try_valued(&h, mixed, rate.clone()).unwrap_err();
    assert!(
        refused.message.contains("foreign unit SHARE")
            && refused
                .fix
                .starts_with("split the entry (SHARE has no rate: enter the EUR amounts alone"),
        "{refused}"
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
