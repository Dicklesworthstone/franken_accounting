//! A retained item allocation reaches ordinary customer and supplier cash
//! workflows through real CLI processes, including portable plans and undo.

#[path = "settlement/differences.rs"]
mod differences;

use super::*;
use fa::FxLawId;
use fa_model::FxSettlementValuationBasis;
use fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION;

struct AllocatedFixture {
    f: Fixture,
    liability: bool,
    target: String,
    rate: String,
}

impl AllocatedFixture {
    fn new(liability: bool) -> Self {
        let f = Fixture::new();
        let chart = f.file(
            "settlement-accounts.json",
            r#"{"accounts":[{"code":"1100","name":"USD Cash","type":"Asset","unit":"USD"},{"code":"3900","name":"FX Conversion","type":"Equity","unit":"any-currency"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#,
        );
        ok(&f.book, &["chart", "import", &chart]);
        ok(&f.book, &["period", "open", "FY2026-P02"]);
        let party = f.file(
            "settlement-party.json",
            if liability {
                r#"{"code":"PARTY","kind":"Vendor","name":"Foreign supplier"}"#
            } else {
                r#"{"code":"PARTY","kind":"Customer","name":"Foreign customer"}"#
            },
        );
        ok(&f.book, &["party", "add", &party]);
        let spot = f.rate("item-spot", "spot_close", "2026-01-05", 11, "HalfEven");
        let (side, control, opposite, counter) = if liability {
            ("credit", "2200", "debit", "6000")
        } else {
            ("debit", "1200", "credit", "4000")
        };
        let source = f.file(
            "valued-party-item.json",
            &format!(
                r#"{{"effective_date":"2026-01-05","idempotency_key":"valued-party-item","legs":[{{"side":"{side}","account":"{control}","party":"PARTY","amount":"100.00 EUR"}},{{"side":"{opposite}","account":"{counter}","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
                text(data(&spot), "oid"),
            ),
        );
        let posted = ok(
            &f.book,
            &[
                "post",
                "--intent",
                &source,
                "--evidence",
                &f.evidence,
                "--yes",
            ],
        );
        let target = text(data(&posted), "vid").to_string();
        let settlement = f.rate(
            "item-settlement",
            "settlement",
            "2026-02-05",
            13,
            "HalfEven",
        );
        let rate = format!("D:{}", text(data(&settlement), "oid"));
        Self {
            f,
            liability,
            target,
            rate,
        }
    }

    fn control(&self) -> &'static str {
        if self.liability { "2200" } else { "1200" }
    }

    fn valuation(&self) -> &'static str {
        if self.liability { "2290" } else { "1290" }
    }

    fn unrealized(&self) -> &'static str {
        if self.liability { "6700" } else { "4700" }
    }

    fn cash_args(&self, key: &str, foreign: &str, cash: &str, law: &str) -> Vec<String> {
        [
            if self.liability { "payment" } else { "receipt" },
            "--party",
            "PARTY",
            "--number",
            key,
            "--date",
            "2026-02-05",
            "--cash",
            "1100",
            if self.liability {
                "--payable"
            } else {
                "--receivable"
            },
            self.control(),
            "--amount",
            cash,
            "--applies",
            &format!("{}:0={foreign}", self.target),
            "--fx-rate",
            &self.rate,
            "--fx-law",
            law,
            "--conversion",
            "3900",
            "--realized-fx",
            "4900",
            "--evidence",
            &self.f.evidence,
            "--yes",
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    }

    fn cash(&self, args: &[String]) -> Json {
        ok(
            &self.f.book,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    }

    fn refused_cash(&self, args: &[String]) {
        let before = head(&self.f.book);
        let (status, refusal) = run(
            &self.f.book,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            None,
        );
        assert_ne!(status, 0, "{}", refusal.render());
        assert_eq!(
            head(&self.f.book),
            before,
            "a wrong FX law publishes nothing"
        );
    }

    fn stock(&self, day: &str) -> Json {
        ok(&self.f.book, &["tb", "--functional", "--as-of", day])
    }
}

fn net(report: &Json, account: &str) -> i128 {
    let row = rows(data(report), "rows")
        .iter()
        .find(|row| text(row, "account") == account)
        .expect(account);
    Amount::parse(text(row, "net"), &UnitRegistry::embedded().unwrap())
        .unwrap()
        .mantissa
}

fn release(entry: &Entry) -> FxSettlementValuationBasis {
    assert_eq!(
        entry.proposal.base_totals.as_ref().unwrap().fx_law_oid,
        FxLawId::SettlementAllocatedCarrying.oid()
    );
    let (_, bytes) = entry
        .proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == FX_SETTLEMENT_VALUATION_EXTENSION)
        .unwrap();
    FxSettlementValuationBasis::decode(bytes).unwrap()
}

fn allocated_cash_workflow(liability: bool) {
    let f = AllocatedFixture::new(liability);
    let original = f.f.entry(&f.target);
    let source_side = if liability { Side::Credit } else { Side::Debit };
    let sign = if liability { -1 } else { 1 };
    assert_eq!(original.proposal.legs[0].side, source_side);
    assert!(
        !original.proposal.legs[0].dimension_set.is_empty(),
        "the party is authenticated"
    );

    // Selecting an allocated law cannot manufacture an allocation for an
    // ordinary historical-cost item.
    f.refused_cash(&f.cash_args(
        "unallocated",
        "33.33 EUR",
        "43.33 USD",
        "SettlementAllocatedCarrying",
    ));
    let closing = f.f.closing_rate(12);
    let rate = format!("D:{}", text(data(&closing), "oid"));
    let review_path = f.f.path("allocated.review");
    let before_review = head(&f.f.book);
    let reviewed = ok(
        &f.f.book,
        &[
            "fx",
            "revalue",
            "--period",
            PERIOD,
            "--account",
            f.control(),
            "--rate",
            &rate,
            "--key",
            "allocated-closing",
            "--allocate-open-items",
            "--review-out",
            &review_path,
        ],
    );
    assert_eq!(text(&reviewed, "event"), "fx_revaluation_reviewed");
    assert_eq!(head(&f.f.book), before_review);
    let allocation = data(&reviewed).get("item_allocation").unwrap();
    assert_eq!(text(allocation, "law"), "LargestRemainder:v1");
    let [item] = rows(allocation, "items") else {
        panic!("one complete open item");
    };
    assert_eq!(text(item, "target"), f.target);
    assert_eq!(text(item, "target_digest"), hex(&original.entry_digest));
    assert_eq!(integer(item, "ordinal"), 0);
    for (field, amount) in [
        ("open_native", "100.00 EUR"),
        ("historical_base", "110.00 USD"),
        ("prior_valuation", "0.00 USD"),
        ("target_base", "120.00 USD"),
        ("delta", "10.00 USD"),
    ] {
        assert_eq!(text(item, field), amount);
    }
    let review = PostIntent::decode(&std::fs::read(&review_path).unwrap()).unwrap();
    assert_eq!(
        review.proposal().schema_minor,
        fa_model::entry::FX_ITEM_CARRYING_SCHEMA_MINOR
    );
    assert_eq!(
        review.proposal().base_totals.as_ref().unwrap().fx_law_oid,
        FxLawId::PeriodEndItemRevaluation.oid()
    );
    assert!(
        review
            .proposal()
            .legs
            .iter()
            .all(|leg| leg.dimension_set == original.proposal.legs[0].dimension_set)
    );
    let preview = ok(
        &f.f.book,
        &[
            "fx",
            "revalue",
            "--period",
            PERIOD,
            "--account",
            f.control(),
            "--rate",
            &rate,
            "--key",
            "allocated-preview",
            "--allocate-open-items",
            "--review-only",
        ],
    );
    assert_eq!(data(&preview).get("item_allocation"), Some(allocation));
    assert_eq!(head(&f.f.book), before_review);

    let (status, refused) = run(
        &f.f.book,
        &[
            "fx",
            "revalue",
            "--review",
            &review_path,
            "--digest",
            text(data(&reviewed), "review_digest"),
            "--allocate-open-items",
            "--dry-run",
        ],
        None,
    );
    assert_eq!(status, 2, "{}", refused.render());
    assert_eq!(
        head(&f.f.book),
        before_review,
        "restored reviews cannot override selectors"
    );

    let plan_path = f.f.save_plan(
        "allocated-closing",
        &review_path,
        text(data(&reviewed), "review_digest"),
    );
    let plan = PostPlan::decode(&std::fs::read(&plan_path).unwrap()).unwrap();
    assert_eq!(plan.proposal(), review.proposal());
    assert_eq!(head(&f.f.book), before_review);
    let revalued = f.f.commit(&plan_path);
    assert_eq!(
        f.f.entry(text(data(&revalued), "vid")).proposal,
        *review.proposal()
    );
    let closing_prefix = head(&f.f.book).to_string();
    let january = f.stock("2026-01-31");
    assert_eq!(net(&january, f.control()), sign * 11_000);
    assert_eq!(net(&january, f.valuation()), sign * 1_000);
    assert_eq!(net(&january, f.unrealized()), -sign * 1_000);

    f.refused_cash(&f.cash_args(
        "wrong-historical-law",
        "33.33 EUR",
        "43.33 USD",
        "SettlementCarryingBasis",
    ));
    f.refused_cash(&f.cash_args("wrong-spot-law", "33.33 EUR", "43.33 USD", "SpotClose"));
    let cash_plan = f.f.path("partial-cash.plan");
    let mut partial = f.cash_args(
        "partial",
        "33.33 EUR",
        "43.33 USD",
        "SettlementAllocatedCarrying",
    );
    partial.extend(["--dry-run".into(), "--plan-out".into(), cash_plan.clone()]);
    let before_partial = head(&f.f.book);
    let planned = f.cash(&partial);
    assert_eq!(text(&planned, "event"), "plan");
    assert_eq!(head(&f.f.book), before_partial);
    let partial_plan = PostPlan::decode(&std::fs::read(&cash_plan).unwrap()).unwrap();
    let stale_path = f.f.path("competing-cash.plan");
    let mut competing = f.cash_args(
        "competing",
        "33.33 EUR",
        "43.33 USD",
        "SettlementAllocatedCarrying",
    );
    competing.extend(["--dry-run".into(), "--plan-out".into(), stale_path.clone()]);
    assert_eq!(text(&f.cash(&competing), "event"), "plan");
    assert_eq!(head(&f.f.book), before_partial);
    let partial_post = f.f.commit(&cash_plan);
    let partial_vid = text(data(&partial_post), "vid").to_string();
    let partial_entry = f.f.entry(&partial_vid);
    assert_eq!(partial_entry.proposal, *partial_plan.proposal());
    let after_partial = head(&f.f.book);
    let (status, invalidated) = run(
        &f.f.book,
        &["commit", "--plan", &stale_path, "--grant", "read", "--yes"],
        None,
    );
    assert_eq!(status, 6, "{}", invalidated.render());
    assert_eq!(
        text(data(&invalidated), "refusal_id"),
        code::PLAN_INVALIDATED
    );
    assert_eq!(
        head(&f.f.book),
        after_partial,
        "a restored unrecorded plan cannot reuse pre-application carrying"
    );
    let basis = release(&partial_entry);
    let [component] = basis.items.as_slice() else {
        panic!("one cash component");
    };
    assert_eq!(
        (
            component.historical_relief.mantissa,
            component.total_relief.mantissa,
            component.valuation_relief.mantissa
        ),
        (3_666, 4_000, 334)
    );
    let applying = &partial_entry.proposal.legs[usize::from(component.applying_ordinal)];
    assert_eq!(applying.side, source_side.flipped());
    assert_eq!(applying.amount.mantissa, 3_333);
    assert_eq!(applying.base_amount.unwrap().mantissa, 3_666);
    // The typed receipt/payment names the party only on the open item. Its
    // cash stays untagged while conversion, realized FX and release copy it.
    // The legs are the item and its conversion, then the cash, the realized
    // FX and their conversion legs, then the valuation release.
    let source_dimensions = &original.proposal.legs[0].dimension_set;
    let partial_legs = &partial_entry.proposal.legs;
    assert_eq!(partial_legs.len(), 8);
    assert!(partial_legs[2].dimension_set.is_empty());
    for ordinal in [0, 1, 3, 4, 5, 6, 7] {
        assert_eq!(&partial_legs[ordinal].dimension_set, source_dimensions);
    }
    assert_eq!(
        applying.settles[0].target.entry_digest,
        original.entry_digest
    );
    let partial_stock = f.stock("2026-02-28");
    assert_eq!(net(&partial_stock, f.control()), sign * 7_334);
    assert_eq!(net(&partial_stock, f.valuation()), sign * 666);
    assert_eq!(net(&partial_stock, f.unrealized()), -sign * 666);
    assert_eq!(net(&partial_stock, "1100"), sign * 4_333);
    assert_eq!(net(&partial_stock, "4900"), -sign * 667);

    let final_post = f.cash(&f.cash_args(
        "final",
        "66.67 EUR",
        "86.67 USD",
        "SettlementAllocatedCarrying",
    ));
    let final_entry = f.f.entry(text(data(&final_post), "vid"));
    let final_basis = release(&final_entry);
    assert_eq!(
        (
            final_basis.items[0].historical_relief.mantissa,
            final_basis.items[0].total_relief.mantissa,
            final_basis.items[0].valuation_relief.mantissa
        ),
        (7_334, 8_000, 666)
    );
    let fully_settled = f.stock("2026-02-28");
    for account in [f.control(), f.valuation(), f.unrealized(), "3900"] {
        assert_eq!(net(&fully_settled, account), 0, "closed {account}");
    }
    assert_eq!(net(&fully_settled, "1100"), sign * 13_000);
    assert_eq!(net(&fully_settled, "4900"), -sign * 2_000);

    let before_retry = head(&f.f.book);
    let retry = f.f.commit(&cash_plan);
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(text(data(&retry), "vid"), partial_vid);
    let closing_retry = f.f.commit(&plan_path);
    assert_eq!(
        data(&closing_retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.f.book), before_retry);

    let undone = ok(
        &f.f.book,
        &[
            "reverse",
            &partial_vid,
            "--reason",
            "WrongAmount",
            "--effective",
            "2026-02-05",
            "--evidence",
            &f.f.evidence,
            "--grant",
            "read",
            "--yes",
        ],
    );
    let undo = f.f.entry(text(data(&undone), "vid"));
    assert_eq!(
        release(&undo),
        basis,
        "undo retains the exact allocation provenance"
    );
    assert_eq!(undo.proposal.legs.len(), partial_entry.proposal.legs.len());
    for (restored, original) in undo.proposal.legs.iter().zip(&partial_entry.proposal.legs) {
        assert_eq!(restored.account_ref, original.account_ref);
        assert_eq!(restored.amount, original.amount);
        assert_eq!(restored.base_amount, original.base_amount);
        assert_eq!(restored.dimension_set, original.dimension_set);
        assert_eq!(restored.side, original.side.flipped());
        assert!(
            restored.settles.is_empty(),
            "applications are restored through exact undo edges"
        );
    }
    let restored = f.stock("2026-02-28");
    assert_eq!(net(&restored, f.control()), sign * 3_666);
    assert_eq!(net(&restored, f.valuation()), sign * 334);
    assert_eq!(net(&restored, f.unrealized()), -sign * 334);
    assert_eq!(net(&restored, "1100"), sign * 8_667);
    let redone = ok(
        &f.f.book,
        &[
            "reverse",
            text(data(&undone), "vid"),
            "--reason",
            "WrongAmount",
            "--effective",
            "2026-02-05",
            "--evidence",
            &f.f.evidence,
            "--grant",
            "read",
            "--yes",
        ],
    );
    let redone_entry = f.f.entry(text(data(&redone), "vid"));
    assert_eq!(
        release(&redone_entry),
        basis,
        "redo retains the original allocation instead of repricing it"
    );
    let redone_stock = f.stock("2026-02-28");
    for account in [
        f.control(),
        f.valuation(),
        f.unrealized(),
        "1100",
        "3900",
        "4900",
    ] {
        assert_eq!(net(&redone_stock, account), net(&fully_settled, account));
    }

    // The actual producer must export reversal ancestry that the independent
    // verifier can reproduce from its signed complete prefix.
    let certificate_file = f.f.dir.join("allocated-redo.cert");
    let (status, certified) = run_many(
        &f.f.book,
        &[
            "tb",
            "--functional",
            "--as-of",
            "2026-02-28",
            "--certificate-out",
            certificate_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(status, 0, "{certified:?}");
    assert_eq!(certified.len(), 2);
    assert_eq!(text(&certified[1], "event"), "report_certificate");
    let certificate =
        fa::ReportArtifact::decode(&std::fs::read(&certificate_file).unwrap()).unwrap();
    let locator = format!("C:{}", text(data(&certified[1]), "oid"));
    let checkpoint = ok(&f.f.book, &["checkpoint", "create", "--grant", "witness"]);
    let signed = ok(
        &f.f.book,
        &[
            "proof",
            "signed-checkpoint",
            "--state",
            text(data(&checkpoint), "oid"),
        ],
    );
    let key: [u8; 32] = decode_hex(text(data(&signed), "checkpoint_public_key"))
        .try_into()
        .unwrap();
    let exported = ok(
        &f.f.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &locator,
            "--state",
            text(data(&checkpoint), "oid"),
        ],
    );
    let verified = fa_verify::report::verify_report_expected(
        &decode_hex(text(data(&exported), "bytes")),
        &[key],
        None,
        Some(&decode_hex(text(data(&exported), "receipt"))),
        Some(certificate.digest()),
    )
    .expect("native allocated undo and redo reproduce from the signed functional artifact");
    assert_eq!(verified.output, certificate.output());
    assert!(verified.functional_trial_balance.is_some());

    let undone_again = ok(
        &f.f.book,
        &[
            "reverse",
            text(data(&redone), "vid"),
            "--reason",
            "WrongAmount",
            "--effective",
            "2026-02-05",
            "--evidence",
            &f.f.evidence,
            "--grant",
            "read",
            "--yes",
        ],
    );
    assert_eq!(release(&f.f.entry(text(data(&undone_again), "vid"))), basis);
    let restored_again = f.stock("2026-02-28");
    for account in [
        f.control(),
        f.valuation(),
        f.unrealized(),
        "1100",
        "3900",
        "4900",
    ] {
        assert_eq!(net(&restored_again, account), net(&restored, account));
    }
    // A fresh application still computes and retains its complete current
    // source, including the intervening exact reversal chain.
    let (cash_side, applying_side) = if liability {
        ("credit", "debit")
    } else {
        ("debit", "credit")
    };
    let reapplied_intent = f.f.file(
        "reapplied.json",
        &format!(
            r#"{{"effective_date":"2026-02-05","idempotency_key":"reapplied-json","legs":[{{"side":"{cash_side}","account":"1100","amount":"43.33 USD"}},{{"side":"{applying_side}","account":"{}","party":"PARTY","amount":"33.33 EUR","settles":[{{"entry":"{}","ordinal":0,"amount":"33.33 EUR"}}]}}],"fx":{{"law":"SettlementAllocatedCarrying","rates":["{}"],"conversion_account":"3900","realized_fx_account":"4900"}}}}"#,
            f.control(), f.target, f.rate,
        ),
    );
    let reapplied = ok(
        &f.f.book,
        &[
            "post",
            "--intent",
            &reapplied_intent,
            "--evidence",
            &f.f.evidence,
            "--yes",
        ],
    );
    let replacement_basis = release(&f.f.entry(text(data(&reapplied), "vid")));
    assert_eq!(
        (
            replacement_basis.items[0].historical_relief.mantissa,
            replacement_basis.items[0].total_relief.mantissa,
            replacement_basis.items[0].valuation_relief.mantissa
        ),
        (3_666, 4_000, 334)
    );
    assert_ne!(
        replacement_basis.items[0].source_digest, component.source_digest,
        "the reapplied source binds the intervening full application and undo"
    );
    let settled_again = f.stock("2026-02-28");
    for account in [
        f.control(),
        f.valuation(),
        f.unrealized(),
        "1100",
        "3900",
        "4900",
    ] {
        assert_eq!(net(&settled_again, account), net(&fully_settled, account));
    }
    let unchanged_january = f.stock("2026-01-31");
    for field in ["rows", "totals", "entries", "fold_digest"] {
        assert_eq!(
            data(&unchanged_january).get(field),
            data(&january).get(field),
            "{field}"
        );
    }
    let historical = ok(
        &f.f.book,
        &[
            "tb",
            "--functional",
            "--as-of",
            "2026-01-31",
            "--as-known-at",
            &closing_prefix,
        ],
    );
    assert_eq!(data(&historical), data(&january));
    assert_eq!(
        f.f.entry(&f.target),
        original,
        "cash workflows never reprice the original item"
    );
    ok(&f.f.book, &["verify", "open-items"]);
    ok(&f.f.book, &["verify", "fx-conversion"]);
}

#[test]
fn allocated_receipt_releases_rounded_item_valuation_and_exact_undo_after_reopen() {
    allocated_cash_workflow(false);
}

#[test]
fn allocated_payment_releases_rounded_item_valuation_and_exact_undo_after_reopen() {
    allocated_cash_workflow(true);
}

/// `fa fx revalue --allocate-open-items --yes` for the customer item at the
/// end of `period`, using the closing rate `rate`.
fn revalue_items(f: &AllocatedFixture, period: &str, rate: &str, key: &str) -> String {
    let posted = ok(
        &f.f.book,
        &[
            "fx",
            "revalue",
            "--period",
            period,
            "--account",
            f.control(),
            "--rate",
            rate,
            "--key",
            key,
            "--allocate-open-items",
            "--evidence",
            &f.f.evidence,
            "--yes",
        ],
    );
    text(data(&posted), "vid").to_string()
}

fn reverse_entry(f: &AllocatedFixture, vid: &str) -> (i32, Json) {
    run(
        &f.f.book,
        &[
            "reverse",
            vid,
            "--reason",
            "DataEntryError",
            "--evidence",
            &f.f.evidence,
            "--grant",
            "read",
            "--yes",
        ],
        None,
    )
}

/// fa-pen1: the exact Reversal of an item revaluation returns the item to its
/// recorded valuation from the revaluation's own Rate evidence, so the invoice
/// it valued can then be reversed with no closing rate made up to zero it.
#[test]
fn a_revalued_invoice_is_undone_without_an_invented_rate() {
    let f = AllocatedFixture::new(false);
    let closing = f.f.closing_rate(12);
    let rate = format!("D:{}", text(data(&closing), "oid"));
    let revaluation = revalue_items(&f, PERIOD, &rate, "item-close");
    let valued = f.stock("2026-01-31");
    assert_eq!(net(&valued, "1200"), 11_000);
    assert_eq!(net(&valued, "1290"), 1_000);
    assert_eq!(net(&valued, "4700"), -1_000);

    // The invoice cannot go while it carries the valuation.
    let before = head(&f.f.book);
    let (status, refused) = reverse_entry(&f, &f.target);
    assert_ne!(status, 0, "{}", refused.render());
    assert_eq!(head(&f.f.book), before);

    let (status, undone) = reverse_entry(&f, &revaluation);
    assert_eq!(status, 0, "{}", undone.render());
    let undo_vid = text(data(&undone), "vid").to_string();
    let undo = f.f.entry(&undo_vid);
    let original = f.f.entry(&revaluation);
    assert_eq!(undo.proposal.class, EntryClass::REVERSAL);
    // Law 9 is read at schema minor 4 or later, by the kernel and by the
    // independent verifier that `verify_atomic_fx_report` runs below.
    assert!(
        undo.proposal.schema_minor >= fa_model::entry::FX_ITEM_CARRYING_SCHEMA_MINOR,
        "{}",
        undo.proposal.schema_minor
    );
    assert!(
        undo.proposal
            .extensions
            .iter()
            .all(|(tag, _)| *tag != FX_REVALUATION_EXTENSION),
        "the undo inherits its target's allocation instead of repeating it"
    );
    let (undo_totals, totals) = (
        undo.proposal.base_totals.as_ref().unwrap(),
        original.proposal.base_totals.as_ref().unwrap(),
    );
    assert_eq!(
        undo_totals.fx_law_oid,
        FxLawId::PeriodEndItemRevaluation.oid()
    );
    assert_eq!(
        undo_totals.rate_doc_oids, totals.rate_doc_oids,
        "the undo cites the revaluation's own closing rate"
    );
    assert_eq!(
        undo.proposal.effective_date,
        original.proposal.effective_date
    );
    for (restored, valued) in undo.proposal.legs.iter().zip(&original.proposal.legs) {
        assert_eq!(restored.account_ref, valued.account_ref);
        assert_eq!(restored.base_amount, valued.base_amount);
        assert_eq!(restored.side, valued.side.flipped());
    }
    let restored = f.stock("2026-01-31");
    assert_eq!(net(&restored, "1200"), 11_000);
    assert_eq!(net(&restored, "1290"), 0);
    assert_eq!(net(&restored, "4700"), 0);

    // An undo is not undone again: the revaluation is posted afresh.
    let before = head(&f.f.book);
    let (status, refused) = reverse_entry(&f, &undo_vid);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(
        text(data(&refused), "refusal_id"),
        code::ITEM_REVALUATION_UNDO
    );
    assert_eq!(head(&f.f.book), before);

    let (status, cleared) = reverse_entry(&f, &f.target);
    assert_eq!(status, 0, "{}", cleared.render());
    let cleared = f.stock("2026-01-31");
    for account in ["1200", "1290", "4000", "4700"] {
        assert_eq!(net(&cleared, account), 0, "{account}");
    }
    verify_atomic_fx_report(&f.f);
}

/// fa-pen1: once a receipt has changed the item, the revaluation is no longer
/// undone exactly. The refusal names the receipt and offers the way that
/// works: value the remaining item again at the next period end.
#[test]
fn a_receipt_after_an_item_revaluation_is_named_and_the_item_is_valued_again() {
    let f = AllocatedFixture::new(false);
    let closing = f.f.closing_rate(12);
    let rate = format!("D:{}", text(data(&closing), "oid"));
    let revaluation = revalue_items(&f, PERIOD, &rate, "item-close");
    let receipt = f.cash(&f.cash_args(
        "partial",
        "33.33 EUR",
        "43.33 USD",
        "SettlementAllocatedCarrying",
    ));
    let receipt_vid = text(data(&receipt), "vid").to_string();

    let before = head(&f.f.book);
    let (status, refused) = reverse_entry(&f, &revaluation);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(head(&f.f.book), before);
    let event = data(&refused);
    assert_eq!(text(event, "refusal_id"), code::ITEM_REVALUATION_UNDO);
    let refusal = event.get("refusal").unwrap();
    assert!(
        text(refusal, "what_failed").contains(&receipt_vid),
        "{}",
        refused.render()
    );
    let fix = refusal.get("fix").unwrap();
    // The command needs a closing-rate document the operator chooses, so the
    // fix names it as text with that slot open rather than as a runnable argv.
    assert_eq!(fix.get("argv"), Some(&Json::Null), "{}", refused.render());
    let advice = text(fix, "text");
    assert!(
        advice.contains("at a period end after FY2026-P01"),
        "{advice}"
    );
    assert!(
        advice.contains(
            "`fa fx revalue --period <later-period> --account 1200 \
             --rate D:<closing-rate-oid> --key <key> --allocate-open-items --yes`"
        ),
        "{advice}"
    );
    assert!(
        !advice.contains("fa reverse"),
        "undoing the receipt would be a later effect too"
    );

    // Following the advice at February's end values the 66.67 EUR still open.
    let february =
        f.f.rate("closing-feb", "period_close", "2026-02-28", 13, "HalfEven");
    revalue_items(
        &f,
        "FY2026-P02",
        &format!("D:{}", text(data(&february), "oid")),
        "item-close-feb",
    );
    let valued = f.stock("2026-02-28");
    assert_eq!(net(&valued, "1200") + net(&valued, "1290"), 8_667);
}
