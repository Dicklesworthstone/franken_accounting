//! Counterfactual invoices must retain the complete sale and native cost relief
//! together, while their quantities and carrying values come only from the
//! isolated scenario history.

use super::*;

fn read_cap() -> fa_policy::Capability {
    fa_policy::Capability::embedded(fa_model::principal_vid("owner"), &["read"]).unwrap()
}

fn fork(book: &Path, name: &str) {
    ok(
        book,
        "fork inventory-invoice scenario",
        &["scenario", "fork", name, "--json"],
    );
}

fn args(evidence: &str, number: &str, scenario: &str, lines: &[&str]) -> Vec<String> {
    let mut args = invoice_args(evidence, number, lines);
    args.extend(["--scenario".into(), scenario.into()]);
    args
}

fn group_entries(book: &Path, name: &str, output: &Json) -> Vec<Entry> {
    let mut owner = open(book);
    let read = read_cap();
    let materialized = owner.materialize_scenario(&read, name).unwrap().unwrap();
    arr(output, "members")
        .iter()
        .map(|member| {
            let entry = VId(u128::from_str_radix(text(member, "entry"), 16).unwrap());
            materialized
                .book
                .read_entry(&read, entry)
                .unwrap()
                .unwrap()
                .unwrap()
                .0
        })
        .collect()
}

fn assert_group(book: &Path, name: &str, output: &Json, sale: &str, cost: &str, quantity: &str) {
    let entries = group_entries(book, name, output);
    assert_eq!(entries.len(), 2);
    let owner = open(book);
    let context = owner.context();
    let amount = |text| Amount::parse(text, &context.units).unwrap();
    let account = |code| account_vid(context.book_id, code);
    let invoice = &entries[0].proposal;
    let control = invoice
        .legs
        .iter()
        .find(|leg| leg.account_ref == account("1100"))
        .unwrap();
    assert_eq!(control.side, Side::Debit);
    assert_eq!(control.amount, amount(sale));
    let disposal = &entries[1].proposal;
    let basis = disposal.lot_disposal_basis().unwrap().unwrap();
    assert_eq!(basis.account, account("1400"));
    assert_eq!(basis.quantity, amount(quantity));
    assert_eq!(disposal.legs[0].amount, amount(quantity));
    assert_eq!(disposal.legs[2].amount, amount(cost));
    assert_eq!(disposal.legs[2].side, Side::Credit);
    assert_eq!(disposal.legs[3].account_ref, account("5100"));
    assert_eq!(disposal.legs[3].side, Side::Debit);
    assert_eq!(disposal.legs[3].amount, amount(cost));
    let view = owner.scenario(&read_cap(), name).unwrap().unwrap().unwrap();
    let first = usize::try_from(int(output, "ordinal").unwrap()).unwrap() - 1;
    let planned = &view.intents[first..first + 2];
    assert_eq!(planned[0].record, planned[1].record);
    assert_eq!(planned[0].recorded_at, planned[1].recorded_at);
    assert_eq!(
        Some(i128::from(planned[0].recorded_at.0)),
        int(output, "recorded_at")
    );
    assert_eq!(
        format!("{:032x}", planned[0].record.0),
        text(output, "control_entry")
    );
    assert_eq!(basis.scenario.unwrap().ordinal as usize, first + 2);
    let read = read_cap();
    for (index, member) in arr(output, "members").iter().enumerate() {
        assert_eq!(int(member, "ordinal"), Some((first + index + 1) as i128));
        let vid = VId(u128::from_str_radix(text(member, "entry"), 16).unwrap());
        assert!(
            owner.read_entry(&read, vid).unwrap().unwrap().is_none(),
            "a hypothetical invoice member escaped onto trunk"
        );
    }
}

fn scenario_purchase(
    dir: &Path,
    book: &Path,
    evidence: &str,
    scenario: &str,
    key: &str,
    cost: &str,
) -> Json {
    let path = write(
        dir,
        &format!("{key}.json"),
        &format!(
            r#"{{"effective_date":"2026-03-12","idempotency_key":"{key}","legs":[
                {{"side":"debit","account":"1400","amount":"10.000000 SHARE"}},
                {{"side":"credit","account":"1499","amount":"10.000000 SHARE"}},
                {{"side":"debit","account":"1400","amount":"{cost} USD"}},
                {{"side":"credit","account":"1000","amount":"{cost} USD"}}
            ]}}"#
        ),
    );
    doc(&ok(
        book,
        "buy inventory only in the scenario",
        &[
            "post",
            "--intent",
            &path,
            "--evidence",
            evidence,
            "--scenario",
            scenario,
            "--json",
        ],
    ))
}

#[test]
fn scenario_inventory_invoice_retains_one_group_and_replays_fork_cost() -> std::io::Result<()> {
    let (dir, book, evidence) = fixture("FIFO")?;
    fork(&book, "forecast");
    ok(
        &book,
        "exhaust actual inventory after the fork",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "20.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-15",
            "--key",
            "actual-sale",
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    let trunk_lots = remaining_lots(&book, "1400");
    let before = frontier(&book);
    let line = FIFO_THREE.replace("qty=3", "qty=12");
    let request = args(&evidence, "forecast-sale", "forecast", &[&line]);
    let output = invoke(
        &book,
        "record complete hypothetical inventory invoice",
        &request,
    );
    assert_eq!(field(&output, "event"), Some("scenario_batch_run"));
    let recorded = doc(&output);
    assert_eq!(recorded.get("rehearsed"), Some(&Json::Bool(true)));
    assert_group(
        &book,
        "forecast",
        &recorded,
        "300.00 USD",
        "104.00 USD",
        "12.000000 SHARE",
    );
    let Json::Int(before) = before else {
        panic!("integer frontier")
    };
    assert_eq!(frontier(&book), Json::Int(before + 1));
    assert_eq!(remaining_lots(&book, "1400"), trunk_lots);
    let certified = ok(
        &book,
        "certify the complete hypothetical sale",
        &[
            "scenario",
            "diff",
            "forecast",
            "--period",
            "FY2026-P03",
            "--certify",
            "--json",
        ],
    );
    let lines: Vec<_> = certified.lines().collect();
    assert_eq!(lines.len(), 2);
    let original_diff = doc(lines[0]);
    let certificate = doc(lines[1]);
    let handle = format!("C:{}", text(&certificate, "oid"));
    acquisition(&dir, &book, &evidence, "actual-high-cost-purchase");
    invoke(
        &book,
        "a later scenario sale consumes its own remaining lots",
        &args(&evidence, "later-forecast-sale", "forecast", &[FIFO_THREE]),
    );
    let replayed = ok(
        &book,
        "replay the original complete invoice certificate after both histories advanced",
        &["replay", &handle, "--json"],
    );
    assert_eq!(doc(&replayed), original_diff);
    Ok(())
}

#[test]
fn scenario_inventory_invoice_retry_preserves_group_after_stock_changes_and_discard()
-> std::io::Result<()> {
    let (dir, book, evidence) = fixture("FIFO")?;
    fork(&book, "exhaustion");
    let line = FIFO_THREE.replace("qty=3", "qty=20");
    let mut request = args(&evidence, "full-stock-sale", "exhaustion", &[&line]);
    request.extend([
        "--key".into(),
        "x".repeat(fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES),
    ]);
    let original = doc(&invoke(&book, "sell all hypothetical stock", &request));
    assert_group(
        &book,
        "exhaustion",
        &original,
        "500.00 USD",
        "120.00 USD",
        "20.000000 SHARE",
    );
    let retained = open(&book)
        .scenario(&read_cap(), "exhaustion")
        .unwrap()
        .unwrap()
        .unwrap()
        .intents;
    scenario_purchase(
        &dir,
        &book,
        &evidence,
        "exhaustion",
        "new-hypothetical-stock",
        "500.00",
    );
    for discarded in [false, true] {
        if discarded {
            ok(
                &book,
                "discard the scenario without deleting its historical group",
                &["scenario", "discard", "exhaustion", "--json"],
            );
        }
        let head = frontier(&book);
        let replay = doc(&invoke(&book, "retry the same invoice group", &request));
        assert_eq!(replay.get("already_recorded"), Some(&Json::Bool(true)));
        assert_eq!(replay.get("rehearsed"), Some(&Json::Bool(false)));
        assert_eq!(replay.get("members"), original.get("members"));
        assert_eq!(replay.get("control_entry"), original.get("control_entry"));
        assert_eq!(replay.get("recorded_at"), original.get("recorded_at"));
        assert_eq!(frontier(&book), head);
        let view = open(&book)
            .scenario(&read_cap(), "exhaustion")
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(view.intents.len(), 3);
        assert_eq!(&view.intents[..2], retained.as_slice());
        let mut changed = request.clone();
        let index = changed.iter().position(|word| word == "--line").unwrap() + 1;
        changed[index] = changed[index].replace("25.00", "26.00");
        refused(
            &book,
            "same scenario invoice key with changed price",
            &changed,
            &[6],
        );
        assert_eq!(frontier(&book), head);
    }
    Ok(())
}

#[test]
fn foreign_scenario_inventory_invoice_keeps_native_cost_and_retries_after_cash_and_discard()
-> std::io::Result<()> {
    let (dir, book, evidence) = fixture("FIFO")?;
    let chart = write(
        &dir,
        "foreign-sale-accounts.json",
        r#"{"accounts":[{"code":"1200","name":"Foreign receivables","type":"Asset","unit":"EUR"},{"code":"4100","name":"Foreign sales","type":"Revenue","unit":"EUR"},{"code":"2990","name":"Conversion","type":"Liability","unit":"any-currency"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(
        &book,
        "declare foreign sale accounts",
        &["chart", "import", &chart, "--json"],
    );
    let mut rates = Vec::new();
    for (purpose, numerator) in [("spot_close", "12"), ("settlement", "15")] {
        let path = write(
            &dir,
            &format!("foreign-stock-{purpose}.json"),
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{numerator}","rate_den":"10","rounding":"HalfEven","as_of":"2026-03-15","retrieved_at_ns":1,"purpose":"{purpose}","source":"foreign inventory scenario fixture"}}"#,
            ),
        );
        let added = doc(&ok(
            &book,
            "retain rate before the stock forecast",
            &["fx", "rate", "add", "--from-json", &path, "--json"],
        ));
        rates.push(format!("D:{}", text(&added, "oid")));
    }
    fork(&book, "foreign-stock");
    ok(
        &book,
        "exhaust actual stock after the foreign forecast fork",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "20.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-15",
            "--key",
            "actual-foreign-stock-sale",
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    let trunk_lots = remaining_lots(&book, "1400");
    let trunk = doc(&ok(
        &book,
        "actual balances before hypothetical sale",
        &["tb", "--period", "FY2026-P03", "--json"],
    ));
    let line = FIFO_THREE
        .replace("qty=3", "qty=12")
        .replace("25.00 USD", "25.00 EUR");
    let mut request = args(&evidence, "foreign-stock-sale", "foreign-stock", &[&line]);
    for (flag, value) in [("--receivable", "1200"), ("--revenue", "4100")] {
        let index = request.iter().position(|word| word == flag).unwrap() + 1;
        request[index] = value.to_string();
    }
    request.extend(["--fx-rate".into(), rates[0].clone()]);
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let original = doc(&invoke(
        &book,
        "run foreign sale and native stock relief together",
        &request,
    ));
    assert_eq!(arr(&original, "members").len(), 2);
    assert_eq!(
        open(&book).head(&read_cap()).unwrap().unwrap().0,
        before.0 + 1
    );
    let entries = group_entries(&book, "foreign-stock", &original);
    let invoice = &entries[0].proposal;
    assert_eq!(
        invoice.base_totals.as_ref().unwrap().fx_law_oid,
        fa::FxLawId::SpotClose.oid()
    );
    assert_eq!(invoice.legs[0].amount.mantissa, 30_000);
    assert_eq!(invoice.legs[0].base_amount.unwrap().mantissa, 36_000);
    assert_eq!(invoice.legs[0].side, Side::Debit);
    assert_eq!(invoice.legs[1].amount.mantissa, 30_000);
    assert_eq!(invoice.legs[1].base_amount.unwrap().mantissa, 36_000);
    assert_eq!(invoice.legs[1].side, Side::Credit);
    let disposal = &entries[1].proposal;
    let basis = disposal.lot_disposal_basis().unwrap().unwrap();
    let source_book = open(&book);
    let units = &source_book.context().units;
    assert_eq!(
        basis.quantity,
        Amount::parse("12.000000 SHARE", units).unwrap()
    );
    assert_eq!(
        disposal.legs[2].amount,
        Amount::parse("104.00 USD", units).unwrap()
    );
    assert_eq!(disposal.legs[2].side, Side::Credit);
    assert_eq!(
        disposal.legs[3].amount,
        Amount::parse("104.00 USD", units).unwrap()
    );
    assert_eq!(disposal.legs[3].side, Side::Debit);
    assert!(
        disposal.base_totals.is_none(),
        "native inventory cost is not repriced at the invoice FX rate"
    );
    assert_eq!(basis.scenario.unwrap().ordinal, 2);
    drop(source_book);
    let owner = open(&book);
    let retained = owner
        .scenario(&read_cap(), "foreign-stock")
        .unwrap()
        .unwrap()
        .unwrap()
        .intents;
    assert_eq!(retained[0].record, retained[1].record);
    let read = read_cap();
    for member in arr(&original, "members") {
        let vid = VId(u128::from_str_radix(text(member, "entry"), 16).unwrap());
        assert!(owner.read_entry(&read, vid).unwrap().unwrap().is_none());
    }
    drop(owner);

    ok(
        &book,
        "consume the forecast's remaining native inventory",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "8.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-15",
            "--key",
            "later-foreign-stock-relief",
            "--evidence",
            &evidence,
            "--scenario",
            "foreign-stock",
            "--json",
        ],
    );
    let target = text(&arr(&original, "members")[0], "entry");
    let applied = format!("{target}:0=300.00 EUR");
    let receipt_args = [
        "receipt",
        "--party",
        "CUSTOMER",
        "--number",
        "FOREIGN-STOCK-WIRE",
        "--date",
        "2026-03-15",
        "--cash",
        "1000",
        "--receivable",
        "1200",
        "--amount",
        "450.00 USD",
        "--applies",
        &applied,
        "--fx-rate",
        &rates[1],
        "--conversion",
        "2990",
        "--realized-fx",
        "4900",
        "--evidence",
        &evidence,
        "--scenario",
        "foreign-stock",
        "--json",
    ];
    let receipt = doc(&ok(
        &book,
        "settle the complete hypothetical foreign invoice",
        &receipt_args,
    ));
    let receipt_vid = VId(u128::from_str_radix(text(&receipt, "entry"), 16).unwrap());
    let mut owner = open(&book);
    let read = read_cap();
    let materialized = owner
        .materialize_scenario(&read, "foreign-stock")
        .unwrap()
        .unwrap();
    let receipt_entry = materialized
        .book
        .read_entry(&read, receipt_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    let control = receipt_entry
        .proposal
        .legs
        .iter()
        .find(|leg| !leg.settles.is_empty())
        .unwrap();
    assert_eq!(control.amount.mantissa, 30_000);
    assert_eq!(control.base_amount.unwrap().mantissa, 36_000);
    let realized = receipt_entry
        .proposal
        .legs
        .iter()
        .find(|leg| leg.account_ref == account_vid(owner.context().book_id, "4900"))
        .unwrap();
    assert_eq!(realized.amount.mantissa, 9_000);
    assert_eq!(realized.side, Side::Credit);
    assert!(
        owner
            .read_entry(&read, receipt_vid)
            .unwrap()
            .unwrap()
            .is_none()
    );
    drop(materialized);
    drop(owner);

    for discarded in [false, true] {
        if discarded {
            ok(
                &book,
                "discard the completed foreign forecast",
                &["scenario", "discard", "foreign-stock", "--json"],
            );
        }
        let before = open(&book).head(&read_cap()).unwrap().unwrap();
        let retried = doc(&invoke(
            &book,
            "retry the same foreign sale and cost group",
            &request,
        ));
        assert_eq!(retried.get("already_recorded"), Some(&Json::Bool(true)));
        assert_eq!(retried.get("rehearsed"), Some(&Json::Bool(false)));
        for field in ["control_entry", "recorded_at", "ordinal", "members"] {
            assert_eq!(retried.get(field), original.get(field), "{field}");
        }
        let cash_retry = doc(&ok(
            &book,
            "retry the settled foreign inventory receipt",
            &receipt_args,
        ));
        assert_eq!(cash_retry.get("already_recorded"), Some(&Json::Bool(true)));
        assert_eq!(
            cash_retry.get("control_entry"),
            receipt.get("control_entry")
        );
        let view = open(&book)
            .scenario(&read_cap(), "foreign-stock")
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(view.intents.len(), 4);
        assert_eq!(&view.intents[..2], retained.as_slice());
        let mut changed = request.clone();
        let line = changed.iter().position(|arg| arg == "--line").unwrap() + 1;
        changed[line] = changed[line].replace("25.00 EUR", "26.00 EUR");
        refused(
            &book,
            "changing foreign price cannot replace a retained stock group",
            &changed,
            &[6],
        );
        assert_eq!(open(&book).head(&read_cap()).unwrap().unwrap(), before);
    }
    assert_eq!(remaining_lots(&book, "1400"), trunk_lots);
    assert_eq!(
        doc(&ok(
            &book,
            "actual balances after foreign forecast retries",
            &["tb", "--period", "FY2026-P03", "--json"]
        ))
        .get("rows"),
        trunk.get("rows")
    );
    Ok(())
}

#[test]
fn scenario_invoice_keys_are_separate_from_real_sales_and_other_scenarios() -> std::io::Result<()> {
    let (dir, book, evidence) = fixture("FIFO")?;
    fork(&book, "one");
    fork(&book, "two");
    let actual = doc(&invoke(
        &book,
        "post the actual invoice with the shared number",
        &invoice_args(&evidence, "same-number", &[FIFO_THREE]),
    ));
    let one = doc(&invoke(
        &book,
        "hypothetical sale in a scenario forked before the real invoice",
        &args(&evidence, "same-number", "one", &[FIFO_THREE]),
    ));
    let two = doc(&invoke(
        &book,
        "same invoice number in another isolated scenario",
        &args(&evidence, "same-number", "two", &[FIFO_THREE]),
    ));
    let actual_entries: Vec<_> = arr(&actual, "members")
        .iter()
        .map(|member| text(member, "vid"))
        .collect();
    let one_entries: Vec<_> = arr(&one, "members")
        .iter()
        .map(|member| text(member, "entry"))
        .collect();
    let two_entries: Vec<_> = arr(&two, "members")
        .iter()
        .map(|member| text(member, "entry"))
        .collect();
    assert!(
        one_entries
            .iter()
            .all(|entry| !actual_entries.contains(entry))
    );
    assert!(two_entries.iter().all(|entry| !one_entries.contains(entry)));
    assert_group(
        &book,
        "one",
        &one,
        "75.00 USD",
        "30.00 USD",
        "3.000000 SHARE",
    );
    assert_group(
        &book,
        "two",
        &two,
        "75.00 USD",
        "30.00 USD",
        "3.000000 SHARE",
    );

    // A scenario forked after the real invoice already holds it, so the
    // number is taken there as it is on trunk, and the refusal shows by what.
    fork(&book, "late");
    let head = frontier(&book);
    for line in [FIFO_THREE, "amount=\"75.00 USD\""] {
        let out = refused(
            &book,
            "enter the real invoice again in a scenario that holds it",
            &args(&evidence, "same-number", "late", &[line]),
            &[6],
        );
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-032"), "{out}");
        assert!(
            actual_entries
                .iter()
                .any(|entry| out.contains(&format!("`fa entry show {entry}`"))),
            "{out}"
        );
        assert_eq!(frontier(&book), head);
    }
    // An entry that exists only in a scenario is shown by the scenario.
    let again = write(
        &dir,
        "same-document.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"another-key","document":{"kind":"invoice","number":"same-number","party":"CUSTOMER"},"legs":[
            {"side":"debit","account":"1100","amount":"75.00 USD","party":"CUSTOMER"},
            {"side":"credit","account":"4000","amount":"75.00 USD"}
        ]}"#,
    );
    let (code, out, err) = run(
        &book,
        "enter a hypothetical invoice again under another key",
        &[
            "post",
            "--intent",
            &again,
            "--scenario",
            "one",
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(code, 6, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-032"), "{out}");
    assert!(out.contains("`fa scenario show one`"), "{out}");
    assert!(!out.contains("fa entry show"), "{out}");
    assert_eq!(frontier(&book), head);
    Ok(())
}

#[test]
fn scenario_invoice_identity_survives_changes_between_stock_and_service_lines()
-> std::io::Result<()> {
    let (_dir, book, evidence) = fixture("FIFO")?;
    let service = "amount=\"75.00 USD\"";
    for (name, first, changed, count) in [
        ("stock-first", FIFO_THREE, service, 2),
        ("service-first", service, FIFO_THREE, 1),
    ] {
        fork(&book, name);
        let request = args(&evidence, "same-document", name, &[first]);
        let original = doc(&invoke(
            &book,
            "retain the original invoice shape",
            &request,
        ));
        let head = frontier(&book);
        refused(
            &book,
            "changing stock lines cannot create a second sale for this invoice",
            &args(&evidence, "same-document", name, &[changed]),
            &[6],
        );
        assert_eq!(frontier(&book), head);
        assert_eq!(
            open(&book)
                .scenario(&read_cap(), name)
                .unwrap()
                .unwrap()
                .unwrap()
                .intents
                .len(),
            count
        );
        for discarded in [false, true] {
            if discarded {
                ok(
                    &book,
                    "discard a retained invoice scenario",
                    &["scenario", "discard", name, "--json"],
                );
            }
            let head = frontier(&book);
            let retried = doc(&invoke(
                &book,
                "retry the unchanged invoice shape",
                &request,
            ));
            assert_eq!(retried.get("already_recorded"), Some(&Json::Bool(true)));
            assert_eq!(retried.get("control_entry"), original.get("control_entry"));
            assert_eq!(retried.get("recorded_at"), original.get("recorded_at"));
            assert_eq!(frontier(&book), head);
        }
    }
    Ok(())
}

#[test]
fn legacy_scenario_invoice_keys_retry_without_creating_a_second_sale() -> std::io::Result<()> {
    let (dir, book, evidence) = fixture("FIFO")?;
    fork(&book, "legacy-invoice");
    // This is the ordinary invoice proposal emitted before typed scenario
    // invoices acquired a shared stock/service namespace. Retain it through
    // fa post so the test preserves that old wire identity independently of
    // the new invoice implementation.
    let legacy = write(
        &dir,
        "legacy-invoice.json",
        r#"{"effective_date":"2026-03-15","description":"Invoice legacy-sale, CUSTOMER","idempotency_key":"invoice:legacy-sale","legs":[
            {"side":"debit","account":"1100","amount":"75.00 USD","party":"CUSTOMER"},
            {"side":"credit","account":"4000","amount":"75.00 USD"}
        ]}"#,
    );
    let posting = [
        "post",
        "--intent",
        &legacy,
        "--scenario",
        "legacy-invoice",
        "--evidence",
        &evidence,
        "--json",
    ];
    let original = doc(&ok(
        &book,
        "retain an invoice with the legacy raw key",
        &posting,
    ));
    let view = open(&book)
        .scenario(&read_cap(), "legacy-invoice")
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        view.intents[0].intent.proposal().idempotency_key,
        b"invoice:legacy-sale"
    );
    let head = frontier(&book);
    // The typed command also claims the document, which the old posting did
    // not, so it cannot repeat that posting whatever its lines are.
    for line in [FIFO_THREE, "amount=\"75.00 USD\""] {
        let out = refused(
            &book,
            "an old invoice cannot acquire a second identity through the typed command",
            &args(&evidence, "legacy-sale", "legacy-invoice", &[line]),
            &[6],
        );
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-032"), "{out}");
        assert!(out.contains(text(&original, "entry")), "{out}");
        assert_eq!(frontier(&book), head);
    }
    for discarded in [false, true] {
        if discarded {
            ok(
                &book,
                "discard legacy scenario",
                &["scenario", "discard", "legacy-invoice", "--json"],
            );
        }
        let head = frontier(&book);
        let retried = doc(&ok(&book, "retry the old posting unchanged", &posting));
        assert_eq!(retried.get("already_recorded"), Some(&Json::Bool(true)));
        assert_eq!(retried.get("control_entry"), original.get("control_entry"));
        assert_eq!(retried.get("entry"), original.get("entry"));
        assert_eq!(frontier(&book), head);
        assert_eq!(
            open(&book)
                .scenario(&read_cap(), "legacy-invoice")
                .unwrap()
                .unwrap()
                .unwrap()
                .intents,
            view.intents
        );
    }
    Ok(())
}

#[test]
fn service_scenario_invoice_does_not_reuse_a_real_invoice_identity() -> std::io::Result<()> {
    let (_dir, book, evidence) = fixture("FIFO")?;
    let service = "amount=\"75.00 USD\"";
    // The forecast starts before the real invoice exists. In a scenario that
    // already holds it, the number is taken as it is on trunk.
    fork(&book, "service-forecast");
    let actual = doc(&invoke(
        &book,
        "post the real service invoice",
        &invoice_args(&evidence, "service-number", &[service]),
    ));
    let hypothetical = doc(&invoke(
        &book,
        "forecast the same service document without selecting its real outcome",
        &args(&evidence, "service-number", "service-forecast", &[service]),
    ));
    assert_eq!(hypothetical.get("rehearsed"), Some(&Json::Bool(true)));
    assert_ne!(text(&hypothetical, "entry"), text(&actual, "vid"));
    let mut owner = open(&book);
    let view = owner
        .scenario(&read_cap(), "service-forecast")
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(view.intents.len(), 1);
    let entry = VId(u128::from_str_radix(text(&hypothetical, "entry"), 16).unwrap());
    let read = read_cap();
    assert!(owner.read_entry(&read, entry).unwrap().unwrap().is_none());
    let scenario = owner
        .materialize_scenario(&read, "service-forecast")
        .unwrap()
        .unwrap();
    assert!(
        scenario
            .book
            .read_entry(&read, entry)
            .unwrap()
            .unwrap()
            .is_some()
    );
    Ok(())
}

#[test]
fn scenario_invoice_specific_id_resolves_a_scenario_only_acquisition() -> std::io::Result<()> {
    let (dir, book, evidence) = fixture("SpecificId")?;
    fork(&book, "specific");
    let purchase = scenario_purchase(
        &dir,
        &book,
        &evidence,
        "specific",
        "hypothetical-specific-lot",
        "40.00",
    );
    let entry = text(&purchase, "entry");
    let line = format!(
        "qty=3 unit_price=\"25.00 USD\" inventory=1400 quantity_unit=SHARE quantity_offset=1499 cost_offset=5100 lot_law=SpecificId lots={entry}:0"
    );
    let before = remaining_lots(&book, "1400");
    let output = doc(&invoke(
        &book,
        "invoice only the counterfactual acquisition",
        &args(&evidence, "specific-sale", "specific", &[&line]),
    ));
    assert_eq!(int(&output, "ordinal"), Some(2));
    assert_group(
        &book,
        "specific",
        &output,
        "75.00 USD",
        "12.00 USD",
        "3.000000 SHARE",
    );
    let entries = group_entries(&book, "specific", &output);
    let basis = entries[1].proposal.lot_disposal_basis().unwrap().unwrap();
    assert_eq!(format!("{:032x}", basis.specific_ids[0].0.vid.0), entry);
    assert_eq!(basis.scenario.unwrap().ordinal, 3);
    assert_eq!(remaining_lots(&book, "1400"), before);
    Ok(())
}

#[test]
fn invalid_scenario_inventory_invoice_records_no_partial_sale() -> std::io::Result<()> {
    let (_dir, book, evidence) = fixture("FIFO")?;
    fork(&book, "atomic-refusal");
    let before = frontier(&book);
    let lots = remaining_lots(&book, "1400");
    let too_many = FIFO_THREE.replace("qty=3", "qty=21");
    let bad_law = FIFO_THREE.replace("lot_law=FIFO", "lot_law=LIFO");
    for (number, line, exits) in [
        ("over-relief", too_many.as_str(), vec![3]),
        ("wrong-fork-law", bad_law.as_str(), vec![2, 3]),
    ] {
        refused(
            &book,
            number,
            &args(&evidence, number, "atomic-refusal", &[line]),
            &exits,
        );
        assert_eq!(frontier(&book), before);
        assert!(
            open(&book)
                .scenario(&read_cap(), "atomic-refusal")
                .unwrap()
                .unwrap()
                .unwrap()
                .intents
                .is_empty()
        );
        assert_eq!(remaining_lots(&book, "1400"), lots);
    }
    for extra in [
        vec!["--dry-run"],
        vec!["--draft", "another"],
        vec!["--scenario", "another"],
        vec!["--scenario", ""],
    ] {
        let mut request = args(&evidence, "bad-options", "atomic-refusal", &[FIFO_THREE]);
        request.extend(extra.into_iter().map(str::to_string));
        refused(&book, "ambiguous scenario invoice options", &request, &[2]);
        assert_eq!(frontier(&book), before);
    }
    let mut other = args(&evidence, "other-owner", "atomic-refusal", &[FIFO_THREE]);
    other.extend(["--as".into(), "another-planner".into()]);
    refused(
        &book,
        "only the scenario owner can append invoices",
        &other,
        &[7],
    );
    assert_eq!(frontier(&book), before);
    Ok(())
}

#[test]
fn multi_source_scenario_invoice_keeps_order_and_a_later_refusal_records_nothing()
-> std::io::Result<()> {
    let (dir, book, evidence) = fixture("FIFO")?;
    let chart = write(
        &dir,
        "second-inventory.json",
        r#"{"accounts":[{"code":"1410","name":"Second inventory","type":"Asset","unit":"any"}]}"#,
    );
    ok(
        &book,
        "declare another independent stock account",
        &[
            "chart",
            "import",
            &chart,
            "--key",
            "second-inventory",
            "--json",
        ],
    );
    ok(
        &book,
        "govern the second inventory",
        &[
            "chart",
            "lot-policy",
            "set",
            "--account",
            "1410",
            "--law",
            "FIFO",
            "--regime",
            "US-GAAP",
            "--date",
            "2026-03-01",
            "--key",
            "second-policy",
            "--json",
        ],
    );
    let acquisition = write(
        &dir,
        "second-acquisition.json",
        r#"{"effective_date":"2026-03-12","idempotency_key":"second-acquisition","legs":[
            {"side":"debit","account":"1410","amount":"5.000000 SHARE"},
            {"side":"credit","account":"1499","amount":"5.000000 SHARE"},
            {"side":"debit","account":"1410","amount":"15.00 USD"},
            {"side":"credit","account":"1000","amount":"15.00 USD"}
        ]}"#,
    );
    ok(
        &book,
        "acquire the second stock line",
        &[
            "post",
            "--intent",
            &acquisition,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    fork(&book, "two-sources");
    let second = FIFO_THREE.replace("inventory=1400", "inventory=1410");
    let before = frontier(&book);
    let output = doc(&invoke(
        &book,
        "retain invoice and two differently valued stock sources together",
        &args(
            &evidence,
            "two-source-sale",
            "two-sources",
            &[FIFO_THREE, &second],
        ),
    ));
    assert_eq!(arr(&output, "members").len(), 3);
    let Json::Int(before) = before else {
        panic!("integer frontier")
    };
    assert_eq!(frontier(&book), Json::Int(before + 1));
    let view = open(&book)
        .scenario(&read_cap(), "two-sources")
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(view.intents.len(), 3);
    assert!(
        view.intents
            .iter()
            .all(|member| member.record == view.intents[0].record)
    );
    let entries = group_entries(&book, "two-sources", &output);
    let owner = open(&book);
    let units = &owner.context().units;
    let first_account = account_vid(owner.context().book_id, "1400");
    for (index, entry) in entries.iter().enumerate().skip(1) {
        let basis = entry.proposal.lot_disposal_basis().unwrap().unwrap();
        let expected = if basis.account == first_account {
            "30.00 USD"
        } else {
            "9.00 USD"
        };
        assert_eq!(
            entry.proposal.legs[2].amount,
            Amount::parse(expected, units).unwrap()
        );
        assert_eq!(basis.scenario.unwrap().ordinal as usize, index + 1);
    }
    drop(owner);
    let head = frontier(&book);
    let changed = second.replace("qty=3", "qty=99");
    refused(
        &book,
        "insufficient second source must not retain an invoice or first relief",
        &args(
            &evidence,
            "refused-second-source",
            "two-sources",
            &[FIFO_THREE, &changed],
        ),
        &[3],
    );
    assert_eq!(frontier(&book), head);
    assert_eq!(
        open(&book)
            .scenario(&read_cap(), "two-sources")
            .unwrap()
            .unwrap()
            .unwrap()
            .intents,
        view.intents
    );
    Ok(())
}
