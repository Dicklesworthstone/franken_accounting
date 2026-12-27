//! Adjusted closes through the real CLI, including reopen and later clearance.

use super::*;

fn selector(posted: &Json, ordinal: u16) -> String {
    format!(
        "{}:{ordinal}:{}",
        text(data(posted), "vid"),
        text(data(posted), "entry_digest"),
    )
}

fn prepared() -> (Fixture, String, Json, Json, Json) {
    let f = Fixture::new();
    let sale = f.post("cleared-sale", "2026-03-10", "debit", "100.00", "CLEARED");
    let deposit = f.post("timing-deposit", "2026-03-12", "debit", "40.00", "DEPOSIT");
    let check = f.post("timing-check", "2026-03-13", "credit", "20.00", "CHECK");
    let imported = f.import("adjusted.csv", "csv", &format!(
        "{CSV_HEADER}1,BANK-ADJUSTED,USD,2026-03-15,0.00,100.00,2026-03-10,2026-03-10,CRDT,100.00,Private customer,CLEARED\n"
    ));
    let manifest = text(data(&imported), "manifest_oid").to_string();
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", &manifest]);
    confirm_selection(&f.book, &confirmation_args(&matched, 0, "cash-reviewer"));
    (f, manifest, sale, deposit, check)
}

fn adjusted_args(manifest: &str, reviewed: i128, selected: &[String]) -> Vec<String> {
    let mut args = reconciliation_args(manifest, reviewed);
    for item in selected {
        args.extend(["--outstanding".into(), item.clone()]);
    }
    args
}

#[test]
fn adjusted_close_preserves_selected_cash_legs_across_reopen_and_exact_retries() {
    let (f, manifest, _, deposit, check) = prepared();
    let reviewed = head(&f.book);
    let before = ok(&f.book, &["tb", "--as-of", "2026-03-15"]);
    let exact = reconciliation_args(&manifest, reviewed);
    assert_eq!(
        run_privileged(
            &f.book,
            &exact.iter().map(String::as_str).collect::<Vec<_>>()
        )
        .0,
        3
    );
    assert_eq!(head(&f.book), reviewed);

    let selections = [selector(&deposit, 0), selector(&check, 0)];
    let args = adjusted_args(&manifest, reviewed, &selections);
    let closed = reconcile_selection(&f.book, &args);
    let claim = data(&closed).get("reconciliation").unwrap();
    assert_eq!(text(claim, "scope"), "outstanding_adjusted_statement_close");
    assert_eq!(text(claim, "cash_balance"), "120.00 USD");
    assert_eq!(text(claim, "outstanding_total"), "20.00 USD");
    assert_eq!(text(claim, "adjusted_cash_balance"), "100.00 USD");
    assert_eq!(text(claim, "statement_balance"), "100.00 USD");
    assert_eq!(integer(claim, "recorded_at"), reviewed + 1);
    let selected = rows(claim, "outstanding");
    assert_eq!(selected.len(), 2);
    for (posted, kind, amount) in [
        (&deposit, "DepositInTransit", "40.00 USD"),
        (&check, "UnclearedPayment", "-20.00 USD"),
    ] {
        let row = selected
            .iter()
            .find(|row| text(row.get("entry_ref").unwrap(), "vid") == text(data(posted), "vid"))
            .unwrap();
        assert_eq!(text(row, "kind"), kind);
        assert_eq!(text(row, "signed_amount"), amount);
        assert_eq!(integer(row, "leg_ordinal"), 0);
        assert_eq!(
            text(row.get("entry_ref").unwrap(), "entry_digest"),
            text(data(posted), "entry_digest")
        );
    }
    let after = ok(&f.book, &["tb", "--as-of", "2026-03-15"]);
    assert_eq!(
        data(&before).get("rows"),
        data(&after).get("rows"),
        "closing posts no money"
    );
    let status = ok(&f.book, &["bank", "reconciliation", "--import", &manifest]);
    assert_eq!(integer(data(&status), "drifted_count"), 0);
    assert_eq!(
        reconciliation_state(&status).get("historical_claim_verified"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        reconciliation_state(&status).get("reconciliation"),
        Some(claim)
    );
    assert!(!status.render().contains("Private customer"));

    let after_close = head(&f.book);
    let reordered = adjusted_args(
        &manifest,
        reviewed,
        &[selections[1].clone(), selections[0].clone()],
    );
    let retry = reconcile_selection(&f.book, &reordered);
    let retry = data(&retry).get("reconciliation").unwrap();
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    for key in [
        "attestation_vid",
        "attestation_digest",
        "recorded_at",
        "outstanding",
        "cash_fold_digest",
    ] {
        assert_eq!(retry.get(key), claim.get(key), "{key}");
    }
    assert_eq!(head(&f.book), after_close);
    for changed in [
        exact,
        adjusted_args(&manifest, reviewed, &[selections[0].clone()]),
    ] {
        let (exit, refused) = run_privileged(
            &f.book,
            &changed.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        assert_eq!(exit, 6, "{refused:?}");
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-030");
        assert_eq!(
            head(&f.book),
            after_close,
            "changing the selected set is not an exact retry"
        );
    }
}

#[test]
fn later_clearance_and_a_successor_exact_close_preserve_the_adjusted_history() {
    let f = Fixture::new();
    f.post("first-cash", "2026-03-10", "debit", "100.00", "FIRST");
    let deposit = f.post("late-deposit", "2026-03-14", "debit", "20.00", "INTRANSIT");
    let first = f.import("first.csv", "csv", &format!(
        "{CSV_HEADER}1,BANK-CLEARANCE,USD,2026-03-15,0.00,100.00,2026-03-10,2026-03-10,CRDT,100.00,Customer,FIRST\n"
    ));
    let first_oid = text(data(&first), "manifest_oid");
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", first_oid]);
    confirm_selection(&f.book, &confirmation_args(&matched, 0, "first-confirmer"));
    let args = adjusted_args(first_oid, head(&f.book), &[selector(&deposit, 0)]);
    let closed = reconcile_selection(&f.book, &args);
    let claim = data(&closed).get("reconciliation").unwrap();

    let path = f.file("next.csv", &format!(
        "{CSV_HEADER}2,BANK-CLEARANCE,USD,2026-03-20,100.00,120.00,2026-03-16,2026-03-16,CRDT,20.00,Customer,INTRANSIT\n"
    ));
    let next = ok_privileged(
        &f.book,
        &[
            "bank",
            "import",
            &path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--previous-import",
            first_oid,
        ],
    );
    let next_oid = text(data(&next), "manifest_oid");
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", next_oid]);
    confirm_selection(&f.book, &confirmation_args(&matched, 0, "next-confirmer"));
    let status = ok(&f.book, &["bank", "reconciliation", "--import", first_oid]);
    assert_eq!(integer(data(&status), "drifted_count"), 0);
    assert_eq!(
        reconciliation_state(&status).get("historical_claim_verified"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        reconciliation_state(&status).get("reconciliation"),
        Some(claim)
    );

    let next_close = reconcile_selection(&f.book, &reconciliation_args(next_oid, head(&f.book)));
    let next_claim = data(&next_close).get("reconciliation").unwrap();
    assert_eq!(text(next_claim, "scope"), "exact_statement_close");
    assert_eq!(text(next_claim, "cash_balance"), "120.00 USD");
    assert_eq!(text(next_claim, "outstanding_total"), "0.00 USD");
    assert!(rows(next_claim, "outstanding").is_empty());
    let before = head(&f.book);
    let retry = reconcile_selection(&f.book, &args);
    assert_eq!(
        data(&retry)
            .get("reconciliation")
            .unwrap()
            .get("outstanding"),
        claim.get("outstanding")
    );
    assert_eq!(head(&f.book), before);
}

#[test]
fn invalid_outstanding_selections_leave_the_book_and_close_inventory_unchanged() {
    let (f, manifest, sale, deposit, check) = prepared();
    let later = f.post("too-late", "2026-03-16", "debit", "40.00", "TOOLATE");
    let reviewed = head(&f.book);
    let bad_digest = format!("{}:0:{}", text(data(&deposit), "vid"), "00".repeat(32));
    for item in [
        selector(&sale, 0),
        selector(&deposit, 1),
        selector(&deposit, 2),
        selector(&later, 0),
        bad_digest,
    ] {
        let args = adjusted_args(&manifest, reviewed, &[item, selector(&check, 0)]);
        let (exit, refused) = run_privileged(
            &f.book,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        assert_eq!(exit, 3, "{refused:?}");
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-168");
        assert_eq!(head(&f.book), reviewed);
    }
    let duplicate = adjusted_args(
        &manifest,
        reviewed,
        &[selector(&deposit, 0), selector(&deposit, 0)],
    );
    assert_eq!(
        run_privileged(
            &f.book,
            &duplicate.iter().map(String::as_str).collect::<Vec<_>>()
        )
        .0,
        2
    );
    let amount = format!("{}:10.00 USD", selector(&deposit, 0));
    let injected = adjusted_args(&manifest, reviewed, &[amount]);
    assert_eq!(
        run_privileged(
            &f.book,
            &injected.iter().map(String::as_str).collect::<Vec<_>>()
        )
        .0,
        2
    );
    assert_eq!(
        run(
            &f.book,
            &[
                "bank",
                "reconciliation",
                "--import",
                &manifest,
                "--outstanding",
                &selector(&deposit, 0)
            ]
        )
        .0,
        2
    );
    assert_eq!(head(&f.book), reviewed);
    let status = ok(&f.book, &["bank", "reconciliation", "--import", &manifest]);
    assert_eq!(integer(data(&status), "reconciliation_count"), 0);
    assert_eq!(data(&status).get("reconciled_through"), Some(&Json::Null));
}

/// One month of the account: its opening and closing balance, and lines of a
/// day, a side, an amount and the bank's words.
fn month(
    sequence: u64,
    last_day: &str,
    (opening, closing): (&str, &str),
    lines: &[[&str; 4]],
) -> String {
    let mut csv = CSV_HEADER.to_string();
    for [day, side, amount, words] in lines {
        csv.push_str(&format!(
            "{sequence},BANK-OLD-CHEQUE,USD,{last_day},{opening},{closing},{day},{day},{side},{amount},Bank feed,{words}\n"
        ));
    }
    csv
}

fn statement_close(book: &Path, manifest: &str) -> Json {
    let matched = bank_match(book, manifest);
    assert_eq!(text(&matched, "event"), "bank_matches_proposed");
    data(&matched).get("statement_close").unwrap().clone()
}

/// Run the printed close. It must record exactly the cash that `offered` lists.
fn close_as_offered(book: &Path, offered: &Json) {
    assert_eq!(text(offered, "unexplained"), "0.00 USD");
    let closed = obey(book, text(offered, "reconcile_command"), &[]);
    let record = data(&closed).get("reconciliation").unwrap();
    let named = rows(offered, "unseen_cash");
    assert_eq!(integer(offered, "unseen_count"), named.len() as i128);
    let recorded = rows(record, "outstanding");
    assert_eq!(recorded.len(), named.len());
    for row in named {
        let same = |item: &&Json| {
            ["entry_ref", "leg_ordinal", "signed_amount", "kind"]
                .iter()
                .all(|key| item.get(key) == row.get(key))
        };
        assert_eq!(recorded.iter().filter(same).count(), 1, "{}", row.render());
    }
}

/// A cheque of March that the bank pays in May. April ends in between, long
/// after the search window has lost sight of it, and has to name it all the
/// same; money moved between two funds, and a payment that was taken back,
/// never reach the bank and are nobody's business.
#[test]
fn an_old_cheque_stays_named_until_the_bank_pays_it() {
    let f = Fixture::new();
    for period in ["FY2026-P04", "FY2026-P05"] {
        ok(&f.book, &["period", "open", period]);
    }
    for (code, name) in [("GEN", "General"), ("ROOF", "Roof appeal")] {
        ok(&f.book, &["dimension", "add", "fund", code, "--name", name]);
    }
    f.post("sale-1", "2026-03-10", "debit", "300.00", "WIRE1");
    let cheque = f.post("cheque", "2026-03-20", "credit", "50.00", "CHECK77");
    let confirm = |manifest: &str, line: usize| {
        let matched = bank_match(&f.book, manifest);
        assert_eq!(
            data(&matched).get("statement_close"),
            Some(&Json::Null),
            "a statement with open lines cannot be closed"
        );
        confirm_selection(&f.book, &confirmation_args(&matched, line, "controller"));
    };
    let old_cheque = |offered: &Json| {
        let [only] = rows(offered, "unseen_cash") else {
            panic!("only the cheque: {}", offered.render());
        };
        let entry = only.get("entry_ref").unwrap();
        assert_eq!(text(entry, "vid"), text(data(&cheque), "vid"));
        assert_eq!(text(only, "effective_date"), "2026-03-20");
        assert_eq!(text(only, "signed_amount"), "-50.00 USD");
        assert_eq!(text(only, "kind"), "UnclearedPayment");
    };

    let march = month(
        1,
        "2026-03-31",
        ("0.00", "300.00"),
        &[["2026-03-10", "CRDT", "300.00", "WIRE1"]],
    );
    let march = f.import("march.csv", "csv", &march);
    let march = text(data(&march), "manifest_oid");
    confirm(march, 0);
    let offered = statement_close(&f.book, march);
    old_cheque(&offered);
    close_as_offered(&f.book, &offered);
    assert_eq!(statement_close(&f.book, march), Json::Null, "it is closed");

    f.post("sale-2", "2026-04-20", "debit", "400.00", "WIRE2");
    let between_funds = f.file(
        "between-funds.json",
        r#"{"effective_date":"2026-04-21","idempotency_key":"between-funds","legs":[{"side":"debit","account":"1000","amount":"250.00 USD","dimensions":{"fund":"ROOF"}},{"side":"credit","account":"1000","amount":"250.00 USD","dimensions":{"fund":"GEN"}},{"side":"debit","account":"6000","amount":"250.00 USD","dimensions":{"fund":"GEN"}},{"side":"credit","account":"6000","amount":"250.00 USD","dimensions":{"fund":"ROOF"}}]}"#,
    );
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &between_funds,
            "--evidence",
            &f.evidence,
        ],
    );
    let voided = f.post("voided", "2026-04-22", "credit", "25.00", "CHECK78");
    ok(
        &f.book,
        &[
            "reverse",
            text(data(&voided), "vid"),
            "--reason",
            "WrongAmount",
        ],
    );
    let april = month(
        2,
        "2026-04-30",
        ("300.00", "700.00"),
        &[["2026-04-20", "CRDT", "400.00", "WIRE2"]],
    );
    let april = linked_import(&f, "april.csv", &april, march);
    let april = text(data(&april), "manifest_oid");
    confirm(april, 0);
    let unnamed = reconciliation_args(april, head(&f.book));
    let (exit, refused) = run_privileged(
        &f.book,
        &unnamed.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(exit, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-168");
    let message = text(data(&refused), "message");
    assert!(
        message.contains("650.00 USD") && message.contains("700.00 USD"),
        "{message}"
    );
    let refusal = data(&refused).get("refusal").unwrap();
    let next = text(refusal.get("fix").unwrap(), "command");
    let shown = obey(&f.book, next, &[]);
    let offered = data(&shown).get("statement_close").unwrap();
    old_cheque(offered);
    close_as_offered(&f.book, offered);

    f.post("sale-3", "2026-05-10", "debit", "100.00", "WIRE3");
    let may = month(
        3,
        "2026-05-31",
        ("700.00", "750.00"),
        &[
            ["2026-05-10", "CRDT", "100.00", "WIRE3"],
            ["2026-05-15", "DBIT", "50.00", "CHECK77"],
        ],
    );
    let may = linked_import(&f, "may.csv", &may, april);
    let may = text(data(&may), "manifest_oid");
    confirm(may, 0);
    let matched = bank_match(&f.book, may);
    let payment = super::offered(&matched, 1);
    propose_and_confirm(&f, only_command(payment, "same_amount"));
    let offered = statement_close(&f.book, may);
    assert!(rows(&offered, "unseen_cash").is_empty());
    close_as_offered(&f.book, &offered);
    let status = ok(&f.book, &["bank", "reconciliation", "--import", april]);
    assert_eq!(
        integer(data(&status), "drifted_count"),
        0,
        "the bank's payment in May leaves April as it was closed"
    );
}

/// Two months are matched before the first is closed, and later both are closed
/// again, because money of March turned out to belong to another fund. When
/// March ended the cheque was unpaid, whatever the statement of April shows.
#[test]
fn a_month_names_the_cheque_that_a_later_statement_paid() {
    let f = Fixture::new();
    ok(&f.book, &["period", "open", "FY2026-P04"]);
    for (code, name) in [("GEN", "General"), ("ROOF", "Roof appeal")] {
        ok(&f.book, &["dimension", "add", "fund", code, "--name", name]);
    }
    f.post("sale", "2026-03-10", "debit", "300.00", "WIRE1");
    let cheque = f.post("cheque", "2026-03-30", "credit", "50.00", "CHECK77");
    let confirm = |manifest: &str| {
        let matched = bank_match(&f.book, manifest);
        confirm_selection(&f.book, &confirmation_args(&matched, 0, "controller"));
    };
    let march = month(
        1,
        "2026-03-31",
        ("0.00", "300.00"),
        &[["2026-03-10", "CRDT", "300.00", "WIRE1"]],
    );
    let march = f.import("march.csv", "csv", &march);
    let march = text(data(&march), "manifest_oid");
    confirm(march);
    let april = month(
        2,
        "2026-04-30",
        ("300.00", "250.00"),
        &[["2026-04-01", "DBIT", "50.00", "CHECK77"]],
    );
    let april = linked_import(&f, "april.csv", &april, march);
    let april = text(data(&april), "manifest_oid");
    confirm(april);

    let close_both = || {
        let offered = statement_close(&f.book, march);
        let [only] = rows(&offered, "unseen_cash") else {
            panic!("only the cheque: {}", offered.render());
        };
        let entry = only.get("entry_ref").unwrap();
        assert_eq!(text(entry, "vid"), text(data(&cheque), "vid"));
        assert_eq!(text(only, "signed_amount"), "-50.00 USD");
        close_as_offered(&f.book, &offered);
        let offered = statement_close(&f.book, april);
        assert!(rows(&offered, "unseen_cash").is_empty());
        close_as_offered(&f.book, &offered);
    };
    let drifted = || {
        [march, april].map(|manifest| {
            let status = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
            integer(data(&status), "drifted_count")
        })
    };
    close_both();
    assert_eq!(drifted(), [0, 0]);

    let found = f.file(
        "found.json",
        r#"{"effective_date":"2026-03-25","idempotency_key":"found","legs":[{"side":"debit","account":"1000","amount":"20.00 USD","dimensions":{"fund":"ROOF"}},{"side":"credit","account":"1000","amount":"20.00 USD","dimensions":{"fund":"GEN"}},{"side":"debit","account":"6000","amount":"20.00 USD","dimensions":{"fund":"GEN"}},{"side":"credit","account":"6000","amount":"20.00 USD","dimensions":{"fund":"ROOF"}}]}"#,
    );
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &found,
            "--evidence",
            &f.evidence,
            "--grant",
            "reconcile",
        ],
    );
    assert_eq!(drifted(), [1, 1], "both closes covered other cash legs");
    close_both();
    for manifest in [march, april] {
        assert_eq!(statement_close(&f.book, manifest), Json::Null);
    }
}

/// Nobody linked the statements, the bank dates a line of April back into
/// March, and a payment that March shows was posted again to the right account.
/// Only the cheque that no statement has shown is on its way.
#[test]
fn unlinked_statements_and_a_corrected_payment_leave_only_the_unpaid_cheque() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Expenses","type":"Expense","unit":"USD"},{"code":"6100","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&f.book, &["period", "open", "FY2026-P04"]);
    f.post("sale", "2026-03-10", "debit", "300.00", "WIRE1");
    let cheque = f.post("cheque", "2026-03-20", "credit", "50.00", "CHECK77");
    let rent = f.post("rent", "2026-03-21", "credit", "40.00", "RENT3");
    let dated_back = f.post("card", "2026-03-31", "debit", "60.00", "CARD9");
    let confirmed = |name: &str, statement: String, lines: usize| {
        let imported = f.import(name, "csv", &statement);
        let manifest = text(data(&imported), "manifest_oid").to_string();
        for line in 0..lines {
            let matched = bank_match(&f.book, &manifest);
            confirm_selection(&f.book, &confirmation_args(&matched, line, "controller"));
        }
        manifest
    };
    let march = confirmed(
        "march.csv",
        month(
            1,
            "2026-03-31",
            ("0.00", "260.00"),
            &[
                ["2026-03-10", "CRDT", "300.00", "WIRE1"],
                ["2026-03-21", "DBIT", "40.00", "RENT3"],
            ],
        ),
        2,
    );
    f.post("sale-2", "2026-04-05", "debit", "100.00", "WIRE2");
    let april = confirmed(
        "april.csv",
        month(
            2,
            "2026-04-30",
            ("260.00", "420.00"),
            &[
                ["2026-03-31", "CRDT", "60.00", "CARD9"],
                ["2026-04-05", "CRDT", "100.00", "WIRE2"],
            ],
        ),
        2,
    );
    let corrected = f.file(
        "rent-again.json",
        r#"{"legs":[{"side":"credit","account":"1000","amount":"40.00 USD","memo":"RENT3"},{"side":"debit","account":"6100","amount":"40.00 USD"}]}"#,
    );
    ok(
        &f.book,
        &[
            "replace",
            text(data(&rent), "vid"),
            "--reason",
            "WrongAccount",
            "--intent",
            &corrected,
            "--evidence",
            &f.evidence,
        ],
    );

    for (manifest, on_the_way) in [
        (
            &march,
            vec![(&cheque, "-50.00 USD"), (&dated_back, "60.00 USD")],
        ),
        (&april, vec![(&cheque, "-50.00 USD")]),
    ] {
        let offered = statement_close(&f.book, manifest);
        let named: Vec<_> = rows(&offered, "unseen_cash")
            .iter()
            .map(|row| {
                (
                    text(row.get("entry_ref").unwrap(), "vid"),
                    text(row, "signed_amount"),
                )
            })
            .collect();
        let expected: Vec<_> = on_the_way
            .iter()
            .map(|(posted, amount)| (text(data(posted), "vid"), *amount))
            .collect();
        assert_eq!(named, expected, "{}", offered.render());
        close_as_offered(&f.book, &offered);
    }
}

/// Two entries go to other accounts after March was closed: the one behind the
/// opening balance, and one that pays two bills. March shows the first bill,
/// matched to the old entry; April shows the second, matched to the new one.
/// So everything has been shown, and April names nothing.
#[test]
fn entries_corrected_after_the_month_was_closed_are_not_on_their_way() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Expenses","type":"Expense","unit":"USD"},{"code":"6100","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&f.book, &["period", "open", "FY2026-P04"]);
    let bills = |date: &str, account: &str| {
        f.file(
            &format!("bills-{date}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"bills-{date}","legs":[{{"side":"credit","account":"1000","amount":"40.00 USD","memo":"BILL1"}},{{"side":"credit","account":"1000","amount":"60.00 USD","memo":"BILL2"}},{{"side":"debit","account":"{account}","amount":"100.00 USD"}}]}}"#
            ),
        )
    };
    let owner = f.post("owner", "2026-03-01", "debit", "1000.00", "OPENING");
    let paid = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &bills("2026-03-10", "6000"),
            "--evidence",
            &f.evidence,
        ],
    );
    let confirmed = |name: &str, statement: String| {
        let imported = f.import(name, "csv", &statement);
        let manifest = text(data(&imported), "manifest_oid").to_string();
        let matched = bank_match(&f.book, &manifest);
        confirm_selection(&f.book, &confirmation_args(&matched, 0, "controller"));
        manifest
    };
    let march = confirmed(
        "march.csv",
        month(
            1,
            "2026-03-31",
            ("1000.00", "960.00"),
            &[["2026-03-10", "DBIT", "40.00", "BILL1"]],
        ),
    );
    let offered = statement_close(&f.book, &march);
    let [second_bill] = rows(&offered, "unseen_cash") else {
        panic!("only the second bill: {}", offered.render());
    };
    assert_eq!(text(second_bill, "signed_amount"), "-60.00 USD");
    close_as_offered(&f.book, &offered);

    let capital = f.file(
        "capital.json",
        r#"{"effective_date":"2026-04-02","legs":[{"side":"debit","account":"1000","amount":"1000.00 USD","memo":"OPENING"},{"side":"credit","account":"3000","amount":"1000.00 USD"}]}"#,
    );
    for (wrong, right) in [(&owner, capital), (&paid, bills("2026-04-02", "6100"))] {
        ok(
            &f.book,
            &[
                "replace",
                text(data(wrong), "vid"),
                "--reason",
                "WrongAccount",
                "--effective",
                "2026-04-02",
                "--intent",
                &right,
                "--evidence",
                &f.evidence,
            ],
        );
    }
    let april = confirmed(
        "april.csv",
        month(
            2,
            "2026-04-30",
            ("960.00", "900.00"),
            &[["2026-04-03", "DBIT", "60.00", "BILL2"]],
        ),
    );
    let offered = statement_close(&f.book, &april);
    assert!(
        rows(&offered, "unseen_cash").is_empty(),
        "{}",
        offered.render()
    );
    close_as_offered(&f.book, &offered);
    assert_eq!(
        statement_close(&f.book, &march),
        Json::Null,
        "March stays closed"
    );
}

/// The first statement of an account opens with what older entries left there.
/// They are not on their way to the bank; a cheque written since is.
#[test]
fn an_opening_balance_stands_for_the_cash_before_the_first_statement() {
    for (opening, closing, unexplained) in [
        ("1000.00", "1200.00", "0.00 USD"),
        // No older day ends with this balance: a person has to find out why.
        ("990.00", "1190.00", "90.00 USD"),
    ] {
        let f = Fixture::new();
        f.post("owner", "2026-03-01", "debit", "1000.00", "OPENING");
        let cheque = f.post("cheque", "2026-03-03", "credit", "100.00", "CHECK5");
        f.post("sale", "2026-03-10", "debit", "200.00", "WIRE1");
        let march = month(
            1,
            "2026-03-31",
            (opening, closing),
            &[["2026-03-10", "CRDT", "200.00", "WIRE1"]],
        );
        let march = f.import("march.csv", "csv", &march);
        let march = text(data(&march), "manifest_oid");
        let matched = bank_match(&f.book, march);
        confirm_selection(&f.book, &confirmation_args(&matched, 0, "controller"));
        let offered = statement_close(&f.book, march);
        assert_eq!(text(&offered, "unexplained"), unexplained);
        if unexplained != "0.00 USD" {
            assert_eq!(offered.get("reconcile_command"), Some(&Json::Null));
            continue;
        }
        let [only] = rows(&offered, "unseen_cash") else {
            panic!("only the cheque: {}", offered.render());
        };
        let entry = only.get("entry_ref").unwrap();
        assert_eq!(text(entry, "vid"), text(data(&cheque), "vid"));
        close_as_offered(&f.book, &offered);
    }
}

/// A cheque of 12 March was posted for the 2nd, before the statement begins,
/// and then replaced with nothing but its date changed. The bank has not paid it.
#[test]
fn a_cheque_posted_for_the_wrong_day_is_named_after_its_date_is_corrected() {
    let f = Fixture::new();
    f.post("owner", "2026-03-01", "debit", "1000.00", "OPENING");
    let misdated = f.post("cheque", "2026-03-02", "credit", "100.00", "CHECK5");
    f.post("gift", "2026-03-05", "debit", "50.00", "GIFT");
    f.post("sale", "2026-03-10", "debit", "200.00", "WIRE1");
    let right_day = f.file(
        "right-day.json",
        r#"{"effective_date":"2026-03-12","legs":[{"side":"credit","account":"1000","amount":"100.00 USD","memo":"CHECK5"},{"side":"debit","account":"6000","amount":"100.00 USD"}]}"#,
    );
    let corrected = ok(
        &f.book,
        &[
            "replace",
            text(data(&misdated), "vid"),
            "--reason",
            "DataEntryError",
            "--intent",
            &right_day,
            "--evidence",
            &f.evidence,
        ],
    );
    let march = month(
        1,
        "2026-03-31",
        ("1050.00", "1250.00"),
        &[["2026-03-10", "CRDT", "200.00", "WIRE1"]],
    );
    let march = f.import("march.csv", "csv", &march);
    let march = text(data(&march), "manifest_oid");
    let matched = bank_match(&f.book, march);
    confirm_selection(&f.book, &confirmation_args(&matched, 0, "controller"));
    let offered = statement_close(&f.book, march);
    let [only] = rows(&offered, "unseen_cash") else {
        panic!("only the cheque: {}", offered.render());
    };
    let entry = only.get("entry_ref").unwrap();
    assert_eq!(text(entry, "vid"), text(data(&corrected), "replacement"));
    assert_eq!(text(only, "signed_amount"), "-100.00 USD");
    close_as_offered(&f.book, &offered);
}

#[test]
fn offsetting_timing_items_remain_visible_even_when_book_and_bank_totals_already_tie() {
    let f = Fixture::new();
    f.post("zero-sum-sale", "2026-03-10", "debit", "100.00", "CASH");
    let deposit = f.post(
        "zero-sum-deposit",
        "2026-03-12",
        "debit",
        "25.00",
        "UNCLEAREDIN",
    );
    let check = f.post(
        "zero-sum-check",
        "2026-03-13",
        "credit",
        "25.00",
        "UNCLEAREDOUT",
    );
    let imported = f.import("zero-sum.csv", "csv", &format!(
        "{CSV_HEADER}1,BANK-ZERO-SUM,USD,2026-03-15,0.00,100.00,2026-03-10,2026-03-10,CRDT,100.00,Customer,CASH\n"
    ));
    let manifest = text(data(&imported), "manifest_oid");
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    confirm_selection(
        &f.book,
        &confirmation_args(&matched, 0, "zero-sum-confirmer"),
    );
    let args = adjusted_args(
        manifest,
        head(&f.book),
        &[selector(&deposit, 0), selector(&check, 0)],
    );
    let closed = reconcile_selection(&f.book, &args);
    let claim = data(&closed).get("reconciliation").unwrap();
    assert_eq!(text(claim, "scope"), "outstanding_adjusted_statement_close");
    assert_eq!(text(claim, "cash_balance"), "100.00 USD");
    assert_eq!(text(claim, "outstanding_total"), "0.00 USD");
    assert_eq!(rows(claim, "outstanding").len(), 2);
    let status = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    assert_eq!(
        rows(
            reconciliation_state(&status).get("reconciliation").unwrap(),
            "outstanding"
        )
        .len(),
        2
    );
}
