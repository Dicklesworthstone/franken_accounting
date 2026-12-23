// The typed commands on accounts that require a dimension (bead fa-9dlv):
// `--dimension` and `--entity` tag every leg, a line's `dimensions` its own.

impl DocumentDesk {
    /// Two funds, and a fund required on `accounts`.
    fn require_funds(&self, accounts: &[&str]) {
        for (code, name) in [("GEN", "General"), ("SCHOL", "Scholarships")] {
            self.set_up(&["dimension", "add", "fund", code, "--name", name]);
        }
        for account in accounts {
            self.set_up(&["dimension", "require", "fund", account]);
        }
    }

    fn set_up(&self, args: &[&str]) -> Json {
        let mut full = args.to_vec();
        full.push("--json");
        let (code, out, err) = fa(Some(&self.book), &full);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        robot_line(&out)
    }

    fn open_account(&self, code: &str, kind: &str, unit: &str, roles: &str) {
        let account = write(
            &self.dir,
            &format!("account-{code}.json"),
            &format!(
                r#"{{"code":"{code}","name":"Account {code}","type":"{kind}","unit":"{unit}","roles":[{roles}]}}"#
            ),
        );
        self.set_up(&["chart", "open", &account, "--opened", "2026-01-01"]);
    }

    /// Account and net of every row of a trial balance that is not at zero.
    fn nets(&self, args: &[&str]) -> std::collections::BTreeMap<String, String> {
        let line = self.ok("ann", args);
        arr(data_of(&line), "rows")
            .iter()
            .map(|row| {
                let account = row.get("code").or_else(|| row.get("account"));
                (
                    account
                        .and_then(Json::as_str)
                        .expect("a row names its account")
                        .to_string(),
                    text(row, "net").to_string(),
                )
            })
            .filter(|(_, net)| !net.starts_with("0.00 "))
            .collect()
    }

    fn fund(&self, fund: &str, as_of: &str) -> std::collections::BTreeMap<String, String> {
        let fund = format!("fund={fund}");
        self.nets(&["tb", "--as-of", as_of, "--dimension", &fund])
    }
}

fn balances(rows: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
    rows.iter()
        .map(|(account, net)| ((*account).to_string(), (*net).to_string()))
        .collect()
}

#[test]
fn typed_documents_name_their_fund_and_settle_within_it() -> std::io::Result<()> {
    let desk = DocumentDesk::new("typed-funds")?;
    desk.open_account("1300", "Asset", "USD", "");
    desk.open_account("2200", "Liability", "USD", "");
    desk.require_funds(&["1000", "1200", "1300", "2000", "2200", "4000", "6000"]);
    let general = ["--dimension", "fund=GEN"];
    let scholarships = ["--dimension", "fund=SCHOL"];

    let invoice = vid_of(&desk.ok(
        "ann",
        &desk.invoice("C-17", "INV-1", HUNDRED, &scholarships),
    ));
    // One bill for both funds: the payable and the first line with its tax
    // are the command's, the second line names its own.
    let taxed = r#"amount="60.00 USD" tax_amount="6.00 USD" tax_account=1300"#;
    let shared = r#"amount="40.00 USD" dimensions="fund=SCHOL""#;
    let mut more = general.to_vec();
    more.extend(["--line", shared]);
    let bill = vid_of(&desk.ok(
        "ann",
        &desk.bill("V-17", &["--number", "B-1"], taxed, &more),
    ));

    let collected = format!("{invoice}:0=100.00 USD");
    let mut receipt = desk.typed(
        &[
            "receipt",
            "--party",
            "C-17",
            "--number",
            "R-1",
            "--cash",
            "1000",
            "--receivable",
            "1200",
            "--amount",
            "97.00 USD",
            "--applies",
            &collected,
            "--difference",
            r#"kind=Discount account=6000 amount="3.00 USD""#,
        ],
        &scholarships,
    );
    let received = vid_of(&desk.ok("ann", &receipt));
    let again = desk.ok("ann", &receipt);
    assert_eq!((event_of(&again), vid_of(&again)), ("recorded", received));
    // The same reference for the other fund is not the recorded receipt.
    let last = receipt.len() - 1;
    receipt[last] = "fund=GEN";
    desk.refused("ann", &receipt, 6);

    let paid = desk.typed(
        &[
            "payment",
            "--party",
            "V-17",
            "--number",
            "P-1",
            "--cash",
            "1000",
            "--payable",
            "2000",
            "--amount",
            "106.00 USD",
            "--applies",
            &bill,
        ],
        &general,
    );
    desk.ok("ann", &paid);

    // The same amount on the same accounts and day, once for each fund.
    let accrue = |fund: &str| {
        vid_of(&desk.ok(
            "ann",
            &[
                "accrue",
                "--date",
                "2026-03-31",
                "--debit",
                "6000",
                "--credit",
                "2200",
                "--amount",
                "5.00 USD",
                "--reverse-on",
                "2026-04-01",
                "--dimension",
                fund,
                "--evidence",
                &desk.evidence,
            ],
        ))
    };
    assert_ne!(accrue("fund=GEN"), accrue("fund=SCHOL"));

    assert_eq!(
        desk.fund("GEN", "2026-03-31"),
        balances(&[
            ("1000", "-106.00 USD"),
            ("1300", "6.00 USD"),
            ("2200", "-5.00 USD"),
            ("6000", "65.00 USD"),
        ])
    );
    assert_eq!(
        desk.fund("SCHOL", "2026-03-31"),
        balances(&[
            ("1000", "97.00 USD"),
            ("2200", "-5.00 USD"),
            ("4000", "-100.00 USD"),
            ("6000", "48.00 USD"),
        ])
    );
    desk.ok("ann", &["verify", "open-items"]);

    // The scheduled reversals carry the fund of what they reverse.
    desk.set_up(&["period", "open", "FY2026-P04"]);
    desk.set_up(&["sweep", "now"]);
    for fund in ["GEN", "SCHOL"] {
        let april = desk.fund(fund, "2026-04-30");
        assert_eq!(april.get("2200"), None, "{fund}: {april:?}");
    }
    Ok(())
}

#[test]
fn a_typed_command_without_a_required_fund_is_told_which_flag_to_add() -> std::io::Result<()> {
    let desk = DocumentDesk::new("typed-fund-missing")?;
    desk.require_funds(&["2000"]);
    let numbered = ["--number", "B-1"];
    let refusal = desk.refused("ann", &desk.bill("V-17", &numbered, HUNDRED, &[]), 3);
    assert_eq!(text(&refusal, "code"), "FA-REF-005", "{}", refusal.render());
    let fix = fix_of(&refusal);
    assert!(
        text(fix, "text").contains("--dimension fund=<code>"),
        "{}",
        refusal.render()
    );
    assert_eq!(text(fix, "command"), "fa dimension list fund");

    for (more, line) in [
        (&["--dimension", "colour=RED"][..], HUNDRED),
        (&["--dimension", "fund"], HUNDRED),
        (&["--dimension", "fund="], HUNDRED),
        (&["--dimension", "party=V-17"], HUNDRED),
        (&["--dimension", "legal_entity=US"], HUNDRED),
        (
            &["--dimension", "fund=GEN", "--dimension", "fund=SCHOL"],
            HUNDRED,
        ),
        (
            &["--dimension", "fund=GEN"],
            r#"amount="100.00 USD" dimensions="fund=GEN,fund=SCHOL""#,
        ),
    ] {
        desk.refused("ann", &desk.bill("V-17", &numbered, line, more), 2);
    }

    // A bill entered for one fund is not paid out of another, nor for
    // another vendor.
    let general = ["--dimension", "fund=GEN"];
    let bill = vid_of(&desk.ok("ann", &desk.bill("V-17", &numbered, HUNDRED, &general)));
    for (party, fund, differs) in [
        ("V-17", "fund=SCHOL", "differ in their fund"),
        ("V-18", "fund=GEN", "differ in their party"),
    ] {
        let payment = desk.typed(
            &[
                "payment",
                "--party",
                party,
                "--number",
                "P-1",
                "--cash",
                "1000",
                "--payable",
                "2000",
                "--amount",
                "100.00 USD",
                "--applies",
                &bill,
            ],
            &["--dimension", fund],
        );
        let refusal = desk.refused("ann", &payment, 3);
        assert_eq!(text(&refusal, "code"), "FA-REF-071", "{}", refusal.render());
        assert!(
            text(&refusal, "what_failed").contains(differs),
            "{}",
            refusal.render()
        );
        assert_eq!(
            text(fix_of(&refusal), "command"),
            format!("fa entry show {bill}")
        );
    }

    // With several legal entities the flag that is missing is `--entity`.
    let group = DocumentDesk::with_entities("typed-entity", &["US:United", "DE:Deutsch"])?;
    let mut accrual = vec![
        "accrue",
        "--date",
        "2026-03-31",
        "--debit",
        "6000",
        "--credit",
        "2000",
        "--amount",
        "5.00 USD",
        "--evidence",
        &group.evidence,
    ];
    let refusal = group.refused("ann", &accrual, 3);
    assert_eq!(text(&refusal, "code"), "FA-REF-005", "{}", refusal.render());
    assert!(
        text(fix_of(&refusal), "text").contains("--entity <code>"),
        "{}",
        refusal.render()
    );
    accrual.extend(["--entity", "US"]);
    group.ok("ann", &accrual);
    Ok(())
}

#[test]
fn a_euro_receipt_keeps_its_fund_through_revaluation_and_settlement() -> std::io::Result<()> {
    let desk = DocumentDesk::new("typed-fund-euro")?;
    desk.open_account("1205", "Asset", "EUR", r#""receivable""#);
    desk.open_account("1206", "Asset", "USD", r#""receivable""#);
    desk.open_account("3900", "Equity", "any-currency", "");
    desk.open_account("4010", "Revenue", "EUR", "");
    desk.open_account("4700", "Revenue", "USD", r#""other_income""#);
    desk.open_account("4710", "Revenue", "USD", r#""other_income""#);
    desk.require_funds(&["1000", "1205", "1206", "4010", "4700", "4710"]);
    desk.set_up(&[
        "fx",
        "routes",
        "set",
        "--route",
        "1205:1206:4700",
        "--effective-from",
        "2026-01-01",
        "--key",
        "routes",
    ]);
    let rate = |purpose: &str, day: &str, hundredths: &str| {
        let file = write(
            &desk.dir,
            &format!("rate-{purpose}.json"),
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{hundredths}","rate_den":"100","rounding":"HalfEven","as_of":"{day}","retrieved_at_ns":1767225600000000000,"purpose":"{purpose}","source":"ECB reference rate"}}"#
            ),
        );
        let added = desk.set_up(&["fx", "rate", "add", "--from-json", &file]);
        format!("D:{}", text(data_of(&added), "oid"))
    };

    let spot = rate("spot_close", "2026-03-14", "105");
    let grant = vid_of(&desk.ok(
        "ann",
        &desk.typed(
            &[
                "invoice",
                "--party",
                "C-17",
                "--number",
                "G-1",
                "--receivable",
                "1205",
                "--revenue",
                "4010",
                "--line",
                r#"amount="1000.00 EUR""#,
                "--fx-rate",
                &spot,
            ],
            &["--dimension", "fund=SCHOL"],
        ),
    ));
    let month_end = rate("period_close", "2026-03-31", "108");
    let review = desk.set_up(&[
        "fx",
        "revalue",
        "--period",
        "FY2026-P03",
        "--account",
        "1205",
        "--rate",
        &month_end,
        "--key",
        "march",
        "--allocate-open-items",
        "--review-only",
    ]);
    let review = data_of(&review);
    desk.set_up(&[
        "fx",
        "revalue",
        "--review",
        text(review, "bytes"),
        "--digest",
        text(review, "review_digest"),
        "--yes",
    ]);

    desk.set_up(&["period", "open", "FY2026-P04"]);
    let paid_at = rate("settlement", "2026-04-10", "110");
    let applied = format!("{grant}:0=1000.00 EUR");
    let receipt = |fund: &'static str| {
        [
            "receipt",
            "--party",
            "C-17",
            "--number",
            "SEPA-7",
            "--date",
            "2026-04-10",
            "--cash",
            "1000",
            "--receivable",
            "1205",
            "--amount",
            "1100.00 USD",
            "--applies",
            &applied,
            "--fx-rate",
            &paid_at,
            "--fx-law",
            "SettlementAllocatedCarrying",
            "--conversion",
            "3900",
            "--realized-fx",
            "4710",
            "--evidence",
            &desk.evidence,
            "--dimension",
            fund,
        ]
    };
    desk.refused("ann", &receipt("fund=GEN"), 2);
    desk.ok("ann", &receipt("fund=SCHOL"));

    // The grant was worth 1,050.00 when promised and paid 1,100.00: all of it
    // stands in the fund, and nothing in the other or in none.
    let functional = ["tb", "--functional", "--as-of", "2026-04-30"];
    let of_fund = |fund: &'static str| {
        let mut args = functional.to_vec();
        args.extend(["--dimension", fund]);
        desk.nets(&args)
    };
    let expected = balances(&[
        ("1000", "1100.00 USD"),
        ("4010", "-1050.00 USD"),
        ("4710", "-50.00 USD"),
    ]);
    assert_eq!(of_fund("fund=SCHOL"), expected);
    assert_eq!(of_fund("fund=GEN"), balances(&[]));
    assert_eq!(desk.nets(&functional), expected);
    Ok(())
}
