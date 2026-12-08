//! Ordinary post JSON admits complete native pairs and retains exact reversals.
use super::*;

#[test]
fn intercompany_json_posts_retries_refuses_reuse_and_reverses() -> std::io::Result<()> {
    let dir = tmp("intercompany")?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "args={argv:?}\n{out}\n{err}");
        out
    };
    run(&[
        "book", "create", "--name", "Group", "--entity", "A:Alpha", "--entity", "B:Beta",
    ]);
    run(&["chart", "import", "--template", "us-gaap-smb"]);
    run(&["period", "create", "--fiscal-year", "2026"]);
    run(&["period", "open", "FY2026-P03"]);
    let evidence = source_doc(&dir, &book);
    let original = r#"{
        "effective_date":"2026-03-15",
        "idempotency_key":"intercompany-entry",
        "description":"Internal service sale",
        "intercompany_pairs":[{"pair_key":"sale-A-B","left_leg":1,"right_leg":2}],
        "legs":[
            {"side":"debit","account":"1200","amount":"1.00 USD","entity":"A"},
            {"side":"credit","account":"4000","amount":"1.00 USD","entity":"A"},
            {"side":"debit","account":"6000","amount":"1.00 USD","entity":"B"},
            {"side":"credit","account":"1010","amount":"1.00 USD","entity":"B"}
        ]
    }"#;
    let summary = write(
        &dir,
        "summary-leg.json",
        &original.replace(r#""account":"1010""#, r#""account":"1000""#),
    );
    let (code, out, err) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &summary,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-002"));

    // Both entities still balance, but the pair's amounts differ.
    let mismatched = write(
        &dir,
        "mismatched-pair.json",
        &original.replace(
            r#""amount":"1.00 USD","entity":"B""#,
            r#""amount":"2.00 USD","entity":"B""#,
        ),
    );
    let (code, out, err) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &mismatched,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-209"));

    let intent = write(&dir, "intercompany.json", original);
    let posted = run(&["post", "--intent", &intent, "--evidence", &evidence]);
    let vid = field(&posted, "vid").unwrap().to_string();
    assert_eq!(field(&posted, "event"), Some("posted"));
    let retry = run(&["post", "--intent", &intent, "--evidence", &evidence]);
    assert_eq!(field(&retry, "event"), Some("recorded"));
    assert_eq!(field(&retry, "vid"), Some(vid.as_str()));
    let verified = run(&["verify", "projections"]);
    assert_eq!(field(&verified, "edges_checked"), Some("17"));

    let reused = write(
        &dir,
        "reused.json",
        &original.replace("intercompany-entry", "different-entry"),
    );
    let (code, out, err) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &reused,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(code, 6, "{out}\n{err}");
    assert!(out.contains("pair_key"), "{out}");

    for (name, terms) in [
        (
            "foreign-book",
            r#""pair_key":"sale-A-B","left_leg":1,"right_leg":2,"book":"other""#,
        ),
        ("incomplete", r#""pair_key":"sale-A-B","left_leg":1"#),
        (
            "reused-leg",
            r#""pair_key":"sale-A-B","left_leg":1,"right_leg":1"#,
        ),
    ] {
        let invalid = write(
            &dir,
            &format!("{name}.json"),
            &original.replace(r#""pair_key":"sale-A-B","left_leg":1,"right_leg":2"#, terms),
        );
        let (code, out, err) = fa(
            Some(&book),
            &[
                "post",
                "--intent",
                &invalid,
                "--evidence",
                &evidence,
                "--json",
            ],
        );
        assert_eq!(code, 2, "{name}: {out}\n{err}");
    }
    let reversal = run(&["reverse", &vid, "--reason", "Duplicate"]);
    let reversed = field(&reversal, "vid").unwrap().to_string();
    let verified = run(&["verify", "projections"]);
    assert_eq!(field(&verified, "edges_checked"), Some("34"));
    run(&["reverse", &reversed, "--reason", "Duplicate"]);
    let verified = run(&["verify", "projections"]);
    assert_eq!(field(&verified, "edges_checked"), Some("51"));
    let (code, out, err) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &reused,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(code, 6, "{out}\n{err}");
    run(&["verify", "entities", "--period", "FY2026-P03"]);
    Ok(())
}

#[test]
fn consolidation_branch_reviews_keep_eliminations_nci_and_distinct_trunk_frontiers()
-> std::io::Result<()> {
    let dir = tmp("consolidation-branches")?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    let ok = |args: &[&str]| {
        let (status, out, err) = run(args);
        assert_eq!(status, 0, "{args:?}: {out}\n{err}");
        assert_eq!(out.lines().count(), 1, "{args:?}: {out}");
        json::parse(&out).unwrap()
    };
    let head = || {
        let info = ok(&["book", "info"]);
        int(info.get("coordinate").unwrap(), "known_at").unwrap()
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Group branch reviews",
        "--entity",
        "P:Parent",
        "--entity",
        "S:Subsidiary",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1300","name":"Due from affiliates","type":"Asset","unit":"USD","roles":["intercompany"]},
{"code":"1500","name":"Investments","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"2300","name":"Due to affiliates","type":"Liability","unit":"USD","roles":["intercompany"]},
{"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3200","name":"NCI","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
{"code":"4300","name":"Affiliate fees","type":"Revenue","unit":"USD","roles":["intercompany_activity"]},
{"code":"5000","name":"Operating expense","type":"Expense","unit":"USD"},
{"code":"5300","name":"Affiliate fee expense","type":"Expense","unit":"USD","roles":["intercompany_activity"]},
{"code":"5900","name":"NCI income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let evidence = source_doc(&dir, &book);
    let intent = |key: &str, legs: &[(&str, &str, &str, &str)]| {
        let legs = legs
            .iter()
            .map(|(side, account, amount, entity)| {
                format!(
                    r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD","entity":"{entity}"}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"2026-03-15","evidence":["{evidence}"],"legs":[{legs}]}}"#
            ),
        )
    };
    for (key, legs) in [
        (
            "parent-capital",
            vec![
                ("debit", "1000", "1000.00", "P"),
                ("credit", "3000", "1000.00", "P"),
            ],
        ),
        (
            "subsidiary-capital",
            vec![
                ("debit", "1500", "400.00", "P"),
                ("credit", "1000", "400.00", "P"),
                ("debit", "1000", "500.00", "S"),
                ("credit", "3000", "500.00", "S"),
            ],
        ),
        (
            "subsidiary-trade",
            vec![
                ("debit", "1000", "60.00", "S"),
                ("debit", "5000", "40.00", "S"),
                ("credit", "4000", "100.00", "S"),
            ],
        ),
        (
            "affiliate-fee",
            vec![
                ("debit", "1300", "30.00", "P"),
                ("credit", "4300", "30.00", "P"),
                ("debit", "5300", "30.00", "S"),
                ("credit", "2300", "30.00", "S"),
            ],
        ),
    ] {
        ok(&["post", "--intent", &intent(key, &legs)]);
    }
    ok(&[
        "party",
        "relate",
        "P",
        "S",
        "--kind",
        "owns",
        "--basis",
        "equity_voting",
        "--valid-from",
        "2026-01-01",
        "--pct",
        "8000/10000",
    ]);

    ok(&["draft", "new", "group-plan"]);
    ok(&["scenario", "fork", "group-case", "--from", "2026-03-01"]);
    for (key, branch_flag, name) in [
        ("draft-sale", "--draft", "group-plan"),
        ("scenario-sale", "--scenario", "group-case"),
    ] {
        let path = intent(
            key,
            &[
                ("debit", "1000", "50.00", "S"),
                ("credit", "4000", "50.00", "S"),
            ],
        );
        ok(&["post", "--intent", &path, branch_flag, name]);
    }
    let later = intent(
        "later-trunk-sale",
        &[
            ("debit", "1000", "20.00", "S"),
            ("credit", "4000", "20.00", "S"),
        ],
    );
    ok(&["post", "--intent", &later]);
    let before = head();

    let assert_group = |report: &Json, assets: &str, nci: &str, income: &str| {
        let group = report.get("data").unwrap();
        assert_eq!(arr(group, "members").len(), 2);
        let eliminations = arr(group, "eliminations");
        assert_eq!(eliminations.len(), 3, "{}", report.render());
        for kind in ["ELIM-IC-GROUP-", "ELIM-EQ-", "ELIM-NCI-"] {
            assert_eq!(
                eliminations
                    .iter()
                    .filter(|row| text(row, "code").starts_with(kind))
                    .count(),
                1,
                "{kind}: {}",
                report.render()
            );
        }
        assert_eq!(arr(group, "income_eliminations").len(), 2);
        let equity = &arr(group, "equity")[0];
        assert_eq!(text(equity, "non_controlling_interest_equity"), nci);
        assert_eq!(text(equity, "consolidated_total_equity"), assets);
        for (statement, line, amount) in [
            ("balance_sheet", "assets", assets),
            ("balance_sheet", "total_equity", assets),
            ("balance_sheet", "balance_check", "0.00 USD"),
            ("income_statement", "net_income", income),
        ] {
            let row = arr(group.get(statement).unwrap(), "lines")
                .iter()
                .find(|row| text(row, "code") == line)
                .unwrap();
            assert_eq!(arr(row, "amounts"), [Json::Str(amount.into())]);
        }
    };

    // The draft includes the later sale on trunk; the scenario keeps its
    // fork. Both run the full group elimination and NCI arithmetic.
    for functional in [false, true] {
        let mut base = vec!["consolidate", "--period", "FY2026-P03"];
        if functional {
            base.push("--functional");
        }
        let trunk = ok(&base);
        assert_group(&trunk, "1180.00 USD", "110.00 USD", "70.00 USD");
        let mut explicit = base.clone();
        explicit.extend(["--branch", "trunk"]);
        assert_eq!(ok(&explicit), trunk);
        for (branch, assets, nci, income) in [
            (
                "draft:group-plan",
                "1230.00 USD",
                "120.00 USD",
                "110.00 USD",
            ),
            (
                "scenario:group-case",
                "1210.00 USD",
                "116.00 USD",
                "94.00 USD",
            ),
        ] {
            let mut args = base.clone();
            args.extend(["--branch", branch]);
            let report = ok(&args);
            assert_eq!(text(report.get("coordinate").unwrap(), "branch"), branch);
            assert_eq!(report.get("certificate"), Some(&Json::Null));
            assert_eq!(
                report.get("data").unwrap().get("functional"),
                Some(&Json::Bool(functional))
            );
            assert_group(&report, assets, nci, income);
            assert_eq!(ok(&args), report, "fixed branch review is deterministic");
            assert_eq!(head(), before, "review never publishes group entries");

            let certificate = dir.join("branch-must-not-certify.cert");
            for extra in [
                vec!["--certify"],
                vec!["--certificate-out", certificate.to_str().unwrap()],
                vec!["--as-known-at", "HEAD"],
                vec!["--known-at", "1"],
            ] {
                let mut denied_args = args.clone();
                denied_args.extend(extra);
                let (status, out, err) = run(&denied_args);
                assert_eq!(status, 2, "{denied_args:?}: {out}\n{err}");
                assert_eq!(head(), before, "refusal leaves the book unchanged");
                assert!(!certificate.exists());
            }
        }
        assert_eq!(ok(&base), trunk, "review leaves the real group unchanged");
    }
    assert_eq!(head(), before);
    Ok(())
}
