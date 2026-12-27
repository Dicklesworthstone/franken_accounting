//! End-to-end hold posting through the public binary.
use super::*;

fn run_reservation_step(book: &Path, step: &str, args: &[&str]) -> (i32, String, String) {
    let (code, out, err) = fa(Some(book), args);
    let envelope = json::parse(out.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
    let known_at = envelope.get("coordinate").and_then(|c| c.get("known_at"));
    eprintln!(
        "{step}: argv={args:?} exit={code} event={:?} refusal={:?} known_at={known_at:?}",
        field(&out, "event"),
        field(&out, "code"),
    );
    (code, out, err)
}

/// The second unit is bitcoin, a quantity: part of a hold in foreign money takes
/// its value from a rate of its own day, so no proportion can post it (see
/// `fx_stock::part_of_a_euro_hold_is_posted_by_following_the_refusal`).
#[test]
fn post_reserve_proportion_derives_a_multi_unit_hold_and_commits_its_plan() -> std::io::Result<()> {
    let dir = tmp("proportional-reserve")?;
    let book = dir.join("book");
    let run = |step: &str, args: &[&str]| run_reservation_step(&book, step, args);
    let ok = |step: &str, args: &[&str]| {
        let (code, out, err) = run(step, args);
        assert_eq!(code, 0, "{step}: argv={args:?}\nstdout={out}\nstderr={err}");
        out
    };
    ok(
        "book",
        &["book", "create", "--name", "Proportional Co", "--json"],
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"2200","name":"Bitcoin payables","type":"Liability","unit":"BTC"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"},{"code":"6010","name":"Services","type":"Expense","unit":"USD"},{"code":"6200","name":"Bitcoin expense","type":"Expense","unit":"BTC"}]}"#,
    );
    ok("chart", &["chart", "import", &chart, "--json"]);
    ok(
        "calendar",
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok("period", &["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let legs = r#"[{"side":"debit","account":"6000","amount":"60.01 USD"},{"side":"debit","account":"6010","amount":"39.99 USD"},{"side":"credit","account":"2000","amount":"100.00 USD"},{"side":"debit","account":"6200","amount":"0.00000301 BTC"},{"side":"credit","account":"2200","amount":"0.00000301 BTC"}]"#;
    let reserve = |key: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-10","idempotency_key":"{key}","legs":{legs}}}"#
            ),
        );
        let out = ok(
            "reserve",
            &[
                "reserve",
                "--intent",
                &intent,
                "--evidence",
                &evidence,
                "--json",
            ],
        );
        field(&out, "vid").expect("held entry").to_string()
    };
    let frontier = || {
        let out = ok("frontier", &["book", "info", "--json"]);
        let envelope = json::parse(out.trim()).expect("book info envelope");
        envelope
            .get("coordinate")
            .and_then(|c| c.get("known_at"))
            .cloned()
            .expect("a real journal frontier, not an absent data field")
    };
    let hold = reserve("proportion-hold");
    let before = frontier();
    let plan_path = dir.join("proportional.plan").display().to_string();
    let plan_out = ok(
        "rehearse proportion",
        &[
            "post-reserve",
            &hold,
            "--date",
            "2026-03-20",
            "--proportion",
            "0.37",
            "--law",
            "BalancedLargestRemainder",
            "--dry-run",
            "--plan-out",
            &plan_path,
            "--json",
        ],
    );
    assert_eq!(field(&plan_out, "event"), Some("plan"), "{plan_out}");
    assert_eq!(
        frontier(),
        before,
        "a proportional rehearsal writes nothing"
    );
    let plan = doc(&plan_out);
    let basis = plan
        .get("proportional_post")
        .expect("the reviewed proportional law");
    assert_eq!(text(basis, "law"), "BalancedLargestRemainder");
    assert_eq!(int(basis, "version"), Some(1));
    assert_eq!(text(basis, "rate_numerator"), "37");
    assert_eq!(text(basis, "rate_denominator"), "100");
    assert_eq!(
        arr(basis, "source_ordinals"),
        &[
            Json::Int(0),
            Json::Int(1),
            Json::Int(2),
            Json::Int(3),
            Json::Int(4)
        ],
    );
    let actual: std::collections::BTreeMap<_, _> = arr(&plan, "legs")
        .iter()
        .map(|leg| (text(leg, "account"), text(leg, "amount")))
        .collect();
    assert_eq!(
        actual,
        [
            ("6000", "22.20 USD"),
            ("6010", "14.80 USD"),
            ("2000", "37.00 USD"),
            ("6200", "0.00000111 BTC"),
            ("2200", "0.00000111 BTC"),
        ]
        .into_iter()
        .collect(),
        "one rounded target per unit; every side receives exactly that target",
    );

    let committed = ok(
        "commit retained plan",
        &["commit", "--plan", &plan_path, "--json"],
    );
    assert_eq!(
        field(&committed, "event"),
        Some("plan_committed"),
        "{committed}"
    );
    let posted_head = frontier();
    let again = ok(
        "exact retry",
        &[
            "post-reserve",
            &hold,
            "--date",
            "2026-03-20",
            "--proportion",
            "0.37",
            "--law",
            "BalancedLargestRemainder",
            "--json",
        ],
    );
    assert_eq!(field(&again, "event"), Some("recorded"), "{again}");
    assert_eq!(frontier(), posted_head, "the same intent cannot post twice");
    let equivalent = ok(
        "equivalent exact ratio retry",
        &[
            "post-reserve",
            &hold,
            "--date",
            "2026-03-20",
            "--proportion",
            "37/100",
            "--law",
            "BalancedLargestRemainder",
            "--json",
        ],
    );
    assert_eq!(
        field(&equivalent, "event"),
        Some("recorded"),
        "{equivalent}"
    );
    assert_eq!(
        frontier(),
        posted_head,
        "equivalent rates keep one resolution"
    );

    let tb = doc(&ok(
        "posted and released",
        &["tb", "--period", "FY2026-P03", "--json"],
    ));
    for (account, measure, amount) in [
        ("6000", "debits", "22.20 USD"),
        ("6010", "debits", "14.80 USD"),
        ("2000", "credits", "37.00 USD"),
        ("6200", "debits", "0.00000111 BTC"),
        ("2200", "credits", "0.00000111 BTC"),
    ] {
        let row = arr(&tb, "rows")
            .iter()
            .find(|row| text(row, "code") == account)
            .expect("account row");
        assert_eq!(text(row, measure), amount, "{account}: {tb:?}");
        let zero = if amount.ends_with("BTC") {
            "0.00000000 BTC"
        } else {
            "0.00 USD"
        };
        assert_eq!(
            text(row, "debits_pending"),
            zero,
            "{account}: full hold release"
        );
        assert_eq!(
            text(row, "credits_pending"),
            zero,
            "{account}: full hold release"
        );
    }

    let negative_hold = reserve("proportion-refusals");
    let negative_head = frontier();
    for (step, extra) in [
        ("missing law", vec!["--proportion", "0.37"]),
        (
            "mixed selectors",
            vec![
                "--amount",
                "37.00 USD",
                "--proportion",
                "0.37",
                "--law",
                "BalancedLargestRemainder",
            ],
        ),
        (
            "above one",
            vec!["--proportion", "1.01", "--law", "BalancedLargestRemainder"],
        ),
        (
            "empty result",
            vec!["--proportion", "0", "--law", "BalancedLargestRemainder"],
        ),
        (
            "unknown law",
            vec!["--proportion", "0.37", "--law", "UnknownLaw"],
        ),
    ] {
        let mut args = vec![
            "post-reserve",
            negative_hold.as_str(),
            "--date",
            "2026-03-21",
        ];
        args.extend(extra);
        args.push("--json");
        let (code, out, err) = run(step, &args);
        assert!(matches!(code, 2 | 3), "{step}: argv={args:?}\n{out}\n{err}");
        assert_eq!(field(&out, "event"), Some("error"), "{step}: {out}");
        if step == "empty result" {
            assert!(
                out.contains("VoidReserve") || out.contains("void-reserve"),
                "{out}"
            );
        }
        assert_eq!(
            frontier(),
            negative_head,
            "{step}: refused requests append nothing"
        );
    }

    let conflicting = write(
        &dir,
        "conflicting-selection.json",
        &format!(
            r#"{{"effective_date":"2026-03-21","idempotency_key":"mixed-intent","resolves":"{negative_hold}","disposition":"posts","legs":{legs},"proportion":{{"law":"BalancedLargestRemainder","rate":"0.37"}}}}"#
        ),
    );
    let (code, out, err) = run(
        "generic mixed selectors",
        &["resolve", "--intent", &conflicting, "--json"],
    );
    assert_eq!(code, 2, "{out}\n{err}");
    assert_eq!(
        frontier(),
        negative_head,
        "generic intents cannot hide a second selector"
    );

    let (code, out, err) = run(
        "already resolved",
        &[
            "post-reserve",
            &hold,
            "--date",
            "2026-03-20",
            "--proportion",
            "0.5",
            "--law",
            "BalancedLargestRemainder",
            "--key",
            "different-resolution",
            "--json",
        ],
    );
    assert_ne!(code, 0, "{out}\n{err}");
    assert_eq!(
        frontier(),
        negative_head,
        "an original hold resolves only once"
    );
    Ok(())
}

#[test]
fn post_reserve_amount_posts_a_scalar_partial() -> std::io::Result<()> {
    let dir = tmp("scalar-reserve-settlement")?;
    let book = dir.join("book");
    let run = |step: &str, args: &[&str]| run_reservation_step(&book, step, args);
    let ok = |step: &str, args: &[&str]| {
        let (code, out, err) = run(step, args);
        assert_eq!(code, 0, "{step}: argv={args:?}\nstdout={out}\nstderr={err}");
        out
    };
    ok(
        "create",
        &["book", "create", "--name", "Held Receivable", "--json"],
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok("chart", &["chart", "import", &chart, "--json"]);
    ok(
        "calendar",
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok("open", &["period", "open", "FY2026-P03", "--json"]);
    let party = write(
        &dir,
        "customer.json",
        r#"{"code":"C-17","kind":"Customer","name":"Example Customer"}"#,
    );
    ok("customer", &["party", "add", &party, "--json"]);
    let evidence = source_doc(&dir, &book);
    let intent = write(
        &dir,
        "hold.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"held-receivable","legs":[{"side":"debit","account":"1200","amount":"90000000000000.00 USD","party":"C-17"},{"side":"credit","account":"4000","amount":"90000000000000.00 USD"}]}"#,
    );
    let reserved = ok(
        "reserve",
        &[
            "reserve",
            "--intent",
            &intent,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    let hold = field(&reserved, "vid").expect("held entry");
    let frontier = || {
        let out = ok("frontier", &["book", "info", "--json"]);
        json::parse(out.trim())
            .unwrap()
            .get("coordinate")
            .and_then(|coordinate| coordinate.get("known_at"))
            .cloned()
            .expect("journal frontier")
    };
    let receipt = |step, reference, entry, amount| {
        run(
            step,
            &[
                "receipt",
                "--party",
                "C-17",
                "--number",
                reference,
                "--date",
                "2026-03-21",
                "--cash",
                "1000",
                "--receivable",
                "1200",
                "--amount",
                amount,
                "--applies",
                entry,
                "--evidence",
                &evidence,
                "--json",
            ],
        )
    };
    let before = frontier();
    let (code, out, err) = receipt("apply to hold", "HELD", hold, "1.00 USD");
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "code"), Some("FA-REF-070"), "{out}");
    assert_eq!(frontier(), before);

    let amount = "75000000000000.00 USD";
    assert!(
        format!("post-reserve:{hold}:{amount}").len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
    );
    let resolve = [
        "post-reserve",
        hold,
        "--date",
        "2026-03-20",
        "--amount",
        amount,
        "--json",
    ];
    let posted = ok("post part of hold with default key", &resolve);
    assert_eq!(field(&posted, "event"), Some("posted"), "{posted}");
    let target = field(&posted, "vid").expect("resolution entry");
    assert_ne!(target, hold);
    let posted_at = frontier();
    let again = ok("retry scalar resolution", &resolve);
    assert_eq!(field(&again, "event"), Some("recorded"), "{again}");
    assert_eq!(field(&again, "vid"), Some(target));
    assert_eq!(frontier(), posted_at);

    let check_open = |applied, open| {
        let items = doc(&ok(
            "open items",
            &["open-items", "--account", "1200", "--json"],
        ));
        let rows = arr(&items, "items");
        assert!(!rows.iter().any(|item| text(item, "entry") == hold));
        let item = rows
            .iter()
            .find(|item| text(item, "entry") == target)
            .expect("the posted resolution is listed as a receivable");
        assert_eq!(text(item, "applied"), applied, "{item:?}");
        assert_eq!(text(item, "open"), open, "{item:?}");
    };
    check_open("0.00 USD", amount);
    let partial = "25000000000000.00 USD";
    let reference = format!("BANK:{}", "X".repeat(72));
    assert!(
        format!("receipt:C-17:{reference}").len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
    );
    let (code, out, err) = receipt("apply to posted resolution", &reference, target, partial);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("posted"), "{out}");
    let posted_receipt = field(&out, "vid").expect("receipt entry");
    let shown = doc(&ok(
        "read original bank reference",
        &["explain", "entry", posted_receipt, "--json"],
    ));
    let cash_leg = arr(&shown, "legs")
        .iter()
        .find(|leg| text(leg, "account") == "1000")
        .expect("receipt cash leg");
    assert_eq!(
        cash_leg
            .get("memo")
            .and_then(|memo| memo.get("untrusted_content"))
            .and_then(Json::as_str),
        Some(reference.as_str())
    );
    check_open(partial, "50000000000000.00 USD");
    let applied_at = frontier();
    let (code, out, err) = receipt("retry long bank reference", &reference, target, partial);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("recorded"), "{out}");
    assert_eq!(field(&out, "vid"), Some(posted_receipt));
    assert_eq!(frontier(), applied_at);

    let (code, out, err) = receipt(
        "change the receipt under the same reference",
        &reference,
        target,
        "25000000000000.01 USD",
    );
    assert_eq!(code, 6, "{out}\n{err}");
    assert_eq!(field(&out, "code"), Some("FA-REF-032"), "{out}");
    assert_eq!(frontier(), applied_at);

    let (code, out, err) = receipt(
        "reject overapplication",
        "TOO-MUCH",
        target,
        "50000000000000.01 USD",
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "code"), Some("FA-REF-072"), "{out}");
    assert_eq!(frontier(), applied_at);

    let (code, out, err) = receipt("settle remainder", "REST", target, "50000000000000.00 USD");
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("posted"), "{out}");
    check_open(amount, "0.00 USD");
    ok("recompute open items", &["verify", "open-items", "--json"]);
    Ok(())
}
