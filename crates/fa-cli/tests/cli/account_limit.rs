//! `fa chart limit`: an account's balance limit changed under dual control
//! through the real binary (plan §5.5, fa-r8zg.26).

use super::*;

fn run(book: &Path, step: &str, args: &[&str]) -> (i32, String, String) {
    let (code, out, err) = fa(Some(book), args);
    eprintln!(
        "{step}: argv={args:?} exit={code} event={:?} refusal={:?}",
        field(&out, "event"),
        field(&out, "refusal_id")
    );
    (code, out, err)
}

fn ok(book: &Path, step: &str, args: &[&str]) -> Json {
    let (code, out, err) = run(book, step, args);
    assert_eq!(code, 0, "{step}: argv={args:?}\nstdout={out}\nstderr={err}");
    doc(&out)
}

fn head(book: &Path) -> String {
    // The coordinate belongs to the event line, not to its `data`.
    let (code, out, err) = run(book, "head", &["book", "info", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    json::parse(out.trim())
        .expect("one event line")
        .get("coordinate")
        .and_then(|coordinate| coordinate.get("known_at"))
        .expect("book info names its head")
        .render()
}

/// A credit line (2100) that may not exceed 100.00, drawn to 100.00, and cash
/// (1000) that may not go below zero.
fn credit_line() -> std::io::Result<(PathBuf, PathBuf, String)> {
    let dir = tmp("account-limit")?;
    let book = dir.join("book");
    ok(
        &book,
        "book",
        &["book", "create", "--name", "Limit Co", "--json"],
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
        {"code":"1000","name":"Cash","type":"Asset","unit":"USD","lower_bound":"0.00"},
        {"code":"2100","name":"Credit line","type":"Liability","unit":"USD","upper_bound":"100.00"},
        {"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}
    ]}"#,
    );
    ok(&book, "chart", &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        "periods",
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, "open", &["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let (code, out, err) = draw(&dir, &book, &evidence, "first-draw", "100.00");
    assert_eq!(code, 0, "{out}\n{err}");
    Ok((dir, book, evidence))
}

/// Borrow `amount` on the credit line.
fn draw(dir: &Path, book: &Path, evidence: &str, key: &str, amount: &str) -> (i32, String, String) {
    let intent = write(
        dir,
        &format!("{key}.json"),
        &format!(
            r#"{{"effective_date":"2026-03-10","idempotency_key":"{key}","legs":[
            {{"side":"debit","account":"1000","amount":"{amount} USD"}},
            {{"side":"credit","account":"2100","amount":"{amount} USD"}}]}}"#
        ),
    );
    run(
        book,
        key,
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            evidence,
            "--json",
        ],
    )
}

/// Sign the saved review as `principal`; the approval's vid.
fn approve(book: &Path, path: &str, digest: &str, principal: &str) -> String {
    let approval = ok(
        book,
        "approve",
        &[
            "approve",
            "--review",
            path,
            "--digest",
            digest,
            "--as",
            principal,
            "--sign-key",
            &signing_key(book, principal),
            "--json",
        ],
    );
    text(&approval, "approval_vid").to_string()
}

fn upper(limit: &Json) -> &str {
    limit.get("limit").map_or("", |limit| text(limit, "upper"))
}

#[test]
fn account_limit_change_admits_previously_refused_post_and_preserves_history() -> std::io::Result<()>
{
    let (dir, book, evidence) = credit_line()?;
    let (code, out, _) = draw(&dir, &book, &evidence, "second-draw", "50.00");
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-091"), "{out}");
    let before = head(&book);

    let path = dir.join("raise.review").display().to_string();
    let (code, out, err) = run(
        &book,
        "review the raise",
        &[
            "chart",
            "limit",
            "set",
            "2100",
            "--upper",
            "250.00",
            "--reason",
            "the bank raised the line on 2026-03-12",
            "--review-out",
            &path,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("account_limit_review"));
    let review = doc(&out);
    assert_eq!(text(&review, "net"), "100.00 USD");
    assert_eq!(
        review.get("old").map(|old| text(old, "upper")),
        Some("100.00 USD")
    );
    assert_eq!(
        review.get("new").map(|new| text(new, "upper")),
        Some("250.00 USD")
    );
    assert_eq!(head(&book), before, "a review writes nothing");

    let digest = text(&review, "review_digest");
    let record = |approvals: &[&str]| {
        let mut args = vec![
            "chart", "limit", "set", "--review", &path, "--digest", digest,
        ];
        for approval in approvals {
            args.extend(["--approval", approval]);
        }
        args.push("--json");
        run(&book, "record the raise", &args)
    };
    // Planted negatives: no approval, and the author's own.
    let (code, out, _) = record(&[]);
    assert_ne!(code, 0, "{out}");
    assert_eq!(head(&book), before, "an unapproved change writes nothing");
    let own = approve(&book, &path, digest, "operator");
    let signed = head(&book);
    let (code, out, _) = record(&[&own]);
    assert_ne!(code, 0, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-008"), "{out}");
    assert_eq!(head(&book), signed, "a self-approved change writes nothing");

    let approval = approve(&book, &path, digest, "controller");
    let (code, out, err) = record(&[&approval]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("account_limit_recorded"));
    let recorded = doc(&out);
    let change = recorded.get("change").expect("the recorded change");
    assert_eq!(arr(change, "approvers").len(), 1, "{out}");
    let (code, out, err) = record(&[&approval]);
    assert_eq!(code, 0, "{out}\n{err}");
    let retried = doc(&out);
    assert_eq!(retried.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(
        retried
            .get("change")
            .map(|change| text(change, "control_entry")),
        Some(text(change, "control_entry"))
    );

    let (code, out, err) = draw(&dir, &book, &evidence, "second-draw", "50.00");
    assert_eq!(code, 0, "the raised limit admits the draw: {out}\n{err}");
    let (code, out, _) = draw(&dir, &book, &evidence, "third-draw", "150.00");
    assert_eq!(code, 3, "the raised limit still binds: {out}");

    let now = ok(
        &book,
        "limit now",
        &["chart", "limit", "show", "2100", "--json"],
    );
    assert_eq!(upper(&now), "250.00 USD");
    assert_eq!(arr(&now, "changes").len(), 1);
    assert_eq!(
        text(&arr(&now, "changes")[0], "reason"),
        "the bank raised the line on 2026-03-12"
    );
    let then = ok(
        &book,
        "limit before the change",
        &[
            "chart",
            "limit",
            "show",
            "2100",
            "--as-known-at",
            &before,
            "--json",
        ],
    );
    assert_eq!(upper(&then), "100.00 USD");
    assert!(arr(&then, "changes").is_empty(), "{}", then.render());
    let account = ok(&book, "account", &["chart", "show", "2100", "--json"]);
    let account = account.get("account").expect("the account row");
    assert_eq!(text(account, "upper_bound"), "250.00 USD");
    assert_eq!(arr(account, "limit_changes").len(), 1);
    ok(
        &book,
        "refold the limits",
        &["verify", "availability", "--json"],
    );
    ok(&book, "verify the book", &["verify", "book", "--json"]);
    Ok(())
}

/// Taking a bound off an account is part of the history that `verify book` and
/// every scenario replay from the start.
#[test]
fn a_book_whose_limit_was_dropped_still_verifies_and_runs_scenarios() -> std::io::Result<()> {
    let (dir, book, evidence) = credit_line()?;
    for (step, change) in [
        (
            "floor-for-cap",
            &["set", "2100", "--lower", "0.00", "--upper", "none"][..],
        ),
        ("clear", &["clear", "2100"][..]),
    ] {
        let path = dir.join(format!("{step}.review")).display().to_string();
        let mut args = vec!["chart", "limit"];
        args.extend(change);
        args.extend(["--reason", step, "--review-out", &path, "--json"]);
        let review = ok(&book, step, &args);
        let digest = text(&review, "review_digest");
        let approval = approve(&book, &path, digest, "controller");
        ok(
            &book,
            step,
            &[
                "chart",
                "limit",
                change[0],
                "--review",
                &path,
                "--digest",
                digest,
                "--approval",
                &approval,
                "--json",
            ],
        );
        ok(&book, step, &["verify", "book", "--json"]);
    }

    // Without a cap, the scenario borrows more than the line ever allowed.
    let more = write(
        &dir,
        "more.json",
        r#"{"effective_date":"2026-03-12","idempotency_key":"more","legs":[
            {"side":"debit","account":"1000","amount":"400.00 USD"},
            {"side":"credit","account":"2100","amount":"400.00 USD"}]}"#,
    );
    ok(
        &book,
        "fork",
        &["scenario", "fork", "borrow-more", "--json"],
    );
    let run = ok(
        &book,
        "scenario",
        &[
            "scenario",
            "run",
            "borrow-more",
            "--intent",
            &more,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(run.get("rehearsed"), Some(&Json::Bool(true)));
    let diff = ok(
        &book,
        "diff",
        &[
            "scenario",
            "diff",
            "borrow-more",
            "--period",
            "FY2026-P03",
            "--json",
        ],
    );
    let deltas: Vec<_> = arr(&diff, "rows")
        .iter()
        .map(|row| (text(row, "code"), text(row, "delta")))
        .collect();
    assert_eq!(deltas, [("1000", "400.00 USD"), ("2100", "-400.00 USD")]);
    Ok(())
}

/// A limit change settles which cap holds in which month. Closing a month or
/// declaring another year afterwards changes nothing about that, and the book
/// still proves every reserved amount.
#[test]
fn a_month_closed_after_a_limit_change_still_verifies() -> std::io::Result<()> {
    let (dir, book, _) = credit_line()?;
    let path = dir.join("cap.review").display().to_string();
    let review = ok(
        &book,
        "cap sales from April on",
        &[
            "chart",
            "limit",
            "set",
            "4000",
            "--upper",
            "500.00",
            "--scope",
            "period",
            "--from-period",
            "FY2026-P04",
            "--reason",
            "sales cap from April",
            "--review-out",
            &path,
            "--json",
        ],
    );
    let digest = text(&review, "review_digest");
    let approval = approve(&book, &path, digest, "controller");
    ok(
        &book,
        "set the cap",
        &[
            "chart",
            "limit",
            "set",
            "--review",
            &path,
            "--digest",
            digest,
            "--approval",
            &approval,
            "--json",
        ],
    );
    for (step, change) in [
        (
            "close March",
            &[
                "period",
                "close",
                "FY2026-P03",
                "--reason",
                "Scheduled",
                "--yes",
                "--json",
            ][..],
        ),
        (
            "declare 2027",
            &["period", "create", "--fiscal-year", "2027", "--json"][..],
        ),
    ] {
        ok(&book, step, change);
        let (code, out, err) = run(&book, step, &["verify", "availability", "--json"]);
        assert_eq!(code, 0, "{step}: {out}\n{err}");
        assert_eq!(
            field(&out, "event"),
            Some("availability_verified"),
            "{step}"
        );
        ok(&book, step, &["verify", "book", "--json"]);
    }
    Ok(())
}

/// Every currency report, checkpoint and close starts from the journaled
/// chart, which a limit change is part of.
#[test]
fn a_book_whose_limit_changed_still_reports_and_proves_its_accounts_offline() -> std::io::Result<()>
{
    let (dir, book, evidence) = credit_line()?;
    let sale = write(
        &dir,
        "sale.json",
        r#"{"effective_date":"2026-03-11","idempotency_key":"sale","legs":[
        {"side":"debit","account":"1000","amount":"40.00 USD"},
        {"side":"credit","account":"4000","amount":"40.00 USD"}]}"#,
    );
    ok(
        &book,
        "sale",
        &["post", "--intent", &sale, "--evidence", &evidence, "--json"],
    );
    let path = |name: &str| dir.join(name).display().to_string();
    let certify = |report: &[&str], file: &str| {
        let certify = ["--certify", "--certificate-out", file, "--json"];
        ok(&book, file, &[report, &certify[..]].concat());
    };
    let trial_balance = ["tb", "--functional", "--period", "FY2026-P03"];
    let balance_sheet = ["statement", "balance-sheet", "--for", "FY2026-P03"];
    // The status, and how many later entries it names.
    let status = |file: &str| {
        let status = ok(&book, file, &["certificate", "status", file, "--json"]);
        (
            text(&status, "status").to_string(),
            arr(&status, "later_entries").len(),
        )
    };
    let current = ("Current".to_string(), 0);
    let superseded = ("SupersededBy".to_string(), 1);
    let (before, sheet) = (path("before.cert"), path("sheet.cert"));
    certify(&trial_balance, &before);
    certify(&balance_sheet, &sheet);
    assert_eq!(status(&before), current);

    let review_file = path("raise.review");
    let review = ok(
        &book,
        "review the raise",
        &[
            "chart",
            "limit",
            "set",
            "2100",
            "--upper",
            "250.00",
            "--reason",
            "the bank raised the line",
            "--review-out",
            &review_file,
            "--json",
        ],
    );
    let digest = text(&review, "review_digest");
    let approval = approve(&book, &review_file, digest, "controller");
    ok(
        &book,
        "record the raise",
        &[
            "chart",
            "limit",
            "set",
            "--review",
            &review_file,
            "--digest",
            digest,
            "--approval",
            &approval,
            "--json",
        ],
    );

    // A currency trial balance prints each account's limit; a balance sheet
    // does not.
    assert_eq!(status(&before), superseded);
    assert_eq!(status(&sheet), current);
    let (after, bundle, receipt) = (path("after.cert"), path("tb.fab"), path("tb.receipt"));
    certify(&trial_balance, &after);
    assert_eq!(status(&after), current);
    ok(
        &book,
        "checkpoint",
        &["checkpoint", "create", "--grant", "witness", "--json"],
    );
    let produced = ok(
        &book,
        "bundle",
        &[
            "bundle",
            "produce",
            "--certificate",
            &after,
            "--out",
            &bundle,
            "--receipt-out",
            &receipt,
            "--json",
        ],
    );
    let argv = [
        "report",
        &bundle,
        "--key",
        text(&produced, "checkpoint_public_key"),
        "--receipt",
        &receipt,
        "--json",
    ]
    .map(str::to_string);
    let offline = fa_verify::cli::run(&argv, &|file| std::fs::read(file));
    assert_eq!(offline.exit, 0, "{}{}", offline.stdout, offline.stderr);

    // Turning an account into a summary changes both reports.
    ok(
        &book,
        "promote",
        &["chart", "promote", "4000", "--on", "2026-04-01", "--json"],
    );
    assert_eq!(status(&after), superseded);
    assert_eq!(status(&sheet), superseded);
    Ok(())
}

#[test]
fn a_limit_change_the_book_would_refuse_is_refused_before_anyone_signs_it() -> std::io::Result<()> {
    let (dir, book, _) = credit_line()?;
    let before = head(&book);
    let refused = |step: &str, args: &[&str], want: i32, needle: &str| {
        let (code, out, _) = run(&book, step, args);
        assert_eq!(code, want, "{step}: {out}");
        assert!(out.contains(needle), "{step}: {out}");
    };
    let below = [
        "chart",
        "limit",
        "set",
        "2100",
        "--upper",
        "60.00",
        "--reason",
        "the bank cut the line",
        "--review-only",
        "--json",
    ];
    refused("below the balance", &below, 3, "FA-REF-091");
    let accepted = ok(
        &book,
        "below the balance, accepted",
        &[&below[..], &["--allow-existing-breach"][..]].concat(),
    );
    let breaches = arr(&accepted, "existing_breaches");
    assert_eq!(breaches.len(), 1, "{}", accepted.render());
    assert_eq!(text(&breaches[0], "breached_upper"), "60.00 USD");
    refused(
        "a bound left out",
        &[
            "chart",
            "limit",
            "set",
            "1000",
            "--upper",
            "500.00",
            "--reason",
            "cap the till",
            "--review-only",
            "--json",
        ],
        2,
        "--lower none",
    );
    refused(
        "no review",
        &[
            "chart",
            "limit",
            "set",
            "2100",
            "--upper",
            "250.00",
            "--reason",
            "the bank raised the line",
            "--json",
        ],
        2,
        "independent approval",
    );
    refused(
        "a limit flag on another chart command",
        &["chart", "list", "--upper", "250.00", "--json"],
        2,
        "it belongs to chart limit",
    );
    refused(
        "an unknown account",
        &["chart", "limit", "show", "2101", "--json"],
        2,
        "did you mean `2100`",
    );

    // Clearing is its own command: the review of a clear cannot be recorded
    // as a set.
    let path = dir.join("clear.review").display().to_string();
    let review = ok(
        &book,
        "review the clear",
        &[
            "chart",
            "limit",
            "clear",
            "2100",
            "--reason",
            "the line was repaid and closed",
            "--review-out",
            &path,
            "--json",
        ],
    );
    assert_eq!(review.get("new"), Some(&Json::Null));
    assert_eq!(head(&book), before, "no refusal or review writes anything");
    let digest = text(&review, "review_digest");
    let approval = approve(&book, &path, digest, "controller");
    let commit = |action: &'static str| {
        [
            "chart",
            "limit",
            action,
            "--review",
            &path,
            "--digest",
            digest,
            "--approval",
            &approval,
            "--json",
        ]
    };
    refused(
        "a clear recorded as a set",
        &commit("set"),
        2,
        "does not set one",
    );
    ok(&book, "record the clear", &commit("clear"));
    let now = ok(
        &book,
        "no limit now",
        &["chart", "limit", "show", "2100", "--json"],
    );
    assert_eq!(now.get("limit"), Some(&Json::Null));
    Ok(())
}

/// fa-r8zg.51: bounds are stated in the account's normal side. A limit approved
/// before that side was corrected would mean the opposite afterwards, so it is
/// refused, and the same bounds can be reviewed and approved again.
#[test]
fn a_limit_approved_before_its_account_was_turned_is_not_recorded() -> std::io::Result<()> {
    let (dir, book, _) = credit_line()?;
    let review = |name: &str| {
        let path = dir.join(name).display().to_string();
        let review = ok(
            &book,
            name,
            &[
                "chart",
                "limit",
                "set",
                "4000",
                "--lower",
                "0.00",
                "--reason",
                "sales never fall below zero",
                "--review-out",
                &path,
                "--json",
            ],
        );
        let digest = text(&review, "review_digest").to_string();
        let approval = approve(&book, &path, &digest, "controller");
        (path, digest, approval)
    };
    let record = |step: &str, (path, digest, approval): &(String, String, String)| {
        run(
            &book,
            step,
            &[
                "chart",
                "limit",
                "set",
                "--review",
                path,
                "--digest",
                digest,
                "--approval",
                approval,
                "--json",
            ],
        )
    };

    let approved = review("before-the-turn.review");
    ok(
        &book,
        "turn 4000",
        &["chart", "side", "4000", "debit", "--json"],
    );
    let before = head(&book);
    let (code, out, _) = record("record the earlier approval", &approved);
    assert_eq!(code, 6, "{out}");
    let refused = doc(&out);
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-034");
    assert!(
        text(&refused, "fix").contains("`fa chart limit set 4000 "),
        "{out}"
    );
    assert_eq!(head(&book), before);

    let again = review("after-the-turn.review");
    assert_ne!(again.1, approved.1, "a new review, not the old approval");
    let (code, out, err) = record("record the new approval", &again);
    assert_eq!(code, 0, "{out}\n{err}");
    let now = ok(
        &book,
        "the limit in force",
        &["chart", "limit", "show", "4000", "--json"],
    );
    let limit = now.get("limit").expect("a limit");
    assert_eq!(text(limit, "lower"), "0.00 USD");
    Ok(())
}
