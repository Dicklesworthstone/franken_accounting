//! But-for scenarios with `--periods open-for-scenario`, derived branch
//! reclose, restatement-case rehearsal refusal, and approved late adjustments
//! in `as-recorded` scenarios (`fa-r8zg.39`, plan §7.3 & §15.6).

use std::path::Path;

use super::*;

fn parse_line(stdout: &str) -> Json {
    let line = stdout
        .lines()
        .next()
        .expect("fa --json must emit at least one NDJSON line");
    json::parse(line).expect("parse robot JSON line")
}

fn data_of(line: &Json) -> &Json {
    line.get("data").expect("robot envelope data")
}

fn str_of<'a>(val: &'a Json, key: &str) -> &'a str {
    val.get(key)
        .and_then(Json::as_str)
        .expect("expected string field")
}

fn run_ok(book: &Path, args: &[&str]) -> (String, Json) {
    let mut full = args.to_vec();
    full.push("--json");
    let (code, out, err) = fa(Some(book), &full);
    assert_eq!(code, 0, "args={args:?}\nstdout={out}\nstderr={err}");
    let parsed = parse_line(&out);
    (out, parsed)
}

fn write_file(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write fixture");
    path.display().to_string()
}

fn setup_closed_2025_book(
    tag: &str,
    with_routes: bool,
) -> (std::path::PathBuf, std::path::PathBuf, String, String) {
    let dir = tmp(tag).expect("create temp dir");
    let book = dir.join("book");
    run_ok(
        &book,
        &[
            "book",
            "create",
            "--name",
            "But-For Scenario Co",
            "--opening-date",
            "2025-01-01",
        ],
    );
    let chart = write_file(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Expense","type":"Expense","unit":"USD"}
        ]}"#,
    );
    run_ok(&book, &["chart", "import", &chart]);
    run_ok(&book, &["period", "create", "--fiscal-year", "2025"]);
    run_ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    for period in ["FY2025-P07", "FY2025-P12", "FY2025-CLOSE", "FY2026-P01"] {
        run_ok(&book, &["period", "open", period]);
    }
    if with_routes {
        run_ok(
            &book,
            &[
                "close",
                "map",
                "--route",
                "4000:3000",
                "--route",
                "6000:3000",
                "--effective-from",
                "2025-01-01",
                "--key",
                "routes-2025",
            ],
        );
    }

    let doc = write_file(
        &dir,
        "source.txt",
        "Primary accounting voucher supporting 2025 transactions.",
    );
    let (_, doc_ev) = run_ok(
        &book,
        &[
            "document",
            "add",
            &doc,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = str_of(data_of(&doc_ev), "oid").to_string();

    let assumption_doc = write_file(
        &dir,
        "expert-assumption.txt",
        "Expert damages assumption: contract performed in July 2025.",
    );
    let (_, assump_ev) = run_ok(
        &book,
        &[
            "document",
            "add",
            &assumption_doc,
            "--kind",
            "Memo",
            "--grade",
            "HumanUpload",
        ],
    );
    let assumption = str_of(data_of(&assump_ev), "oid").to_string();

    // Post real July 2025 revenue of 500.00 USD and expense of 100.00 USD.
    let real_rev = write_file(
        &dir,
        "real-rev.json",
        r#"{"effective_date":"2025-07-10","idempotency_key":"real-rev-2025","legs":[{"side":"debit","account":"1000","amount":"500.00 USD"},{"side":"credit","account":"4000","amount":"500.00 USD"}]}"#,
    );
    run_ok(
        &book,
        &["post", "--intent", &real_rev, "--evidence", &evidence],
    );
    let real_exp = write_file(
        &dir,
        "real-exp.json",
        r#"{"effective_date":"2025-07-15","idempotency_key":"real-exp-2025","legs":[{"side":"debit","account":"6000","amount":"100.00 USD"},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
    );
    run_ok(
        &book,
        &["post", "--intent", &real_exp, "--evidence", &evidence],
    );

    (dir, book, evidence, assumption)
}

fn period_state_of(book: &Path, period_code: &str) -> String {
    let (_, list) = run_ok(book, &["period", "list"]);
    let periods = data_of(&list)
        .get("periods")
        .and_then(Json::as_arr)
        .expect("periods array");
    periods
        .iter()
        .find(|p| p.get("code").and_then(Json::as_str) == Some(period_code))
        .and_then(|p| p.get("state"))
        .and_then(Json::as_str)
        .expect("period state")
        .to_string()
}

pub(super) fn run_but_for_entry_posts_into_closed_month_on_scenario_only() {
    let (dir, book, evidence, assumption) = setup_closed_2025_book("but-for-closed", false);
    run_ok(&book, &["period", "soft-close", "FY2025-P07"]);
    run_ok(
        &book,
        &[
            "period",
            "close",
            "FY2025-P07",
            "--reason",
            "Scheduled",
            "--yes",
        ],
    );
    assert_eq!(period_state_of(&book, "FY2025-P07"), "Closed");

    let hyp_intent = write_file(
        &dir,
        "hyp-july.json",
        r#"{"effective_date":"2025-07-20","idempotency_key":"hyp-july-1","legs":[{"side":"debit","account":"1000","amount":"250.00 USD"},{"side":"credit","account":"4000","amount":"250.00 USD"}]}"#,
    );

    // 1. Trunk refuses an ordinary entry into Closed July (FA-REF-010).
    let (trunk_code, trunk_out, _) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &hyp_intent,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(
        trunk_code, 7,
        "trunk must refuse closed-month post: {trunk_out}"
    );
    assert!(trunk_out.contains("FA-REF-010"), "{trunk_out}");

    // 2. `open-for-scenario` requires at least one assumption `--evidence` document.
    let (no_ev_code, no_ev_out, _) = fa(
        Some(&book),
        &[
            "scenario",
            "fork",
            "missing-assumption",
            "--from",
            "2025-07-01",
            "--periods",
            "open-for-scenario",
            "--json",
        ],
    );
    assert_ne!(
        no_ev_code, 0,
        "open-for-scenario without --evidence must be refused: {no_ev_out}"
    );

    // 3. Default `as-recorded` scenario ALSO refuses the closed-month entry.
    run_ok(
        &book,
        &[
            "scenario",
            "fork",
            "as-rec",
            "--from",
            "2025-07-01",
            "--evidence",
            &assumption,
        ],
    );
    let (rec_code, rec_out, _) = fa(
        Some(&book),
        &[
            "scenario",
            "run",
            "as-rec",
            "--intent",
            &hyp_intent,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(
        rec_code, 7,
        "as-recorded must refuse closed month: {rec_out}"
    );

    // 4. `open-for-scenario` fork succeeds, names the period rule and recorded state,
    //    accepts the closed-month entry, and leaves trunk's period state & TB untouched.
    let (_, fork_ev) = run_ok(
        &book,
        &[
            "scenario",
            "fork",
            "but-for-july",
            "--from",
            "2025-07-01",
            "--periods",
            "open-for-scenario",
            "--evidence",
            &assumption,
        ],
    );
    assert_eq!(
        str_of(data_of(&fork_ev), "period_rule"),
        "open-for-scenario"
    );
    let notice = str_of(data_of(&fork_ev), "period_rule_notice");
    assert!(
        notice.contains("Periods from 2025-07-01 are treated as open in this scenario"),
        "{notice}"
    );
    assert!(notice.contains("FY2025-P07"), "{notice}");
    assert!(notice.contains("Closed"), "{notice}");
    // June ended the day before, so the scenario does not open it.
    assert!(!notice.contains("FY2025-P06"), "{notice}");

    run_ok(
        &book,
        &[
            "scenario",
            "run",
            "but-for-july",
            "--intent",
            &hyp_intent,
            "--evidence",
            &evidence,
        ],
    );

    let (_, diff_ev) = run_ok(
        &book,
        &["scenario", "diff", "but-for-july", "--period", "FY2025-P07"],
    );
    let diff_data = data_of(&diff_ev);
    assert_eq!(str_of(diff_data, "period_rule"), "open-for-scenario");
    let diff_notice = str_of(diff_data, "period_rule_notice");
    assert!(
        diff_notice.contains("Periods from 2025-07-01 are treated as open in this scenario"),
        "{diff_notice}"
    );
    let rows = diff_data
        .get("rows")
        .and_then(Json::as_arr)
        .expect("diff rows");
    assert_eq!(
        rows.len(),
        2,
        "Cash and Revenue should move by 250.00 USD: {rows:?}"
    );

    // Trunk period state and trial balance remain completely untouched.
    assert_eq!(period_state_of(&book, "FY2025-P07"), "Closed");
    let (_, trunk_tb) = run_ok(&book, &["tb", "--period", "FY2025-P07"]);
    let trunk_rows = data_of(&trunk_tb)
        .get("rows")
        .and_then(Json::as_arr)
        .expect("trunk tb rows");
    let trunk_cash = trunk_rows
        .iter()
        .find(|r| r.get("code").and_then(Json::as_str) == Some("1000"))
        .expect("trunk cash row");
    assert_eq!(str_of(trunk_cash, "debits"), "500.00 USD");
}

pub(super) fn run_case_cannot_be_rehearsed_from_scenario_with_opened_periods() {
    let (dir, book, evidence, assumption) = setup_closed_2025_book("but-for-no-case", false);
    run_ok(&book, &["period", "soft-close", "FY2025-P07"]);
    run_ok(
        &book,
        &[
            "period",
            "close",
            "FY2025-P07",
            "--reason",
            "Scheduled",
            "--yes",
        ],
    );

    run_ok(
        &book,
        &[
            "scenario",
            "fork",
            "but-for-case",
            "--from",
            "2025-07-01",
            "--periods",
            "open-for-scenario",
            "--evidence",
            &assumption,
        ],
    );
    let hyp_intent = write_file(
        &dir,
        "hyp-case.json",
        r#"{"effective_date":"2025-07-20","idempotency_key":"hyp-case-1","legs":[{"side":"debit","account":"1000","amount":"100.00 USD"},{"side":"credit","account":"4000","amount":"100.00 USD"}]}"#,
    );
    run_ok(
        &book,
        &[
            "scenario",
            "run",
            "but-for-case",
            "--intent",
            &hyp_intent,
            "--evidence",
            &evidence,
        ],
    );

    let cert_path = dir.join("but-for-case.cert");
    run_ok(
        &book,
        &[
            "scenario",
            "diff",
            "but-for-case",
            "--period",
            "FY2025-P07",
            "--certificate-out",
            cert_path.to_str().unwrap(),
        ],
    );

    run_ok(
        &book,
        &[
            "case",
            "open",
            "--kind",
            "Restatement",
            "--periods",
            "FY2025-P07",
            "--determined-on",
            "2026-01-10",
            "--authority",
            &evidence,
        ],
    );

    // Kernel check MUST refuse rehearsing any case from an `open-for-scenario` diff.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "case",
            "rehearse",
            "1",
            "--certificate",
            cert_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert_ne!(
        code, 0,
        "fa case rehearse must refuse open-for-scenario diff: {out}"
    );
    assert!(
        out.contains("open-for-scenario"),
        "refusal should name open-for-scenario period rule: {out}"
    );
}

pub(super) fn run_closed_year_is_reclosed_on_branch_and_diff_ties() {
    let (dir, book, evidence, assumption) = setup_closed_2025_book("but-for-reclose", true);

    // Perform real 2025 year-end close (Net income 400.00 USD -> Retained earnings 3000)
    // and close July, December, and FY2025-CLOSE. A closing entry rests on a
    // workpaper or memo, never on an invoice.
    run_ok(
        &book,
        &[
            "close",
            "year-end",
            "--fiscal-year",
            "2025",
            "--period",
            "FY2025-CLOSE",
            "--key",
            "close-2025-trunk",
            "--evidence",
            &assumption,
            "--yes",
        ],
    );
    for p in ["FY2025-P07", "FY2025-P12", "FY2025-CLOSE"] {
        run_ok(&book, &["period", "soft-close", p]);
        run_ok(
            &book,
            &["period", "close", p, "--reason", "Scheduled", "--yes"],
        );
    }
    assert_eq!(period_state_of(&book, "FY2025-CLOSE"), "Closed");

    // Fork `open-for-scenario` from 2025-07-01, post a hypothetical 1,000.00 USD July contract,
    // then run a derived branch reclose for 2025 on the scenario!
    run_ok(
        &book,
        &[
            "scenario",
            "fork",
            "but-for-year",
            "--from",
            "2025-07-01",
            "--periods",
            "open-for-scenario",
            "--evidence",
            &assumption,
        ],
    );
    let contract = write_file(
        &dir,
        "contract-july.json",
        r#"{"effective_date":"2025-07-22","idempotency_key":"contract-2025","legs":[{"side":"debit","account":"1000","amount":"1000.00 USD"},{"side":"credit","account":"4000","amount":"1000.00 USD"}]}"#,
    );
    let head = || {
        let (_, info) = run_ok(&book, &["book", "info"]);
        match info.get("coordinate").and_then(|at| at.get("known_at")) {
            Some(Json::Int(sequence)) => *sequence,
            other => panic!("head sequence: {other:?}"),
        }
    };
    let before_entry = head();
    run_ok(
        &book,
        &[
            "scenario",
            "run",
            "but-for-year",
            "--intent",
            &contract,
            "--evidence",
            &evidence,
        ],
    );

    let entry_commits = head() - before_entry;
    let before_reclose = head();
    let (_, reclose_ev) = run_ok(
        &book,
        &[
            "close",
            "year-end",
            "--fiscal-year",
            "2025",
            "--period",
            "FY2025-CLOSE",
            "--key",
            "reclose-2025-branch",
            "--evidence",
            &assumption,
            "--scenario",
            "but-for-year",
        ],
    );
    assert_eq!(
        reclose_ev.get("event").and_then(Json::as_str),
        Some("scenario_run")
    );
    assert_eq!(data_of(&reclose_ev).get("ordinal"), Some(&Json::Int(2)));
    assert_eq!(
        head() - before_reclose,
        entry_commits,
        "a scenario reclose appends its intent and records no clock tick on trunk"
    );

    // Diff at FY2025-CLOSE after branch reclose: Revenue nets to zero delta (reclosed!),
    // Cash moves +1,000.00 USD, and Retained Earnings (3000) moves -1,000.00 USD (credit +1,000).
    let (_, diff_ev) = run_ok(
        &book,
        &[
            "scenario",
            "diff",
            "but-for-year",
            "--period",
            "FY2025-CLOSE",
        ],
    );
    let rows = data_of(&diff_ev)
        .get("rows")
        .and_then(Json::as_arr)
        .expect("reclosed diff rows");
    let find_row = |code: &str| {
        rows.iter()
            .find(|r| r.get("code").and_then(Json::as_str) == Some(code))
    };
    // Revenue is still a changed row: the branch earned 1,000.00 more and closed
    // all of it, so both sides grew and the net did not.
    let revenue_row = find_row("4000").expect("Revenue 4000 diff row");
    assert_eq!(str_of(revenue_row, "trunk_debits"), "500.00 USD");
    assert_eq!(str_of(revenue_row, "trunk_credits"), "500.00 USD");
    assert_eq!(str_of(revenue_row, "scenario_debits"), "1500.00 USD");
    assert_eq!(str_of(revenue_row, "scenario_credits"), "1500.00 USD");
    assert_eq!(str_of(revenue_row, "delta"), "0.00 USD");
    assert_eq!(rows.len(), 3, "nothing else changes: {rows:?}");
    let cash_row = find_row("1000").expect("Cash 1000 diff row");
    assert_eq!(str_of(cash_row, "delta"), "1000.00 USD");
    let re_row = find_row("3000").expect("Retained earnings 3000 diff row");
    assert_eq!(str_of(re_row, "delta"), "-1000.00 USD");

    // Trunk remains completely closed and unchanged.
    assert_eq!(period_state_of(&book, "FY2025-CLOSE"), "Closed");

    // A scenario that starts the day after 2025 ends does not open 2025.
    run_ok(
        &book,
        &[
            "scenario",
            "fork",
            "but-for-next-year",
            "--from",
            "2026-01-01",
            "--periods",
            "open-for-scenario",
            "--evidence",
            &assumption,
        ],
    );
    let (code, refused, _) = fa(
        Some(&book),
        &[
            "close",
            "year-end",
            "--fiscal-year",
            "2025",
            "--period",
            "FY2025-CLOSE",
            "--key",
            "reclose-2025-too-late",
            "--evidence",
            &assumption,
            "--scenario",
            "but-for-next-year",
            "--json",
        ],
    );
    assert_ne!(code, 0, "{refused}");
    assert!(refused.contains("ends before 2026-01-01"), "{refused}");
}

pub(super) fn run_approved_late_adjustment_in_as_recorded_scenario() {
    let (dir, book, evidence, assumption) = setup_closed_2025_book("as-rec-approved", false);
    run_ok(&book, &["period", "soft-close", "FY2025-P07"]);
    assert_eq!(period_state_of(&book, "FY2025-P07"), "SoftClosed");

    let adj_intent = write_file(
        &dir,
        "late-adj.json",
        r#"{"class":"Adjusting","effective_date":"2025-07-31","description":"Approved late accrual","idempotency_key":"late-adj-1","legs":[{"side":"debit","account":"6000","amount":"75.00 USD"},{"side":"credit","account":"1000","amount":"75.00 USD"}]}"#,
    );
    let review_path = dir.join("late-adj.review");
    let (_, review_ev) = run_ok(
        &book,
        &[
            "post",
            "--intent",
            &adj_intent,
            "--evidence",
            &evidence,
            "--review-out",
            review_path.to_str().unwrap(),
            "--as",
            "preparer",
        ],
    );
    let review_digest = str_of(data_of(&review_ev), "review_digest").to_string();
    let proposal_digest = str_of(data_of(&review_ev), "proposal_digest").to_string();

    // Approve on trunk BEFORE forking so the approval exists at `fork_at`.
    let controller_key = signing_key(&book, "controller");
    let (_, approval_ev) = run_ok(
        &book,
        &[
            "approve",
            "--proposal",
            &proposal_digest,
            "--as",
            "controller",
            "--sign-key",
            &controller_key,
        ],
    );
    let approval_vid = str_of(data_of(&approval_ev), "approval_vid").to_string();

    run_ok(
        &book,
        &[
            "scenario",
            "fork",
            "as-rec-adj",
            "--from",
            "2025-07-01",
            "--periods",
            "as-recorded",
            "--evidence",
            &assumption,
            "--as",
            "preparer",
        ],
    );

    // Passing `--approval` with `--intent` (not sealed `--review`) must be refused.
    let (bad_code, bad_out, _) = fa(
        Some(&book),
        &[
            "scenario",
            "run",
            "as-rec-adj",
            "--intent",
            &adj_intent,
            "--evidence",
            &evidence,
            "--approval",
            &approval_vid,
            "--as",
            "preparer",
            "--json",
        ],
    );
    assert_eq!(bad_code, 2, "--approval with --intent must fail: {bad_out}");

    // Running with the sealed `--review`, `--digest`, and `--approval` succeeds in `as-recorded`!
    let (_, run_ev) = run_ok(
        &book,
        &[
            "scenario",
            "run",
            "as-rec-adj",
            "--review",
            review_path.to_str().unwrap(),
            "--digest",
            &review_digest,
            "--approval",
            &approval_vid,
            "--as",
            "preparer",
        ],
    );
    assert_eq!(
        run_ev.get("event").and_then(Json::as_str),
        Some("scenario_run")
    );
    let (_, diff_ev) = run_ok(
        &book,
        &["scenario", "diff", "as-rec-adj", "--period", "FY2025-P07"],
    );
    let rows = data_of(&diff_ev)
        .get("rows")
        .and_then(Json::as_arr)
        .expect("as-recorded diff rows");
    assert_eq!(
        rows.len(),
        2,
        "Expense and Cash move by 75.00 USD: {rows:?}"
    );
}
