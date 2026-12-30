//! CLI integration tests for Appendix D envelopes, dangerous-op gating,
//! projection verification, outcome recovery, solvency, forensic procedures,
//! doctor/triage, and custom calendars (split from `tests/cli.rs`, fa-r8zg.5).
#![forbid(unsafe_code)]

mod cli_support;
use cli_support::*;

fn book_head(book: &fa::Book) -> fgdb_types::CommitSeq {
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    book.head(&read_cap).unwrap().unwrap()
}

/// `fa registers materialize --fiscal-year` folds and publishes every
/// period from one read of the book (fa-rbs3). Each event still names its
/// own period's publication, the coordinate that publication left, and the
/// fold `fa verify registers` then refolds.
#[test]
fn materializing_a_fiscal_year_publishes_each_period_in_turn() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("materialize-year")?;
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["period", "open", "FY2026-P04", "--json"]);
    for (date, key) in [("2026-03-05", "rent-march"), ("2026-04-05", "rent-april")] {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"50.00 USD"}},{{"side":"credit","account":"1000","amount":"50.00 USD"}}]}}"#
            ),
        );
        ok(&["post", "--intent", &intent, "--evidence", &ev, "--json"]);
    }
    let out = ok(&[
        "registers",
        "materialize",
        "--fiscal-year",
        "2026",
        "--json",
    ]);
    let events: Vec<Json> = out
        .lines()
        .filter(|line| field(line, "event") == Some("registers_materialized"))
        .map(robot_line)
        .collect();
    let verified = doc(&ok(&[
        "verify",
        "registers",
        "--fiscal-year",
        "2026",
        "--json",
    ]));
    let checks = arr(&verified, "periods");
    assert!(checks.len() >= 12, "{verified:?}");
    assert_eq!(events.len(), checks.len(), "{out}");
    let mut published = Vec::new();
    for (event, check) in events.iter().zip(checks) {
        let data = event.get("data").expect("event data");
        let period = text(data, "period");
        assert_eq!(period, text(check, "period"), "{out}");
        assert_eq!(check.get("green"), Some(&Json::Bool(true)), "{check:?}");
        assert_eq!(text(data, "fold_digest"), text(check, "refold_digest"));
        let recorded = int(data, "recorded_at").expect("recorded_at");
        let coordinate = event.get("coordinate").expect("coordinate");
        assert_eq!(int(coordinate, "known_at"), Some(recorded), "{event:?}");
        if int(data, "cells").is_some_and(|cells| cells > 0) {
            assert_eq!(check.get("stale"), Some(&Json::Bool(false)), "{check:?}");
            published.push((period.to_string(), recorded));
        }
    }
    // March and April each publish once, in turn; the empty periods write
    // nothing and name the frontier as they found it.
    assert_eq!(
        published
            .iter()
            .map(|(p, _)| p.as_str())
            .collect::<Vec<_>>(),
        ["FY2026-P03", "FY2026-P04"],
        "{out}"
    );
    assert!(published[0].1 < published[1].1, "{published:?}");
    Ok(())
}

/// `fa gl aging --basis due-date` (fa-0hs4.13) ages each open amount by the
/// days past the due dates its leg's journaled maturity terms record, and
/// lists every open item without contractual terms instead of guessing.
#[test]
fn due_date_aging_reads_journaled_maturity_through_the_binary() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("due-date-aging")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let invoice = write(
        &dir,
        "invoice.json",
        r#"{"effective_date":"2026-03-01","idempotency_key":"invoice-terms","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}],"obligation_maturity":[{"ordinal":1,"status":"contractual","installments":[{"due_date":"2026-03-31","amount":"6.00 USD"},{"due_date":"2026-04-30","amount":"4.00 USD"}]}]}"#,
    );
    let (code, out, err) = run(&["post", "--intent", &invoice, "--evidence", &ev, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let args = [
        "gl",
        "aging",
        "--as-of",
        "2026-04-01",
        "--basis",
        "due-date",
        "--json",
    ];
    let (code, out, err) = run(&args);
    assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("due_date_aging"), "{out}");
    let data = doc(&out);
    let parts: Vec<(&str, &str, Option<i128>, Option<i128>)> = arr(&data, "items")
        .iter()
        .map(|part| {
            (
                text(part, "due_date"),
                text(part, "open"),
                int(part, "days_past_due"),
                int(part, "bucket"),
            )
        })
        .collect();
    assert_eq!(
        parts,
        [
            ("2026-04-30", "4.00 USD", Some(0), Some(0)),
            ("2026-03-31", "6.00 USD", Some(1), Some(1)),
        ],
        "{out}"
    );
    // The rent debit leg carries no terms: listed with its reason.
    let unscheduled = arr(&data, "unscheduled");
    assert_eq!(unscheduled.len(), 1, "{out}");
    assert_eq!(text(&unscheduled[0], "reason"), "no_terms");
    assert_eq!(text(&unscheduled[0], "account"), "6000");
    assert_eq!(text(&unscheduled[0], "open"), "10.00 USD");
    assert_eq!(arr(&data, "unscheduled_totals").len(), 1, "{out}");

    // Control reconciliation needs one explicit posting account, and the
    // basis belongs to gl aging alone. Certification is covered by proofs::aging.
    for (args, says) in [
        (
            vec![
                "gl",
                "aging",
                "--as-of",
                "2026-04-01",
                "--basis",
                "due-date",
                "--reconcile",
                "--json",
            ],
            "due-date aging reconciliation requires one explicit posting account",
        ),
        (
            vec![
                "gl",
                "aging",
                "--as-of",
                "2026-04-01",
                "--basis",
                "weekly",
                "--json",
            ],
            "unknown aging basis",
        ),
        (
            vec![
                "gl",
                "detail",
                "--account",
                "1000",
                "--from",
                "2026-03-01",
                "--to",
                "2026-03-31",
                "--basis",
                "due-date",
                "--json",
            ],
            "--basis is not a flag of `fa gl detail`; it belongs to gl aging",
        ),
    ] {
        let (code, out, err) = run(&args);
        assert_eq!(code, 2, "{args:?}\n{out}\n{err}");
        assert!(
            err.contains(says) || out.contains(says),
            "{args:?}\n{out}\n{err}"
        );
    }
    // The effective-date basis is unchanged and stays the default.
    let (code, out, _) = run(&["gl", "aging", "--as-of", "2026-04-01", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("aging"), "{out}");
    Ok(())
}

/// Every robot line carries the plan Appendix D envelope: `v`; `book` and
/// `coordinate` (branch, the recorded sequence the line describes, its
/// effective selector) on a line about a book, null on a bookless one; the
/// certificate (null for ordinary, uncertified output); warnings; and the registry's next
/// actions. A write's coordinate is the head that write produced; a read's
/// is the coordinate it selected.
#[test]
fn every_robot_line_carries_the_appendix_d_envelope() -> std::io::Result<()> {
    // Bookless lines say null.
    let (code, out, _) = fa(None, &["--version", "--json"]);
    assert_eq!(code, 0, "{out}");
    let version = robot_line(&out);
    assert_eq!(version.get("v"), Some(&Json::Int(1)), "{out}");
    for key in ["book", "coordinate", "certificate"] {
        assert_eq!(version.get(key), Some(&Json::Null), "{key}: {out}");
    }
    assert_eq!(arr(&version, "warnings").len(), 0, "{out}");

    let dir = tmp("envelope")?;
    let book = dir.join("book");
    let (code, out, _) = fa(
        Some(&book),
        &["book", "create", "--name", "Envelope Co", "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let created = robot_line(&out);
    let book_id = text(&doc(&out), "book_id").to_string();
    assert_eq!(text(&created, "book"), book_id, "{out}");
    let at_create = created.get("coordinate").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&at_create, "branch"), "trunk", "{out}");
    assert_eq!(text(&at_create, "effective"), "all", "{out}");
    let created_at = int(&at_create, "known_at").unwrap_or(-1);
    assert!(created_at > 0, "the head the create produced: {out}");
    // next_actions come from verbs.toml, command and why, without --book.
    let next = arr(&created, "next_actions");
    assert_eq!(
        next.first()
            .map(|n| (text(n, "command"), !text(n, "why").is_empty())),
        Some(("fa chart import <chart.json> --json", true)),
        "{out}"
    );

    // A write's coordinate moves to the head it produced.
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    let (code, out, _) = fa(Some(&book), &["chart", "import", &chart, "--json"]);
    assert_eq!(code, 0, "{out}");
    let installed = robot_line(&out);
    let installed_at = int(
        &installed.get("coordinate").cloned().unwrap_or(Json::Null),
        "known_at",
    )
    .unwrap_or(-1);
    assert!(installed_at > created_at, "{out}");
    assert_eq!(text(&installed, "book"), book_id);
    let (code, _, _) = fa(
        Some(&book),
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    assert_eq!(code, 0);
    let (code, out, _) = fa(Some(&book), &["period", "open", "FY2026-P03", "--json"]);
    assert_eq!(code, 0, "{out}");
    let opened = robot_line(&out);
    assert_eq!(
        text(
            &opened.get("coordinate").cloned().unwrap_or(Json::Null),
            "effective"
        ),
        "period:FY2026-P03",
        "{out}"
    );

    // A read names what it selected: the period and the recorded sequence.
    // Select the head the March open produced, then move the head on (open
    // April), so the selected sequence is strictly earlier than the head.
    let opened_at = int(
        &opened.get("coordinate").cloned().unwrap_or(Json::Null),
        "known_at",
    )
    .unwrap_or(-1);
    assert!(opened_at > installed_at, "{out}");
    let (code, out, _) = fa(Some(&book), &["period", "open", "FY2026-P04", "--json"]);
    assert_eq!(code, 0, "{out}");
    let head = int(
        &robot_line(&out)
            .get("coordinate")
            .cloned()
            .unwrap_or(Json::Null),
        "known_at",
    )
    .unwrap_or(-1);
    assert!(head > opened_at, "{out}");
    let at = opened_at.to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &at,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let read = robot_line(&out);
    let coordinate = read.get("coordinate").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&coordinate, "effective"), "period:FY2026-P03", "{out}");
    assert_eq!(int(&coordinate, "known_at"), Some(opened_at), "{out}");
    assert_eq!(int(&doc(&out), "known_at"), Some(opened_at), "{out}");

    // An error about this book carries the book; one before any book is
    // opened does not.
    let (code, out, _) = fa(Some(&book), &["tb", "--period", "FY2099-P01", "--json"]);
    assert_ne!(code, 0, "{out}");
    let refused = robot_line(&out);
    assert_eq!(text(&refused, "event"), "error", "{out}");
    assert_eq!(text(&refused, "book"), book_id, "{out}");
    let (code, out, _) = fa(None, &["nosuchverb", "--json"]);
    assert_eq!(code, 2, "{out}");
    assert_eq!(robot_line(&out).get("book"), Some(&Json::Null), "{out}");
    Ok(())
}

/// The plan's dangerous operations, each with the command line that does it
/// (verb, subcommand, condition as verbs.toml spells them).
const DANGEROUS: &[(&str, Option<&str>, &str)] = &[
    ("period", Some("close"), "always"),
    ("period", Some("lock"), "always"),
    ("period", Some("reopen"), "always"),
    ("close", Some("year-end"), "always"),
    // A close task publishes its draft promotion or period transition, one at a
    // time or resumably over the whole graph (fa-4o0).
    ("close", Some("step"), "always"),
    ("close", Some("run"), "always"),
    ("bank", Some("reconcile"), "always"),
    ("bank", Some("unmatch"), "always"),
    // A period-end revaluation commits a reviewed adjustment (fa-3ock).
    ("fx", Some("revalue"), "always"),
    ("post", None, "grant:post_closed"),
    ("reverse", None, "grant:post_closed"),
    ("reclass", None, "grant:post_closed"),
    ("replace", None, "grant:post_closed"),
    // Every verb that posts to trunk is dangerous under a post_closed grant.
    ("accrue", None, "grant:post_closed"),
    ("defer", None, "grant:post_closed"),
    ("batch", None, "grant:post_closed"),
    ("post-reserve", None, "grant:post_closed"),
    ("void-reserve", None, "grant:post_closed"),
    ("invoice", None, "grant:post_closed"),
    ("bill", None, "grant:post_closed"),
    ("receipt", None, "grant:post_closed"),
    ("payment", None, "grant:post_closed"),
    ("reserve", None, "grant:post_closed"),
    ("resolve", None, "grant:post_closed"),
    ("allocate", None, "grant:post_closed"),
    ("settle", None, "grant:post_closed"),
    ("resolve", None, "disposition:voids"),
    ("registers", Some("materialize"), "existing-cells"),
    // Recovery rewrites projection rows at HEAD; its dry run writes nothing.
    ("recover", Some("projections"), "always"),
    ("recover", Some("outcomes"), "always"),
    ("capability", Some("revoke"), "always"),
    ("draft", Some("promote"), "always"),
    ("cash-policy", Some("activate"), "always"),
    // It moves the book's clock on one person's word (fa-r8zg.56).
    ("schedule", Some("confirm-clock"), "always"),
];

/// Every operation the plan calls dangerous has a `[[dangerous]]` row
/// (verbs.toml); the planted negative removes the lock row and the table
/// test names exactly that operation as ungated.
#[test]
fn the_dangerous_operation_table_names_every_dangerous_operation() {
    let reg = registry().expect("verbs.toml");
    assert_eq!(reg.ungated(DANGEROUS), Vec::new());
    assert_eq!(reg.dangerous.len(), DANGEROUS.len(), "no stray rows");
    let lock = "[[dangerous]]\nverb = \"period\"\nsubcommand = \"lock\"\n";
    let start = fa_cli::verbs::SOURCE.find(lock);
    assert!(start.is_some(), "the lock row is in verbs.toml");
    let start = start.unwrap_or_default();
    let end = fa_cli::verbs::SOURCE[start..]
        .find("\n\n")
        .map_or(fa_cli::verbs::SOURCE.len(), |n| start + n + 2);
    let mut planted = fa_cli::verbs::SOURCE.to_string();
    planted.replace_range(start..end, "");
    let without_lock = fa_cli::verbs::Registry::parse(&planted);
    assert!(without_lock.is_ok(), "{without_lock:?}");
    assert_eq!(
        without_lock
            .map(|r| r.ungated(DANGEROUS))
            .unwrap_or_default(),
        vec![("period", Some("lock"), "always")]
    );
}

/// A dangerous operation without --yes is refused with FA-REF-007 (exit 7,
/// class safety) naming its safe alternative, and nothing is written; with
/// --yes it proceeds to its own law (which may still refuse it, never with
/// 007). `fa capabilities --json` lists the operations; --yes on a command
/// that needs no confirmation is a warning, never a silent no-op.
#[test]
fn dangerous_operations_need_yes_and_name_the_safe_alternative() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("dangerous")?;
    let fa_b = |args: &[&str]| fa(Some(&book), args);
    let unconfirmed = |args: &[&str], safe: &str| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 7, "args={args:?}\n{out}\n{err}");
        let data = doc(&out);
        assert_eq!(text(&data, "class"), "safety", "{out}");
        assert_eq!(text(&data, "refusal_id"), "FA-REF-007", "{out}");
        assert!(text(&data, "fix").contains(safe), "{args:?}: {out}");
        assert!(
            text(&data, "message").contains("nothing was written"),
            "{out}"
        );
    };
    let confirmed = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert!(
            !out.contains("\"refusal_id\":\"FA-REF-007\""),
            "args={args:?}: --yes confirms\n{out}\n{err}"
        );
        (code, out)
    };
    let state = |period: &str| -> String {
        let (code, out, _) = fa(Some(&book), &["period", "list", "--json"]);
        assert_eq!(code, 0, "{out}");
        let row = out
            .split('{')
            .find(|r| field(r, "code") == Some(period))
            .unwrap_or_default()
            .to_string();
        field(&row, "state").unwrap_or_default().to_string()
    };

    // One posting, its registers materialized once (not dangerous).
    let entry = write(
        &dir,
        "rent.json",
        r#"{"effective_date":"2026-03-05","description":"March rent","idempotency_key":"rent-1","legs":[{"side":"debit","account":"6000","amount":"50.00 USD"},{"side":"credit","account":"1000","amount":"50.00 USD"}]}"#,
    );
    let (code, out, _) = fa_b(&["post", "--intent", &entry, "--evidence", &ev, "--json"]);
    assert_eq!(code, 0, "{out}");
    let (code, out, _) = fa_b(&[
        "registers",
        "materialize",
        "--period",
        "FY2026-P03",
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    // Rematerializing over those cells is dangerous.
    unconfirmed(
        &[
            "registers",
            "materialize",
            "--period",
            "FY2026-P03",
            "--json",
        ],
        "fa verify registers",
    );
    let (code, out) = confirmed(&[
        "registers",
        "materialize",
        "--period",
        "FY2026-P03",
        "--yes",
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");

    // Voiding a hold.
    let hold = write(
        &dir,
        "hold.json",
        r#"{"effective_date":"2026-03-10","description":"PO hold","idempotency_key":"hold-1","legs":[{"side":"debit","account":"6000","amount":"20.00 USD"},{"side":"credit","account":"1000","amount":"20.00 USD"}]}"#,
    );
    let (code, out, _) = fa_b(&["reserve", "--intent", &hold, "--evidence", &ev, "--json"]);
    assert_eq!(code, 0, "{out}");
    let hold_vid = field(&out, "vid").unwrap_or_default().to_string();
    let void = write(
        &dir,
        "void.json",
        &format!(
            r#"{{"resolves":"{hold_vid}","disposition":"voids","effective_date":"2026-03-11","idempotency_key":"void-1"}}"#
        ),
    );
    unconfirmed(
        &["resolve", "--intent", &void, "--json"],
        "disposition `posts`",
    );
    let tb = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    assert!(
        tb.contains("\"debits_pending\":\"20.00 USD\""),
        "still held: {tb}"
    );
    let (code, out) = confirmed(&["resolve", "--intent", &void, "--yes", "--json"]);
    assert_eq!(code, 0, "{out}");

    // Closing: refused, still SoftClosed; then closed with --yes.
    let (code, out, _) = fa_b(&["period", "soft-close", "FY2026-P03", "--json"]);
    assert_eq!(code, 0, "{out}");
    unconfirmed(
        &["period", "close", "FY2026-P03", "--json"],
        "fa period soft-close",
    );
    assert_eq!(state("FY2026-P03"), "SoftClosed");
    let (code, out) = confirmed(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(state("FY2026-P03"), "Closed");

    // Posting into the closed period under post_closed.
    let late = write(
        &dir,
        "late.json",
        r#"{"effective_date":"2026-03-20","description":"late","idempotency_key":"late-1","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    unconfirmed(
        &[
            "post",
            "--intent",
            &late,
            "--evidence",
            &ev,
            "--grant",
            "post_closed",
            "--json",
        ],
        "keep its true effective date",
    );
    confirmed(&[
        "post",
        "--intent",
        &late,
        "--evidence",
        &ev,
        "--grant",
        "post_closed",
        "--yes",
        "--json",
    ]);

    // Locking and reopening: refused unconfirmed, the state unchanged; with
    // --yes each reaches its own law.
    unconfirmed(
        &["period", "lock", "FY2026-P03", "--json"],
        "leave the period Closed",
    );
    unconfirmed(
        &["period", "reopen", "FY2026-P03", "--to", "open", "--json"],
        "never re-date an entry",
    );
    // A draft's promotion posts every planned intent to trunk (fa-s7x).
    unconfirmed(
        &[
            "draft",
            "promote",
            "close-03",
            "--as",
            "controller",
            "--json",
        ],
        "fa draft show",
    );
    // Activation is confirmed before its saved-plan validation.
    unconfirmed(
        &["cash-policy", "activate", "--json"],
        "two independent Human approvals",
    );
    let (code, out) = confirmed(&["cash-policy", "activate", "--yes", "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(text(&doc(&out), "message").contains("--plan"), "{out}");
    // A safe alternative never suggests changing an entry's true effective
    // date to escape the period law (AGENTS.md; CobaltGull 3384).
    for d in &registry().expect("verbs.toml").dangerous {
        let safe = d.safe.to_lowercase();
        assert!(
            !safe.contains("date the entry in") && !safe.contains("dated in an open period"),
            "{} {:?}: {}",
            d.verb,
            d.subcommand,
            d.safe
        );
    }
    assert_eq!(state("FY2026-P03"), "Closed");
    confirmed(&[
        "period",
        "reopen",
        "FY2026-P03",
        "--reason",
        "LateTransactions",
        "--to",
        "open",
        "--yes",
        "--json",
    ]);
    confirmed(&[
        "period",
        "lock",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);

    // Human mode names the safe alternative on stderr.
    let (code, _, err) = fa_b(&["period", "close", "FY2026-P04"]);
    assert_eq!(code, 7, "{err}");
    assert!(
        err.contains("FA-REF-007") && err.contains("fa period soft-close"),
        "{err}"
    );

    // capabilities lists them; --yes on a command that needs none warns.
    let (code, out, _) = fa(None, &["capabilities", "--json"]);
    assert_eq!(code, 0, "{out}");
    let listed: Vec<(String, String)> = arr(&doc(&out), "dangerous")
        .iter()
        .map(|d| {
            (
                text(d, "verb").to_string(),
                text(d, "condition").to_string(),
            )
        })
        .collect();
    assert_eq!(listed.len(), DANGEROUS.len(), "{out}");
    for (verb, _, condition) in DANGEROUS {
        assert!(
            listed.iter().any(|(v, c)| v == verb && c == condition),
            "{verb} {condition}: {out}"
        );
    }
    let (code, out, _) = fa_b(&["tb", "--period", "FY2026-P03", "--yes", "--json"]);
    assert_eq!(code, 0, "{out}");
    let warnings = arr(&robot_line(&out), "warnings")
        .iter()
        .filter_map(Json::as_str)
        .map(str::to_string)
        .collect::<Vec<_>>();
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("--yes confirms nothing") && w.contains("fa tb")),
        "{out}"
    );
    let (code, _, err) = fa_b(&["tb", "--period", "FY2026-P03", "--yes"]);
    assert_eq!(code, 0);
    assert!(err.contains("warning: --yes confirms nothing"), "{err}");
    Ok(())
}

/// Styling and determinism (plan Appendix D): with NO_COLOR, CI or TERM=dumb
/// (and always off a terminal) human output carries no escape bytes, and
/// SOURCE_DATE_EPOCH changes no byte of robot or human output (no data path
/// reads a clock).
#[test]
fn no_styling_off_a_terminal_and_no_clock_in_any_output() -> std::io::Result<()> {
    let (book, _, _) = envelope_book("style")?;
    for env in [
        vec![("NO_COLOR", "1")],
        vec![("CI", "true")],
        vec![("TERM", "dumb")],
        vec![],
    ] {
        let (code, out, err) = fa_env(Some(&book), &["tb", "--period", "FY2026-P03"], &env);
        assert_eq!(code, 0, "{env:?}: {err}");
        assert!(out.contains("posted debits"), "{out}");
        assert!(
            !out.contains('\u{1b}') && !err.contains('\u{1b}'),
            "{env:?}: {out}"
        );
    }
    let (code, styled_off, _) = fa_env(
        Some(&book),
        &["tb", "--period", "FY2026-P03", "--no-color"],
        &[],
    );
    assert_eq!(code, 0, "{styled_off}");
    assert!(!styled_off.contains('\u{1b}'), "{styled_off}");
    for args in [
        vec!["tb", "--period", "FY2026-P03", "--json"],
        vec!["tb", "--period", "FY2026-P03"],
        vec!["period", "list", "--json"],
        vec!["capabilities", "--json"],
    ] {
        let (_, early, _) = fa_env(Some(&book), &args, &[("SOURCE_DATE_EPOCH", "0")]);
        let (_, late, _) = fa_env(Some(&book), &args, &[("SOURCE_DATE_EPOCH", "1900000000")]);
        let (_, unset, _) = fa(Some(&book), &args);
        assert_eq!(early, late, "{args:?}");
        assert_eq!(early, unset, "{args:?}");
    }
    Ok(())
}

/// Correction spans the registry's distance (1): one edit gets a "did you
/// mean", two edits get the plain help pointer; a guess is never run.
#[test]
fn corrections_span_exactly_one_edit() {
    let (code, out, _) = fa(None, &["psot", "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(
        text(&doc(&out), "fix").contains("did you mean `fa post`"),
        "{out}"
    );
    let (code, out, _) = fa(None, &["post", "--jsno"]);
    assert_eq!(code, 2, "{out}");
    let (code, out, _) = fa(None, &["pzzt", "--json"]);
    assert_eq!(code, 2, "{out}");
    let fix = text(&doc(&out), "fix").to_string();
    assert!(
        !fix.contains("did you mean"),
        "two edits are not corrected: {out}"
    );
    assert!(fix.contains("fa --help"), "{out}");
}

/// fa-40l: a host that is not the `fa` binary (fa-mcp, an embedding) names
/// the book and its keys file relative to its own working directory, which
/// it hands over as `Files::cwd`; this process's directory is another. Every
/// spelling opens the same book and reads byte-identically to the absolute
/// one, through the public `fa_with`, with this process's cwd and
/// environment untouched.
#[test]
fn a_hosts_relative_book_and_keys_resolve_against_its_files_cwd() -> std::io::Result<()> {
    let client = tmp("host-cwd")?;
    let nested = client.join("nested");
    std::fs::create_dir(&nested)?;
    std::fs::create_dir(client.join("keys"))?;
    let book = client.join("acme");
    let keys = client.join("keys").join("acme.keys");
    let (b, k) = (book.display().to_string(), keys.display().to_string());
    let host = |cwd: Option<&Path>, args: &[&str]| -> (u8, String, String) {
        let argv: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        let files = fa_cli::cli::Files {
            cwd: cwd.map(Path::to_path_buf),
            stdin: fa_cli::cli::Stdin::Missing,
        };
        let (code, out) = fa_cli::entry::fa_with(&argv, files, true);
        (code, out.stdout, out.stderr)
    };
    let (code, out, err) = host(
        None,
        &[
            "book", "create", "--book", &b, "--keys", &k, "--name", "Host Co", "--json",
        ],
    );
    assert_eq!(code, 0, "{out}{err}");
    // The keys live outside the book, so every read below resolves `--keys` too.
    assert!(keys.is_file() && !book.join("book.keys").exists());
    let absolute = host(
        None,
        &["book", "info", "--book", &b, "--keys", &k, "--json"],
    );
    assert_eq!(absolute.0, 0, "{absolute:?}");
    assert_eq!(
        text(&robot_line(&absolute.1), "event"),
        "book",
        "{absolute:?}"
    );
    for (cwd, book_arg, keys_arg) in [
        (client.as_path(), "acme", "keys/acme.keys"),
        (client.as_path(), "./acme", "./keys/acme.keys"),
        (nested.as_path(), "../acme", "../keys/acme.keys"),
        (nested.as_path(), b.as_str(), k.as_str()),
    ] {
        let aliased = host(
            Some(cwd),
            &[
                "book", "info", "--book", book_arg, "--keys", keys_arg, "--json",
            ],
        );
        assert_eq!(
            aliased, absolute,
            "cwd={cwd:?} book={book_arg} keys={keys_arg}"
        );
    }
    // Without the host's cwd the same relative spelling names a path in this
    // process's directory, where no such book or keys file exists.
    let (code, out, _) = host(
        None,
        &[
            "book",
            "info",
            "--book",
            "acme",
            "--keys",
            "keys/acme.keys",
            "--json",
        ],
    );
    assert!(matches!(code, 4 | 5), "exit {code}: {out}");
    Ok(())
}

#[test]
fn instant_selected_cli_reports_retain_tick_evidence_and_replay() -> std::io::Result<()> {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa::book::{Book, BookKeys, Entropy};
    use fa_journal::{Capability, Ticked};
    use fgdb_types::{CommitSeq, VId};

    // Independent epoch constants, not values produced by the parser under
    // test: 2026-03-15 at 12:00:00Z, 12:00:05Z and 12:00:10Z.
    const LOWER_NS: u64 = 1_773_576_000_000_000_000;
    const REQUESTED_NS: u64 = 1_773_576_005_000_000_000;
    const UPPER_NS: u64 = 1_773_576_010_000_000_000;
    const INSTANT: &str = "2026-03-15T12:00:05Z";
    const CANONICAL_INSTANT: &str = "2026-03-15T12:00:05.000000000Z";
    const OFFSET_INSTANT: &str = "2026-03-15T08:00:05-04:00";
    const PERIOD: &str = "FY2026-P03";

    let dir = tmp("instant-reports")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "{err}");
        out
    };
    ok(&["book", "create", "--name", "Time Evidence Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", PERIOD, "--json"]);
    ok(&[
        "dimension",
        "add",
        "cost_center",
        "TIME",
        "--name",
        "Time evidence",
        "--json",
    ]);
    let evidence = source_doc(&dir, &book);

    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let open = || Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
    let head = || book_head(&open());
    let before_evidence = head();
    for args in [
        vec!["tb", "--period", PERIOD, "--as-known-at", INSTANT, "--json"],
        vec![
            "open-items",
            "--account",
            "1000",
            "--as-known-at",
            INSTANT,
            "--json",
        ],
        vec![
            "explain",
            "balance",
            "1000",
            "--period",
            PERIOD,
            "--as-known-at",
            INSTANT,
            "--json",
        ],
    ] {
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, 3, "args={args:?}\n{out}\n{err}");
        assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-151", "{out}");
        assert_eq!(out.lines().count(), 1);
    }
    assert_eq!(
        head(),
        before_evidence,
        "missing time evidence never writes"
    );

    // This witness-authorized host records the instants the test needs. The
    // CLI cannot: `fa sweep now` records only what the clock reads.
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let witness = Capability::embedded(VId(7), &["witness"]).unwrap();
    let tick = |observed_utc_ns| -> Ticked {
        let mut handle = open();
        runtime
            .block_on(handle.record_tick(&root, observed_utc_ns, true, &witness))
            .unwrap()
            .unwrap()
    };
    let lower = tick(LOWER_NS);
    let first_file = write(
        &dir,
        "first.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"first","legs":[{"side":"debit","account":"6000","amount":"100.00 USD","dimensions":{"cost_center":"TIME"}},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
    );
    let first = doc(&ok(&[
        "post",
        "--intent",
        &first_file,
        "--evidence",
        &evidence,
        "--json",
    ]));
    let first_seq = int(&first, "recorded_at").unwrap();
    let first_vid = text(&first, "vid").to_string();
    assert!(first_seq > i128::from(lower.recorded_at.0));

    let check_coordinate =
        |line: &str, frontier: CommitSeq, upper: Option<&Ticked>, expected_seq: CommitSeq| {
            let envelope = json::parse(line).unwrap();
            let coordinate = envelope.get("coordinate").unwrap();
            assert_eq!(
                int(coordinate, "known_at"),
                Some(i128::from(expected_seq.0)),
                "{line}"
            );
            let time = coordinate.get("time_evidence").unwrap();
            assert_eq!(text(time, "requested_instant"), CANONICAL_INSTANT, "{line}");
            assert_eq!(
                int(time, "requested_utc_ns"),
                Some(i128::from(REQUESTED_NS))
            );
            assert_eq!(int(time, "frontier"), Some(i128::from(frontier.0)));
            assert_eq!(int(time, "resolved_seq"), Some(i128::from(expected_seq.0)));
            assert_eq!(text(time, "precision"), "tick_bucket", "{line}");
            assert_eq!(
                text(time, "source_grade"),
                "corroborated_daemon_clock",
                "{line}"
            );
            let observation = time.get("lower").unwrap();
            assert_eq!(
                text(observation, "entry"),
                format!("{:032x}", lower.entry_ref.vid.0)
            );
            assert_eq!(
                int(observation, "recorded_at"),
                Some(i128::from(lower.recorded_at.0))
            );
            assert_eq!(
                int(observation, "observed_utc_ns"),
                Some(i128::from(LOWER_NS))
            );
            assert_eq!(int(observation, "source"), Some(0));
            assert_eq!(observation.get("monotonic_ok"), Some(&Json::Bool(true)));
            match upper {
                Some(tick) => {
                    let observation = time.get("upper").unwrap();
                    assert_eq!(
                        text(observation, "entry"),
                        format!("{:032x}", tick.entry_ref.vid.0)
                    );
                    assert_eq!(
                        int(observation, "recorded_at"),
                        Some(i128::from(tick.recorded_at.0))
                    );
                    assert_eq!(
                        int(observation, "observed_utc_ns"),
                        Some(i128::from(UPPER_NS))
                    );
                    assert_eq!(observation.get("monotonic_ok"), Some(&Json::Bool(true)));
                }
                None => assert_eq!(time.get("upper"), Some(&Json::Null), "{line}"),
            }
        };

    let open_frontier = head();
    let uncertified = report(
        &book,
        &["tb", "--period", PERIOD, "--as-known-at", INSTANT, "--json"],
    );
    assert_cash_credits(&uncertified, "100.00 USD");
    check_coordinate(uncertified.trim_end(), open_frontier, None, open_frontier);
    assert_eq!(
        head(),
        open_frontier,
        "uncertified instant reads never publish"
    );
    let path = dir.join("open-bucket.cert").display().to_string();
    let certified = ok(&[
        "tb",
        "--period",
        PERIOD,
        "--as-known-at",
        INSTANT,
        "--certificate-out",
        &path,
        "--json",
    ]);
    let lines: Vec<&str> = certified.lines().collect();
    assert_eq!(lines.len(), 2, "trial balance plus retained certificate");
    assert_eq!(field(lines[0], "event"), Some("trial_balance"));
    assert_cash_credits(lines[0], "100.00 USD");
    check_coordinate(lines[0], open_frontier, None, open_frontier);
    check_coordinate(lines[1], open_frontier, None, open_frontier);
    let retained_line = format!("{}\n", lines[0]);
    let bytes = std::fs::read(&path)?;
    assert!(bytes.starts_with(fa::certificate::INSTANT_CERTIFICATE_FORMAT));
    let retained = fa::ReportCertificate::decode(&bytes).unwrap();
    let stored = doc(lines[1]);
    let oid = text(&stored, "oid");
    let stored_at = CommitSeq(u64::try_from(int(&stored, "recorded_at").unwrap()).unwrap());
    assert_eq!(
        stored_at.0,
        open_frontier.0 + 1,
        "only certificate metadata is published"
    );
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    assert_eq!(
        open()
            .read_certificate(&read_cap, &retained.digest)
            .unwrap()
            .unwrap(),
        retained
    );
    let bound_time = retained.time_selection.as_ref().unwrap();
    assert_eq!(bound_time.resolution.frontier, open_frontier.0);
    assert_eq!(bound_time.resolution.requested_utc_ns, REQUESTED_NS);
    assert!(bound_time.resolution.upper.is_none());
    assert_eq!(
        head(),
        stored_at,
        "retention adds the certificate, not a new clock tick"
    );

    let upper = tick(UPPER_NS);
    let closed_seq = CommitSeq(upper.recorded_at.0.checked_sub(1).unwrap());
    assert_eq!(
        closed_seq, stored_at,
        "the next tick closes the bucket after certificate metadata and before its own commit"
    );
    let later_file = write(
        &dir,
        "later.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"later","legs":[{"side":"debit","account":"6000","amount":"25.00 USD"},{"side":"credit","account":"1000","amount":"25.00 USD"}]}"#,
    );
    ok(&[
        "post",
        "--intent",
        &later_file,
        "--evidence",
        &evidence,
        "--json",
    ]);
    tick(1_773_576_020_000_000_000);
    let current_frontier = head();

    let selected = report(
        &book,
        &["tb", "--period", PERIOD, "--as-known-at", INSTANT, "--json"],
    );
    assert_cash_credits(&selected, "100.00 USD");
    check_coordinate(
        selected.trim_end(),
        current_frontier,
        Some(&upper),
        closed_seq,
    );
    let summary = ok(&[
        "tb",
        "--summary",
        "--period",
        PERIOD,
        "--as-known-at",
        INSTANT,
        "--json",
    ]);
    assert_eq!(field(&summary, "event"), Some("summary_trial_balance"));
    check_coordinate(
        summary.trim_end(),
        current_frontier,
        Some(&upper),
        closed_seq,
    );
    for (flags, event_name) in [
        (
            vec!["tb", "--period", PERIOD, "--dimension", "cost_center=TIME"],
            "trial_balance",
        ),
        (
            vec![
                "tb",
                "--period",
                PERIOD,
                "--dimension",
                "cost_center=TIME",
                "--functional",
            ],
            "functional_dimension_trial_balance",
        ),
        (
            vec![
                "verify",
                "registers",
                "--functional",
                "--fiscal-year",
                "2026",
            ],
            "functional_registers_verified",
        ),
        (
            vec!["chart", "lot-policy", "show", "--account", "1000"],
            "lot_policy",
        ),
    ] {
        let mut argv = flags;
        argv.extend(["--as-known-at", INSTANT, "--json"]);
        let report = ok(&argv);
        assert_eq!(field(&report, "event"), Some(event_name), "{report}");
        check_coordinate(
            report.trim_end(),
            current_frontier,
            Some(&upper),
            closed_seq,
        );
    }
    // `fa diff --to <instant>` resolves through the same retained ticks:
    // its envelope keeps that evidence and names its selection, never "all".
    let lower_seq = lower.recorded_at.0.to_string();
    for (selection, effective) in [
        (["--period", PERIOD], format!("period:{PERIOD}")),
        (["--as-of", "2026-03-31"], "as-of:2026-03-31".to_string()),
    ] {
        let mut argv = vec!["diff", "--from", lower_seq.as_str(), "--to", INSTANT];
        argv.extend(selection);
        argv.push("--json");
        let diffed = ok(&argv);
        assert_eq!(field(&diffed, "event"), Some("ledger_diff"), "{diffed}");
        check_coordinate(
            diffed.trim_end(),
            current_frontier,
            Some(&upper),
            closed_seq,
        );
        let envelope = json::parse(diffed.trim_end()).unwrap();
        let coordinate = envelope.get("coordinate").unwrap();
        assert_eq!(text(coordinate, "effective"), effective, "{diffed}");
        assert_eq!(int(&doc(&diffed), "to"), Some(i128::from(closed_seq.0)));
    }
    let equivalent = report(
        &book,
        &[
            "tb",
            "--period",
            PERIOD,
            "--as-known-at",
            OFFSET_INSTANT,
            "--json",
        ],
    );
    assert_eq!(
        selected, equivalent,
        "equivalent offsets canonicalize identically"
    );

    let items_out = ok(&[
        "open-items",
        "--account",
        "1000",
        "--as-known-at",
        INSTANT,
        "--json",
    ]);
    check_coordinate(
        items_out.trim_end(),
        current_frontier,
        Some(&upper),
        closed_seq,
    );
    let items = doc(&items_out);
    assert_eq!(int(&items, "count"), Some(1));
    let item = &arr(&items, "items")[0];
    assert_eq!(text(item, "entry"), first_vid);
    assert_eq!(text(item, "open"), "100.00 USD");

    let explained = ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        PERIOD,
        "--as-known-at",
        INSTANT,
        "--json",
    ]);
    check_coordinate(
        explained.trim_end(),
        current_frontier,
        Some(&upper),
        closed_seq,
    );
    let explanation = doc(&explained);
    assert_eq!(arr(&explanation, "contributions").len(), 1);
    assert_eq!(
        text(&arr(&explanation, "contributions")[0], "entry"),
        first_vid
    );
    assert_eq!(
        text(&arr(&explanation, "cells")[0], "credits"),
        "100.00 USD"
    );

    let replay = ok(&["replay", &path, "--json"]);
    assert_eq!(
        replay, retained_line,
        "replay retains the original frontier and open bracket after later ticks"
    );
    check_coordinate(replay.trim_end(), open_frontier, None, open_frontier);
    assert_eq!(ok(&["replay", oid, "--json"]), retained_line);
    assert_eq!(
        ok(&["replay", &format!("C:{oid}"), "--json"]),
        retained_line
    );
    assert_cash_credits(
        &report(&book, &["tb", "--period", PERIOD, "--json"]),
        "125.00 USD",
    );
    assert_eq!(
        head(),
        current_frontier,
        "instant resolution, reports and replay leave the journal frontier unchanged"
    );

    // Generic certificates retain the same resolved bucket. Each independent
    // certification observes its own frontier and publishes only its metadata.
    let mut generic = Vec::new();
    for (name, command, event) in [
        (
            "explanation",
            vec!["explain", "balance", "1000", "--period", PERIOD],
            "balance_explained",
        ),
        (
            "open-items",
            vec!["open-items", "--account", "1000"],
            "open_items",
        ),
    ] {
        let observed = head();
        let path = dir
            .join(format!("instant-{name}.cert"))
            .display()
            .to_string();
        let mut args = command;
        args.extend([
            "--as-known-at",
            INSTANT,
            "--certificate-out",
            path.as_str(),
            "--json",
        ]);
        let certified = ok(&args);
        let lines: Vec<&str> = certified.lines().collect();
        assert_eq!(lines.len(), 2, "{certified}");
        assert_eq!(field(lines[0], "event"), Some(event));
        assert_eq!(field(lines[1], "event"), Some("report_certificate"));
        check_coordinate(lines[0], observed, Some(&upper), closed_seq);
        check_coordinate(lines[1], observed, Some(&upper), closed_seq);
        let data = doc(lines[0]);
        if event == "balance_explained" {
            assert_eq!(arr(&data, "contributions").len(), 1);
            assert_eq!(text(&arr(&data, "cells")[0], "credits"), "100.00 USD");
        } else {
            assert_eq!(int(&data, "count"), Some(1));
            assert_eq!(text(&arr(&data, "items")[0], "entry"), first_vid);
            assert_eq!(text(&arr(&data, "items")[0], "open"), "100.00 USD");
        }
        let stored = doc(lines[1]);
        assert_eq!(
            int(&stored, "recorded_at"),
            Some(i128::from(observed.0 + 1))
        );
        assert_eq!(
            head().0,
            observed.0 + 1,
            "retention cannot record a new tick"
        );
        let bytes = std::fs::read(&path)?;
        assert!(bytes.starts_with(b"fa:report-certificate:v3"));
        let certificate = fa::ReportCertificate::decode(&bytes).unwrap();
        let time = certificate.time_selection.as_ref().unwrap();
        assert_eq!(time.resolution.frontier, observed.0);
        assert_eq!(time.resolution.resolved_seq, closed_seq.0);
        let original = format!("{}\n", lines[0]);
        assert_eq!(ok(&["replay", &path, "--json"]), original);
        generic.push((text(&stored, "oid").to_string(), original, observed));
    }
    let retained_frontier = head();
    for (oid, original, observed) in generic {
        let replayed = ok(&["replay", &oid, "--json"]);
        assert_eq!(replayed, original);
        check_coordinate(replayed.trim_end(), observed, Some(&upper), closed_seq);
    }
    assert_eq!(head(), retained_frontier, "generic replay never publishes");
    Ok(())
}

#[test]
fn projection_verification_reports_drift_deterministically_without_writes() -> std::io::Result<()> {
    projection_verification_case("side")
}

#[test]
fn projection_verification_refuses_a_changed_amount_without_writes() -> std::io::Result<()> {
    projection_verification_case("amount")
}

#[test]
fn projection_verification_refuses_a_missing_has_leg_without_writes() -> std::io::Result<()> {
    projection_verification_case("missing-has-leg")
}

fn projection_verification_case(plant: &str) -> std::io::Result<()> {
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::types::Budget;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::BookSpec;
    use fa_model::Id128;
    use fa_model::symbols::{label, property, relation};
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::CanonicalScalar;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let dir = tmp(&format!("verify-projections-{plant}"))?;
    let book = dir.join("book");
    let keys = BookKeys::for_development(91);
    let handle = Book::create_dir(
        &book,
        keys.clone(),
        BookSpec {
            book_id: Id128([91; 16]),
            name: "Projection verification".into(),
            base_unit: fa_money::UnitRegistry::embedded()
                .unwrap()
                .lookup("USD")
                .unwrap(),
            calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(91),
    )
    .unwrap();
    keys.save(&book.join("book.keys")).unwrap();
    drop(handle);
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "{err}");
        out
    };
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let intent = write(
        &dir,
        "entry.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"projection-entry","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    ok(&[
        "post",
        "--intent",
        &intent,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let handle = Book::open_dir(&book, keys.clone(), Entropy::deterministic(91)).unwrap();
    let prefix = book_head(&handle);
    drop(handle);

    let verify = ["verify", "projections", "--json"];
    let green = ok(&verify);
    assert_eq!(green.lines().count(), 1, "{green}");
    assert_eq!(field(&green, "event"), Some("projections_verified"));
    let data = doc(&green);
    assert_eq!(int(&data, "known_at"), Some(i128::from(prefix.0)));
    assert!(int(&data, "entries_checked").unwrap() >= 1);
    assert_eq!(int(&data, "legs_checked"), Some(2));
    assert_eq!(int(&data, "edges_checked"), Some(6));
    assert!(arr(&data, "drift").is_empty());
    assert_eq!(
        int(robot_line(&green).get("coordinate").unwrap(), "known_at"),
        Some(i128::from(prefix.0))
    );
    assert_eq!(ok(&verify), green, "the same prefix has the same report");
    let handle = Book::open_dir(&book, keys.clone(), Entropy::deterministic(91)).unwrap();
    assert_eq!(
        book_head(&handle),
        prefix,
        "green verification wrote nothing"
    );
    drop(handle);

    // Each case starts from a fresh, verified book. Change exactly one
    // projection through the real substrate; the immutable entry stays intact.
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let mut db = runtime
        .block_on(Database::open(
            &cx.commit(),
            &book.join("store"),
            DatabaseKeys::new([91; 32], DatabaseSecurityNamespaceId([92; 32]), [93; 32]),
        ))
        .unwrap();
    let leg = db
        .vertices()
        .unwrap()
        .into_iter()
        .find(|row| row.labels.contains(&label::LEG))
        .expect("posted leg")
        .vid;
    let edge = db
        .edges()
        .unwrap()
        .into_iter()
        .find(|edge| edge.entry.relation == relation::HAS_LEG && edge.entry.dst == leg)
        .expect("the posted leg belongs to an entry");
    let entry = edge.entry.src;
    let payload = fa_journal::rows::bytes(
        &db.vertex(entry).unwrap().unwrap(),
        property::FA_PAYLOAD,
        "authoritative entry",
    )
    .unwrap();
    let mut batch = WriteBatch::new(relation::HAS_LEG);
    let (identity, expected_drift) = match plant {
        "side" => {
            batch.set_vertex_property(leg, property::SIDE, Some(CanonicalScalar::Int(99)));
            (leg.0, "side mirror")
        }
        "amount" => {
            let changed = fgdb_types::CanonicalDecimal::from_scaled_half_even(1_100, 2).unwrap();
            batch.set_vertex_property(
                leg,
                property::AMOUNT,
                Some(CanonicalScalar::Decimal(changed)),
            );
            (leg.0, "amount mirror")
        }
        "missing-has-leg" => {
            batch.delete_edge(edge.entry.eid);
            (edge.entry.eid.0, "missing HAS_LEG edge")
        }
        _ => unreachable!("unknown projection plant {plant}"),
    };
    let damaged_at = runtime.block_on(db.write(&cx.commit(), batch)).unwrap();
    assert_eq!(
        fa_journal::rows::bytes(
            &db.vertex(entry).unwrap().unwrap(),
            property::FA_PAYLOAD,
            "authoritative entry",
        )
        .unwrap(),
        payload,
        "{plant}: projection damage leaves the complete journal payload intact"
    );
    drop(db);

    let (code, red, err) = fa(Some(&book), &verify);
    assert_eq!(code, 8, "{red}\n{err}");
    assert_eq!(red.lines().count(), 1, "{red}");
    assert_eq!(field(&red, "event"), Some("error"));
    let error = doc(&red);
    assert_eq!(text(&error, "class"), "verification");
    let detail = error.get("detail").expect("projection report");
    assert_eq!(int(detail, "known_at"), Some(i128::from(damaged_at.0)));
    assert_eq!(
        int(robot_line(&red).get("coordinate").unwrap(), "known_at"),
        Some(i128::from(damaged_at.0))
    );
    let identity_hex = format!("{identity:032x}");
    assert_eq!(arr(detail, "drift").len(), 1, "{plant}: {red}");
    assert!(
        arr(detail, "drift")
            .iter()
            .filter_map(Json::as_str)
            .any(|finding| finding.contains(&identity_hex) && finding.contains(expected_drift)),
        "{plant}: {red}"
    );
    let repeated = fa(Some(&book), &verify);
    assert_eq!(repeated.0, 8, "{}\n{}", repeated.1, repeated.2);
    assert_eq!(repeated.1, red, "red verification is deterministic too");
    let handle = Book::open_dir(&book, keys.clone(), Entropy::deterministic(91)).unwrap();
    assert_eq!(
        book_head(&handle),
        damaged_at,
        "red verification published nothing"
    );
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    assert!(
        !handle
            .verify_projections(&read_cap, None)
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert!(
        handle
            .verify_projections(&read_cap, Some(prefix))
            .unwrap()
            .unwrap()
            .is_green(),
        "the earlier committed projection remains independently verifiable"
    );
    drop(handle);
    // `fa doctor` sees the drift and names the read-only preview next.
    let (code, out, err) = fa(Some(&book), &["doctor", "--json"]);
    assert_eq!(code, 8, "{out}\n{err}");
    assert!(
        doctor_checks(&out).contains(&("projections".into(), "fail".into())),
        "{out}"
    );
    assert!(
        out.contains("fa recover projections --dry-run --json"),
        "{out}"
    );

    // The finding names its recovery, which derives every change from the
    // journal: unconfirmed it writes nothing, a dry run previews at this head,
    // and a bound session can do neither.
    assert!(
        text(&error, "fix").contains("fa recover projections --dry-run --json"),
        "{red}"
    );
    let head =
        || book_head(&Book::open_dir(&book, keys.clone(), Entropy::deterministic(91)).unwrap());
    let (code, out, err) = fa(Some(&book), &["recover", "projections", "--json"]);
    assert_eq!(code, 7, "{out}\n{err}");
    let unconfirmed = doc(&out);
    assert_eq!(text(&unconfirmed, "refusal_id"), "FA-REF-007", "{out}");
    assert!(
        text(&unconfirmed, "fix").contains("fa recover projections --dry-run --json"),
        "{out}"
    );
    assert_eq!(head(), damaged_at, "an unconfirmed recovery wrote nothing");
    let dry_run = ["recover", "projections", "--dry-run", "--json"];
    let preview = ok(&dry_run);
    assert_eq!(preview.lines().count(), 1, "{preview}");
    assert_eq!(field(&preview, "event"), Some("projections_rebuilt"));
    let planned = doc(&preview);
    assert_eq!(planned.get("dry_run"), Some(&Json::Bool(true)), "{preview}");
    assert_eq!(planned.get("wrote"), Some(&Json::Bool(false)), "{preview}");
    assert_eq!(planned.get("recorded_at"), Some(&Json::Null), "{preview}");
    assert_eq!(int(&planned, "basis"), Some(i128::from(damaged_at.0)));
    assert!(int(&planned, "entries_checked").unwrap() >= 1, "{preview}");
    assert_eq!(int(&planned, "legs_checked"), Some(2), "{preview}");
    // A changed mirror repairs its one leg; a deleted HAS_LEG edge is the
    // one edge the journal says should exist.
    let (legs_repaired, edges_created) = if plant == "missing-has-leg" {
        (0, 1)
    } else {
        (1, 0)
    };
    assert_eq!(
        int(&planned, "legs_repaired"),
        Some(legs_repaired),
        "{preview}"
    );
    assert_eq!(
        int(&planned, "edges_created"),
        Some(edges_created),
        "{preview}"
    );
    for untouched in ["legs_created", "edges_repaired", "edges_retired"] {
        assert_eq!(int(&planned, untouched), Some(0), "{untouched}: {preview}");
    }
    assert_eq!(ok(&dry_run), preview, "a preview is deterministic");
    assert_eq!(head(), damaged_at, "a preview wrote nothing");

    let publish = ["recover", "projections", "--yes", "--json"];
    if plant == "missing-has-leg" {
        // The substrate never re-creates a spent edge identity: the repair
        // fails before publication and the finding stays reported.
        let (code, out, err) = fa(Some(&book), &publish);
        assert_eq!(code, 5, "{out}\n{err}");
        assert_eq!(field(&out, "event"), Some("error"), "{out}");
        assert_eq!(head(), damaged_at, "a failed repair published nothing");
        assert_eq!(fa(Some(&book), &verify).0, 8);
    } else {
        // Publishing binds to the preview: a basis the head no longer is
        // is refused as invalidated (exit 6) and writes nothing; a dry run
        // that also says --yes is a usage error.
        let stale = (damaged_at.0 - 1).to_string();
        let (code, out, err) = fa(
            Some(&book),
            &[
                "recover",
                "projections",
                "--yes",
                "--basis",
                &stale,
                "--json",
            ],
        );
        assert_eq!(code, 6, "{out}\n{err}");
        assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-034", "{out}");
        assert_eq!(head(), damaged_at, "a stale basis published nothing");
        let (code, out, err) = fa(
            Some(&book),
            &["recover", "projections", "--dry-run", "--yes", "--json"],
        );
        assert_eq!(code, 2, "{out}\n{err}");
        assert_eq!(head(), damaged_at);
        let basis = damaged_at.0.to_string();
        let repaired = ok(&[
            "recover",
            "projections",
            "--yes",
            "--basis",
            &basis,
            "--json",
        ]);
        assert_eq!(field(&repaired, "event"), Some("projections_rebuilt"));
        let data = doc(&repaired);
        assert_eq!(data.get("dry_run"), Some(&Json::Bool(false)), "{repaired}");
        assert_eq!(data.get("wrote"), Some(&Json::Bool(true)), "{repaired}");
        assert_eq!(int(&data, "basis"), Some(i128::from(damaged_at.0)));
        let published = i128::from(damaged_at.0) + 1;
        assert_eq!(int(&data, "recorded_at"), Some(published), "{repaired}");
        for counter in [
            "entries_checked",
            "legs_checked",
            "legs_created",
            "legs_repaired",
            "edges_created",
            "edges_repaired",
            "edges_retired",
        ] {
            assert_eq!(
                int(&data, counter),
                int(&planned, counter),
                "{counter}: the publication is the previewed repair"
            );
        }
        assert_eq!(
            int(robot_line(&repaired).get("coordinate").unwrap(), "known_at"),
            Some(published)
        );
        let repaired_head = head();
        assert_eq!(i128::from(repaired_head.0), published);
        let green = ok(&verify);
        assert_eq!(field(&green, "event"), Some("projections_verified"));
        assert!(arr(&doc(&green), "drift").is_empty(), "{green}");
        let (code, out, err) = fa(Some(&book), &["doctor", "--json"]);
        assert_eq!(code, 0, "{out}\n{err}");
        assert!(
            doctor_checks(&out).contains(&("projections".into(), "ok".into())),
            "{out}"
        );
        let db = runtime
            .block_on(Database::open(
                &cx.commit(),
                &book.join("store"),
                DatabaseKeys::new([91; 32], DatabaseSecurityNamespaceId([92; 32]), [93; 32]),
            ))
            .unwrap();
        assert_eq!(
            fa_journal::rows::bytes(
                &db.vertex(entry).unwrap().unwrap(),
                property::FA_PAYLOAD,
                "authoritative entry",
            )
            .unwrap(),
            payload,
            "{plant}: recovery never rewrites the journal payload"
        );
        drop(db);
        let handle = Book::open_dir(&book, keys.clone(), Entropy::deterministic(91)).unwrap();
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        assert!(
            !handle
                .verify_projections(&read_cap, Some(damaged_at))
                .unwrap()
                .unwrap()
                .is_green(),
            "the damaged prefix stays on the record"
        );
        drop(handle);
        let again = doc(&ok(&publish));
        assert_eq!(again.get("wrote"), Some(&Json::Bool(false)));
        assert_eq!(again.get("recorded_at"), Some(&Json::Null));
        assert_eq!(int(&again, "legs_repaired"), Some(0));
        assert_eq!(head(), repaired_head, "a clean book publishes nothing");
    }

    // Host-only: no launch ceiling holds schema_change, so a token-bound
    // session (here a Human preparer with read and verify) can neither
    // preview a recovery nor confirm one.
    let token = dir.join("repairer.token").display().to_string();
    let (code, out, err) = fa(
        Some(&book),
        &[
            "capability",
            "issue",
            "--holder",
            "repairer",
            "--profile",
            "human",
            "--op",
            "read",
            "--op",
            "verify",
            "--out",
            &token,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "verify",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let issued = head();
    let mut bound = vec!["--token", token.as_str()];
    bound.extend_from_slice(&dry_run);
    let (code, out, err) = fa(Some(&book), &bound);
    assert_eq!(code, 7, "{out}\n{err}");
    let refused = doc(&out);
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-011", "{out}");
    assert!(
        text(&refused, "message").contains("not admitted by the launch-bound"),
        "{out}"
    );
    let mut bound = vec!["--token", token.as_str()];
    bound.extend_from_slice(&publish);
    let (code, out, err) = fa(Some(&book), &bound);
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(
        text(&doc(&out), "message").contains("--yes cannot be supplied by a launch-bound request"),
        "{out}"
    );
    assert_eq!(head(), issued, "a bound session recovers nothing");
    Ok(())
}

#[test]
fn outcome_recovery_is_explicit_basis_bound_and_a_noop_for_covered_books() -> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::BookSpec;
    use fa_model::Id128;

    let dir = tmp("recover-outcomes")?;
    let book = dir.join("book");
    let keys = BookKeys::for_development(197);
    let handle = Book::create_dir(
        &book,
        keys.clone(),
        BookSpec {
            book_id: Id128([197; 16]),
            name: "Outcome recovery".into(),
            base_unit: fa_money::UnitRegistry::embedded()
                .unwrap()
                .lookup("USD")
                .unwrap(),
            calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(197),
    )
    .unwrap();
    keys.save(&book.join("book.keys")).unwrap();
    let original = book_head(&handle);
    drop(handle);
    let head =
        || book_head(&Book::open_dir(&book, keys.clone(), Entropy::deterministic(197)).unwrap());
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "{err}");
        out
    };

    let (code, out, err) = fa(Some(&book), &["recover", "outcomes", "--json"]);
    assert_eq!(code, 7, "{out}\n{err}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-007");
    assert!(
        text(&doc(&out), "fix").contains("fa recover outcomes --dry-run --json"),
        "{out}"
    );
    assert_eq!(head(), original, "unconfirmed recovery published nothing");

    let dry_run = ["recover", "outcomes", "--dry-run", "--json"];
    let preview = ok(&dry_run);
    assert_eq!(field(&preview, "event"), Some("outcomes_rebuilt"));
    assert_eq!(preview.lines().count(), 1, "{preview}");
    let planned = doc(&preview);
    assert_eq!(planned.get("dry_run"), Some(&Json::Bool(true)));
    assert_eq!(planned.get("wrote"), Some(&Json::Bool(false)));
    assert_eq!(planned.get("recorded_at"), Some(&Json::Null));
    assert_eq!(planned.get("already_covered"), Some(&Json::Bool(true)));
    assert_eq!(int(&planned, "outcomes_created"), Some(0));
    assert_eq!(int(&planned, "basis"), Some(i128::from(original.0)));
    assert_eq!(
        ok(&dry_run),
        preview,
        "the same prefix has the same preview"
    );
    assert_eq!(head(), original, "preview and abort publish no sequence");

    let basis = original.0.to_string();
    let published = ok(&["recover", "outcomes", "--yes", "--basis", &basis, "--json"]);
    let data = doc(&published);
    assert_eq!(data.get("dry_run"), Some(&Json::Bool(false)));
    assert_eq!(data.get("already_covered"), Some(&Json::Bool(true)));
    assert_eq!(data.get("wrote"), Some(&Json::Bool(false)));
    assert_eq!(data.get("recorded_at"), Some(&Json::Null));
    assert_eq!(int(&data, "basis"), Some(i128::from(original.0)));
    assert_eq!(head(), original, "covered recovery is an actual no-op");

    // Even a no-op is bound to the reviewed head. A later native control
    // invalidates the old CLI preview instead of silently accepting it.
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    let later = head();
    assert!(later > original);
    let (code, out, err) = fa(
        Some(&book),
        &["recover", "outcomes", "--yes", "--basis", &basis, "--json"],
    );
    assert_eq!(code, 6, "{out}\n{err}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-034");
    assert_eq!(head(), later, "a stale recovery publishes nothing");
    let current = doc(&ok(&dry_run));
    assert_eq!(int(&current, "basis"), Some(i128::from(later.0)));
    assert_eq!(current.get("already_covered"), Some(&Json::Bool(true)));
    assert_eq!(head(), later);

    // A launch-bound reader cannot gain schema_change through this host
    // maintenance surface or confirm it with a request's --yes.
    let token = dir.join("reader.token").display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "outcome-reader",
        "--profile",
        "human",
        "--op",
        "read",
        "--out",
        &token,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--json",
    ]);
    let issued = head();
    let (code, out, err) = fa(
        Some(&book),
        &[
            "--token",
            &token,
            "recover",
            "outcomes",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}\n{err}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-011");
    assert!(
        text(&doc(&out), "message").contains("requires capability op `schema_change`"),
        "{out}"
    );
    assert_eq!(head(), issued, "unauthorized preview publishes nothing");
    let (code, out, err) = fa(
        Some(&book),
        &["--token", &token, "recover", "outcomes", "--yes", "--json"],
    );
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(
        text(&doc(&out), "message").contains("--yes cannot be supplied by a launch-bound request"),
        "{out}"
    );
    assert_eq!(head(), issued, "bound recovery attempts publish nothing");
    Ok(())
}

#[test]
fn legacy_outcome_recovery_unblocks_posting_only_after_confirmed_publication() -> std::io::Result<()>
{
    use asupersync::fs::UnixVfs;
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::types::Budget;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::BookSpec;
    use fa_model::Id128;
    use fa_model::symbols::{label, relation};
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let dir = tmp("legacy-recover-outcomes")?;
    let source = dir.join("modern-genesis");
    let book = dir.join("legacy-book");
    let book_id = Id128([196; 16]);
    let keys = BookKeys::for_development(196);
    let native_keys =
        || DatabaseKeys::new([196; 32], DatabaseSecurityNamespaceId([197; 32]), [198; 32]);
    let modern = Book::create_dir(
        &source,
        keys.clone(),
        BookSpec {
            book_id,
            name: "Legacy outcome recovery".into(),
            base_unit: fa_money::UnitRegistry::embedded()
                .unwrap()
                .lookup("USD")
                .unwrap(),
            calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(196),
    )
    .unwrap();
    let prefix = book_head(&modern);
    drop(modern);
    keys.save(&source.join("book.keys")).unwrap();
    let prior_chart = write(
        &dir,
        "prior-chart.json",
        r#"{"accounts":[{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"}]}"#,
    );
    let prior_import = ["chart", "import", &prior_chart, "--json"];
    let (code, out, err) = fa(Some(&source), &prior_import);
    assert_eq!(code, 0, "{out}\n{err}");
    let installed = doc(&out);
    assert_eq!(int(&installed, "accounts"), Some(1));
    let control =
        fgdb_types::VId(u128::from_str_radix(text(&installed, "control_entry"), 16).unwrap());
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let modern = runtime
        .block_on(Database::open(
            &cx.commit(),
            &source.join("store"),
            native_keys(),
        ))
        .unwrap();
    let chart_at = modern.frontier().unwrap();
    assert_eq!(chart_at.0, prefix.0 + 1);
    assert_eq!(int(&installed, "recorded_at"), Some(i128::from(chart_at.0)));
    let coverage_vid = fa_journal::outcome::coverage_vid(book_id);
    let (coverage, rows): (Vec<_>, Vec<_>) = modern
        .vertices_at(prefix)
        .unwrap()
        .into_iter()
        .partition(|row| row.vid == coverage_vid);
    assert_eq!(coverage.len(), 1);
    assert_eq!(coverage[0].labels.as_slice(), [label::INTENT_OUTCOME]);
    assert!(rows.iter().all(|row| {
        row.labels.as_slice() == [label::BOOK] || row.labels.as_slice() == [label::UNIT]
    }));
    // Construct a separate original Book/Unit genesis from the prior schema.
    // No immutable marker is removed from an existing native history.
    let mut genesis = WriteBatch::new(relation::IN_BOOK);
    for row in rows {
        let props = fa_journal::rows::scalar_props(&row.props).unwrap();
        genesis.create_vertex(row.vid, row.labels, props);
    }
    for edge in modern.edges_at(prefix).unwrap() {
        assert_eq!(edge.entry.relation, relation::IN_BOOK);
        assert_ne!(edge.entry.src, coverage_vid);
        assert_ne!(edge.entry.dst, coverage_vid);
        let props = fa_journal::rows::scalar_props(&edge.props).unwrap();
        genesis.add_edge(edge.entry.eid, edge.entry.src, edge.entry.dst, props);
    }
    // Reproduce the older writer's original chart control and projections at
    // their own birth. Its entry was the retry anchor before common claims.
    let account = fa_model::account_vid(book_id, "1200");
    let mut prior = WriteBatch::new(relation::IN_BOOK);
    for (vid, expected_label) in [(control, label::ENTRY), (account, label::ACCOUNT)] {
        let row = modern.vertex(vid).unwrap().unwrap();
        assert_eq!(row.created_at, chart_at);
        assert_eq!(row.labels.as_slice(), [expected_label]);
        let props = fa_journal::rows::scalar_props(&row.props).unwrap();
        prior.create_vertex(row.vid, row.labels, props);
    }
    let account_edge =
        fa_journal::rows::edge_id(relation::IN_BOOK, account, fa_journal::rows::book_root());
    let edge = modern.edge_at(account_edge, chart_at).unwrap().unwrap();
    assert_eq!(edge.entry.relation, relation::IN_BOOK);
    let props = fa_journal::rows::scalar_props(&edge.props).unwrap();
    prior.add_edge(edge.entry.eid, edge.entry.src, edge.entry.dst, props);
    let (entry, _) = fa_journal::post::read_entry(&modern, control)
        .unwrap()
        .unwrap();
    let chart_claim = fa_model::intent_outcome_vid(
        book_id,
        &entry.proposal.principal_ref.0.to_le_bytes(),
        &entry.proposal.idempotency_key,
    );
    assert!(modern.vertex(chart_claim).unwrap().is_some());
    drop(modern);
    std::fs::create_dir(&book)?;
    let mut legacy = runtime
        .block_on(Database::create_with_vfs(
            &cx.commit(),
            UnixVfs::new(),
            book.join("store"),
            native_keys(),
        ))
        .unwrap();
    runtime
        .block_on(legacy.write(&cx.commit(), genesis))
        .unwrap();
    let installed_at = runtime.block_on(legacy.write(&cx.commit(), prior)).unwrap();
    assert_eq!(installed_at, chart_at);
    assert!(legacy.vertex(chart_claim).unwrap().is_none());
    assert!(legacy.vertex(coverage_vid).unwrap().is_none());
    drop(legacy);
    keys.save(&book.join("book.keys")).unwrap();
    let head =
        || book_head(&Book::open_dir(&book, keys.clone(), Entropy::deterministic(196)).unwrap());
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "{err}");
        out
    };
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    let original_retry = doc(&ok(&prior_import));
    assert_eq!(
        text(&original_retry, "control_entry"),
        text(&installed, "control_entry")
    );
    assert_eq!(
        int(&original_retry, "recorded_at"),
        Some(i128::from(installed_at.0))
    );
    assert_eq!(head(), installed_at);
    let import = ["chart", "import", &chart, "--json"];
    let (code, out, err) = fa(Some(&book), &import);
    assert_eq!(code, 6, "{out}\n{err}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-034");
    assert_eq!(
        head(),
        installed_at,
        "a fresh chart needs verified coverage"
    );
    let evidence = source_doc(&dir, &book);
    let intent = write(
        &dir,
        "entry.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"first-covered-legacy-post","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    let post = [
        "post",
        "--intent",
        &intent,
        "--evidence",
        &evidence,
        "--json",
    ];
    // Fiscal-year creation reserves the same scoped key as posting, so it
    // now needs verified coverage before publishing any birth projections.
    let create = ["period", "create", "--fiscal-year", "2026", "--json"];
    let open = ["period", "open", "FY2026-P03", "--json"];
    let before = head();
    let (code, out, err) = fa(Some(&book), &create);
    assert_eq!(code, 6, "{out}\n{err}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-034");
    assert!(text(&doc(&out), "fix").contains("fa recover outcomes"));
    assert_eq!(
        head(),
        before,
        "period creation must not silently rebuild coverage"
    );

    let dry_run = ["recover", "outcomes", "--dry-run", "--json"];
    let preview = ok(&dry_run);
    let planned = doc(&preview);
    assert_eq!(planned.get("already_covered"), Some(&Json::Bool(false)));
    assert_eq!(planned.get("wrote"), Some(&Json::Bool(false)));
    assert_eq!(planned.get("recorded_at"), Some(&Json::Null));
    assert_eq!(int(&planned, "outcomes_created"), Some(0));
    assert_eq!(int(&planned, "entries_checked"), Some(1));
    assert_eq!(int(&planned, "basis"), Some(i128::from(before.0)));
    assert_eq!(ok(&dry_run), preview, "legacy preview is deterministic");
    assert_eq!(head(), before, "legacy preview publishes nothing");
    assert_eq!(fa(Some(&book), &create).0, 6, "preview grants no coverage");
    assert_eq!(head(), before);

    let basis = before.0.to_string();
    let published = doc(&ok(&[
        "recover", "outcomes", "--yes", "--basis", &basis, "--json",
    ]));
    assert_eq!(published.get("already_covered"), Some(&Json::Bool(false)));
    assert_eq!(published.get("wrote"), Some(&Json::Bool(true)));
    assert_eq!(
        int(&published, "recorded_at"),
        Some(i128::from(before.0) + 1)
    );
    let recovered = head();
    assert_eq!(recovered.0, before.0 + 1);
    let covered = doc(&ok(&dry_run));
    assert_eq!(covered.get("already_covered"), Some(&Json::Bool(true)));
    assert_eq!(head(), recovered);

    let added = doc(&ok(&import));
    assert_eq!(int(&added, "accounts"), Some(2));
    let charted = head();
    assert_eq!(charted.0, recovered.0 + 1);
    ok(&create);
    let created = head();
    assert_eq!(created.0, charted.0 + 1);
    ok(&open);
    let opened = head();
    assert_eq!(opened.0, created.0 + 1);
    let posted = ok(&post);
    assert_eq!(field(&posted, "event"), Some("posted"));
    let entry_vid = field(&posted, "vid").unwrap();
    assert_eq!(entry_vid.len(), 32);
    let posted_at = head();
    assert_eq!(posted_at.0, opened.0 + 1);
    let retry = ok(&post);
    assert_eq!(field(&retry, "event"), Some("recorded"));
    assert_eq!(field(&retry, "vid"), Some(entry_vid));
    assert_eq!(
        field(&retry, "entry_digest"),
        field(&posted, "entry_digest")
    );
    assert_eq!(field(&retry, "recorded_at"), field(&posted, "recorded_at"));
    assert_eq!(head(), posted_at, "an exact retry consumes no sequence");
    Ok(())
}

#[test]
fn outcome_recovery_refuses_ambiguous_arguments_and_filters_before_opening() {
    let cases: &[&[&str]] = &[
        &["recover", "outcomes", "extra", "--dry-run", "--json"],
        &["recover", "outcomes", "--dry-run", "--yes", "--json"],
        &["recover", "outcomes", "--dry-run", "--basis", "1", "--json"],
        &["recover", "outcomes", "--yes", "--basis", "HEAD", "--json"],
        &[
            "recover", "outcomes", "--yes", "--basis", "1", "--basis", "2", "--json",
        ],
        &[
            "recover",
            "outcomes",
            "--dry-run",
            "--period",
            "FY2026-P03",
            "--json",
        ],
        &[
            "recover",
            "outcomes",
            "--dry-run",
            "--as-known-at",
            "1",
            "--json",
        ],
    ];
    for args in cases {
        let (code, out, err) = fa(None, args);
        assert_eq!(code, 2, "args={args:?}\n{out}\n{err}");
        assert_eq!(text(&doc(&out), "class"), "usage");
        let envelope = robot_line(&out);
        assert_eq!(envelope.get("book"), Some(&Json::Null));
        assert_eq!(envelope.get("coordinate"), Some(&Json::Null));
    }
    let (code, help, err) = fa(None, &["recover", "--help", "--json"]);
    assert_eq!(code, 0, "{help}\n{err}");
    assert!(text(&doc(&help), "text").contains("recover outcomes"));
}

#[test]
fn projection_verification_refuses_filters_and_extra_arguments_before_opening() {
    let cases: &[&[&str]] = &[
        &["verify", "projections", "--period", "FY2026-P03", "--json"],
        &["verify", "projections", "--fiscal-year", "2026", "--json"],
        &["verify", "projections", "--as-known-at", "HEAD", "--json"],
        &["verify", "projections", "extra", "--json"],
    ];
    for args in cases {
        let (code, out, err) = fa(None, args);
        assert_eq!(code, 2, "args={args:?}\n{out}\n{err}");
        assert_eq!(text(&doc(&out), "class"), "usage");
        let envelope = robot_line(&out);
        assert_eq!(envelope.get("book"), Some(&Json::Null));
        assert_eq!(envelope.get("coordinate"), Some(&Json::Null));
    }
    let (code, help, err) = fa(None, &["verify", "--help", "--json"]);
    assert_eq!(code, 0, "{help}\n{err}");
    assert!(text(&doc(&help), "text").contains("verify projections"));
}

#[test]
fn directory_reopen_refuses_changed_or_missing_unit_facts_through_facade_and_cli()
-> std::io::Result<()> {
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::types::Budget;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::{BookSpec, Capability};
    use fa_model::Id128;
    use fa_model::symbols::{property, relation};
    use fa_money::{RoundingLaw, UnitKind, UnitRegistry};
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;
    use fgdb_types::{CanonicalScalar, CommitSeq, VId};

    for damage in [
        "kind",
        "ISO",
        "rounding",
        "truncated",
        "major",
        "minor",
        "missing_payload",
        "missing_table",
        "replaced_commitment",
    ] {
        let dir = tmp("unit-reopen")?;
        let book = dir.join("book");
        let book_id = Id128([57; 16]);
        let keys = BookKeys::for_development(57);
        let usd = UnitRegistry::embedded().unwrap().lookup("USD").unwrap();
        let mut handle = Book::create_dir(
            &book,
            keys.clone(),
            BookSpec {
                book_id,
                name: "Journaled unit identity".into(),
                base_unit: usd,
                calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
                time_zone_policy: None,
                entities: Vec::new(),
                opening_date: None,
            },
            Entropy::deterministic(57),
        )
        .unwrap();
        let units = handle.context().units.clone();
        let original = units.get(usd).unwrap().clone();
        keys.save(&book.join("book.keys")).unwrap();
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        if damage == "replaced_commitment" {
            let witness = Capability::embedded(VId(7), &["witness"]).unwrap();
            runtime
                .block_on(handle.record_tick(&root, 1_774_000_000_000_000_000, true, &witness))
                .unwrap()
                .unwrap();
            handle.compact_storage().unwrap();
        }
        drop(handle);

        let reopened = Book::open_dir(&book, keys.clone(), Entropy::deterministic(57)).unwrap();
        assert_eq!(reopened.context().units.get(usd), Some(&original));
        drop(reopened);
        let (code, out, err) = fa(Some(&book), &["book", "info", "--json"]);
        assert_eq!(code, 0, "before {damage}: {out}\n{err}");

        let mut db = runtime
            .block_on(Database::open(
                &ctx.commit(),
                &book.join("store"),
                DatabaseKeys::new([57; 32], DatabaseSecurityNamespaceId([58; 32]), [59; 32]),
            ))
            .unwrap();
        let vid = fa_model::unit_vid(book_id, "USD@v0");
        let row = db.vertex(vid).unwrap().unwrap();
        let payload = fa_journal::rows::bytes(&row, property::FA_PAYLOAD, "unit.payload").unwrap();
        let mut definition = fa_model::UnitDefinition::decode(&payload).unwrap();
        let mut batch = WriteBatch::new(relation::IN_BOOK);
        match damage {
            "kind" | "ISO" | "rounding" => {
                match damage {
                    "kind" => definition.unit.kind = UnitKind::Custom,
                    "ISO" => definition.unit.kind = UnitKind::Currency { iso4217: 978 },
                    "rounding" => definition.unit.rounding_default = RoundingLaw::HalfUp,
                    _ => unreachable!(),
                }
                batch.set_vertex_property(
                    vid,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(definition.canonical_bytes().unwrap()).unwrap()),
                );
            }
            "truncated" | "major" | "minor" => {
                let mut damaged = payload;
                match damage {
                    "truncated" => {
                        damaged.pop();
                    }
                    "major" => damaged[4] = 2,
                    other => {
                        assert_eq!(other, "minor");
                        damaged[6] = 1;
                    }
                }
                batch.set_vertex_property(
                    vid,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(damaged).unwrap()),
                );
            }
            "missing_payload" => {
                batch.set_vertex_property(vid, property::FA_PAYLOAD, None);
            }
            "missing_table" => {
                batch.set_vertex_property(
                    fa_journal::rows::book_root(),
                    property::UNIT_TABLE_DIGEST,
                    None,
                );
            }
            "replaced_commitment" => {
                let book_root = fa_journal::rows::book_root();
                let origin = db.vertex_at(book_root, CommitSeq(1)).unwrap().unwrap();
                let current = db.vertex(book_root).unwrap().unwrap();
                assert!(current.created_at > origin.created_at);
                assert_eq!(current.birth_ordinal, origin.birth_ordinal);
                let (_, last) = units.iter().last().unwrap();
                let last_vid =
                    fa_model::unit_vid(book_id, &format!("{}@v{}", last.code, last.version));
                batch.delete_edge(fa_journal::rows::edge_id(
                    relation::IN_BOOK,
                    last_vid,
                    book_root,
                ));
                let mut shorter = UnitRegistry::empty();
                for (id, unit) in units.iter().take(units.len() - 1) {
                    assert_eq!(shorter.register(unit.clone()).unwrap(), id);
                }
                assert_eq!(shorter.get(usd), Some(&original));
                let digest = fa_model::unit::unit_table_digest(&shorter).unwrap();
                batch.set_vertex_property(
                    book_root,
                    property::UNIT_TABLE_DIGEST,
                    Some(CanonicalScalar::bytes(digest.to_vec()).unwrap()),
                );
            }
            _ => unreachable!(),
        }
        let damaged_at = runtime.block_on(db.write(&ctx.commit(), batch)).unwrap();
        drop(db);

        let error = Book::open_dir(&book, keys.clone(), Entropy::deterministic(57))
            .expect_err("reopen must refuse changed historical unit facts");
        assert_eq!(error.exit(), 5, "{damage}: {error}");
        let expected = match damage {
            "kind" | "ISO" => "kind/ISO",
            "rounding" => "default rounding law",
            "major" => "unit.schema_major",
            "minor" => "unit.schema_minor",
            "missing_payload" | "missing_table" => "pre-payload",
            "replaced_commitment" => "genesis commitment",
            _ => "unit.",
        };
        assert!(
            error.to_string().contains(expected),
            "{damage}: expected {expected}: {error}"
        );
        let (code, out, err) = fa(Some(&book), &["book", "info", "--json"]);
        assert_eq!(code, 5, "{damage}: {out}\n{err}");
        assert!(out.contains(expected), "{damage}: {out}\n{err}");
        if damage == "replaced_commitment" {
            assert_eq!(out.lines().count(), 1, "{out}");
            assert_eq!(text(&robot_line(&out), "event"), "error");
        }
        if damage.starts_with("missing") {
            assert!(out.contains("no backfill"), "{out}");
            assert!(out.contains("creating binary"), "{out}");
        }

        let db = runtime
            .block_on(Database::open(
                &ctx.commit(),
                &book.join("store"),
                DatabaseKeys::new([57; 32], DatabaseSecurityNamespaceId([58; 32]), [59; 32]),
            ))
            .unwrap();
        assert_eq!(
            db.frontier().unwrap(),
            damaged_at,
            "{damage}: facade and CLI refusals must preserve the journal"
        );
    }
    Ok(())
}

#[test]
fn solvency_contra_assets_have_a_certified_replayable_deficit() -> std::io::Result<()> {
    let dir = tmp("solvency-contra-assets")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Synthetic signed solvency fixture",
    ]);
    ok(&["chart", "import", "--template", "us-gaap-smb"]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let evidence = source_doc(&dir, &book);
    let funding = write(
        &dir,
        "funding.json",
        r#"{"effective_date":"2026-03-01","idempotency_key":"funding","legs":[{"side":"debit","account":"1510","amount":"100.00 USD"},{"side":"credit","account":"2000","amount":"50.00 USD"},{"side":"credit","account":"3000","amount":"50.00 USD"}]}"#,
    );
    ok(&["post", "--intent", &funding, "--evidence", &evidence]);
    let procedure = [
        "procedure",
        "run",
        "solvency.balance_sheet_test",
        "--effective-through",
        "2026-03-31",
    ];
    assert_eq!(int(&doc(&ok(&procedure)), "finding_count"), Some(0));
    let depreciation = write(
        &dir,
        "depreciation.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"depreciation","legs":[{"side":"debit","account":"6000","amount":"80.00 USD"},{"side":"credit","account":"1590","amount":"80.00 USD"}]}"#,
    );
    let deducted = ok(&["post", "--intent", &depreciation, "--evidence", &evidence]);
    let deduction_vid = field(&deducted, "vid").unwrap().to_owned();
    let result = doc(&ok(&procedure));
    assert_eq!(int(&result, "version"), Some(3));
    assert_eq!(int(&result, "finding_count"), Some(1));
    let finding = &arr(&result, "findings")[0];
    let statistic = finding.get("statistic").unwrap();
    assert_eq!(text(statistic, "name"), "insolvency_deficit");
    assert_eq!(int(statistic, "value"), Some(3_000));
    assert!(
        arr(finding, "cites").iter().any(|cite| {
            cite.get("entry").and_then(Json::as_str) == Some(deduction_vid.as_str())
        })
    );
    assert!(text(finding, "narrative").contains("asset_basis=2000"));
    let recorded = doc(&ok(&[
        "finding",
        "record",
        "solvency.balance_sheet_test",
        "--effective-through",
        "2026-03-31",
    ]));
    let retained = text(&recorded, "certificate").to_owned();
    assert_eq!(int(&recorded, "finding_count"), Some(1));
    let saved = ok(&["replay", &format!("C:{retained}")]);
    assert_eq!(doc(&saved), result);

    // A later transaction removes today's deficit, without changing the
    // historical method, coordinate, exact finding or certificate replay.
    let recovery = write(
        &dir,
        "recovery.json",
        r#"{"effective_date":"2026-03-20","idempotency_key":"recovery","legs":[{"side":"debit","account":"2200","amount":"40.00 USD"},{"side":"credit","account":"3000","amount":"40.00 USD"}]}"#,
    );
    ok(&["post", "--intent", &recovery, "--evidence", &evidence]);
    assert_eq!(int(&doc(&ok(&procedure)), "finding_count"), Some(0));
    let replayed = ok(&["replay", &format!("C:{retained}")]);
    assert_eq!(replayed, saved);
    Ok(())
}

#[test]
fn solvency_historical_cash_assertion_does_not_erase_a_current_deficit() -> std::io::Result<()> {
    let dir = tmp("solvency-historical-assertion")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Synthetic historical cash assertion fixture",
    ]);
    ok(&["chart", "import", "--template", "us-gaap-smb"]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let evidence = source_doc(&dir, &book);
    let funding = write(
        &dir,
        "funding.json",
        r#"{"effective_date":"2026-03-01","idempotency_key":"funding","legs":[{"side":"debit","account":"1010","amount":"100.00 USD"},{"side":"credit","account":"2000","amount":"50.00 USD"},{"side":"credit","account":"3000","amount":"50.00 USD"}]}"#,
    );
    let funded = doc(&ok(&[
        "post",
        "--intent",
        &funding,
        "--evidence",
        &evidence,
    ]));
    let before_spending = int(&funded, "recorded_at").unwrap().to_string();
    let procedure = [
        "procedure",
        "run",
        "solvency.balance_sheet_test",
        "--effective-through",
        "2026-03-31",
    ];
    assert_eq!(int(&doc(&ok(&procedure)), "finding_count"), Some(0));
    let spending = write(
        &dir,
        "spending.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"spending","legs":[{"side":"debit","account":"6000","amount":"80.00 USD"},{"side":"credit","account":"1010","amount":"80.00 USD"}]}"#,
    );
    ok(&["post", "--intent", &spending, "--evidence", &evidence]);
    let before = doc(&ok(&procedure));
    assert_eq!(int(&before, "finding_count"), Some(1));
    assert_eq!(
        int(
            arr(&before, "findings")[0].get("statistic").unwrap(),
            "value"
        ),
        Some(3_000)
    );

    let attested = doc(&ok(&[
        "attest",
        "register-equals",
        "--account",
        "1010",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &before_spending,
        "--evidence",
        &evidence,
    ]));
    assert_eq!(attested.get("holds"), Some(&Json::Bool(true)));
    let checked = doc(&ok(&[
        "attest",
        "register-equals",
        text(&attested, "attestation_vid"),
    ]));
    assert_eq!(checked.get("holds"), Some(&Json::Bool(true)));
    let after = doc(&ok(&procedure));
    assert_eq!(int(&after, "version"), Some(3));
    assert_eq!(int(&after, "finding_count"), Some(1));
    assert_eq!(after.get("findings"), before.get("findings"));
    Ok(())
}

#[test]
fn concentration_refuses_overflow_from_individually_valid_posts() -> std::io::Result<()> {
    let dir = tmp("concentration-overflow")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Synthetic amount boundary fixture",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash A","type":"Asset","unit":"USD"},{"code":"1010","name":"Cash B","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let evidence = source_doc(&dir, &book);
    let at_limit = write(
        &dir,
        "at-limit.json",
        r#"{"effective_date":"2026-03-01","idempotency_key":"at-limit","legs":[{"side":"debit","account":"1010","amount":"1701411834604692317316873037158841057.27 USD"},{"side":"credit","account":"1000","amount":"1701411834604692317316873037158841057.27 USD"}]}"#,
    );
    ok(&["post", "--intent", &at_limit, "--evidence", &evidence]);
    let at_limit_head = field(&ok(&["book", "info"]), "known_at")
        .unwrap()
        .to_owned();
    let positive = doc(&ok(&["procedure", "run", "graph.concentration"]));
    assert_eq!(int(&positive, "finding_count"), Some(2));
    let findings = arr(&positive, "findings");
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|finding| {
        let statistic = finding.get("statistic").unwrap();
        text(statistic, "name") == "flow_share_bps" && int(statistic, "value") == Some(10_000)
    }));
    assert_eq!(
        field(&ok(&["book", "info"]), "known_at"),
        Some(at_limit_head.as_str())
    );

    // Disjoint accounts keep both entries and every account within range.
    // Only the procedure's combined unit volume exceeds i128::MAX.
    let extra = write(
        &dir,
        "extra.json",
        r#"{"effective_date":"2026-03-02","idempotency_key":"extra","legs":[{"side":"debit","account":"6000","amount":"0.01 USD"},{"side":"credit","account":"4000","amount":"0.01 USD"}]}"#,
    );
    ok(&["post", "--intent", &extra, "--evidence", &evidence]);
    let before_refusal = field(&ok(&["book", "info"]), "known_at")
        .unwrap()
        .to_owned();
    let (code, out, err) = fa(
        Some(&book),
        &["procedure", "run", "graph.concentration", "--json"],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("error"));
    assert!(out.contains("graph.concentration unit volume"), "{out}");
    assert!(doc(&out).get("findings").is_none(), "{out}");
    assert_eq!(
        field(&ok(&["book", "info"]), "known_at"),
        Some(before_refusal.as_str())
    );
    Ok(())
}

/// `jet.self_sourced_evidence` through the binary (fa-81lu, plan §9.3): an
/// entry supported only by an agent's upload (reviewed by another principal,
/// so it can post) is flagged Medium, citing the entry and the document; an
/// entry with a person's upload beside the agent's is not flagged.
#[test]
fn procedure_run_flags_an_entry_whose_only_evidence_is_an_agent_upload() -> std::io::Result<()> {
    let dir = tmp("self-sourced")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Self-sourced Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let add = |name: &str, text: &str, grade: &str| -> String {
        let path = write(&dir, name, text);
        let added = ok(&[
            "document", "add", &path, "--kind", "Invoice", "--grade", grade,
        ]);
        field(&added, "oid").unwrap_or_default().to_string()
    };
    let agent = add("agent.txt", "RECEIPT (an agent's upload)", "AgentUpload");
    let person = add("person.txt", "INVOICE (a person's upload)", "HumanUpload");
    ok(&["attest", "review", &agent, "--as", "reviewer"]);
    let intent = |name: &str, key: &str, cents: &str| {
        write(
            &dir,
            name,
            &format!(
                r#"{{"effective_date":"2026-03-10","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"{cents} USD"}},{{"side":"credit","account":"1000","amount":"{cents} USD"}}],"description":"March rent"}}"#
            ),
        )
    };
    let own = ok(&[
        "post",
        "--intent",
        &intent("own.json", "own", "42.00"),
        "--evidence",
        &agent,
    ]);
    let own_vid = field(&own, "vid").unwrap_or_default().to_string();
    let mixed = intent("mixed.json", "mixed", "43.00");
    ok(&[
        "post",
        "--intent",
        &mixed,
        "--evidence",
        &agent,
        "--evidence",
        &person,
    ]);

    let out = ok(&["procedure", "run", "jet.self_sourced_evidence"]);
    let data = doc(&out);
    assert_eq!(text(&data, "procedure"), "jet.self_sourced_evidence");
    let findings = arr(&data, "findings");
    assert_eq!(findings.len(), 1, "only the agent-only entry: {out}");
    // The run's population is every snapshot entry; the procedure's own is
    // the postings that cite a document, in the finding's statistic.
    let statistic = findings[0].get("statistic").expect("statistic");
    assert_eq!(int(statistic, "population"), Some(2), "{out}");
    assert_eq!(int(statistic, "value"), Some(1), "{out}");
    assert_eq!(
        findings[0].get("severity").and_then(Json::as_str),
        Some("Medium"),
        "{out}"
    );
    let cites = findings[0]
        .get("cites")
        .and_then(Json::as_arr)
        .expect("cites");
    assert!(
        cites
            .iter()
            .any(|c| c.get("kind").and_then(Json::as_str) == Some("entry")
                && c.get("entry").and_then(Json::as_str) == Some(own_vid.as_str())),
        "the finding cites the entry by vid: {out}"
    );
    assert!(
        cites
            .iter()
            .any(|c| c.get("kind").and_then(Json::as_str) == Some("document")),
        "the finding cites the agent's document: {out}"
    );
    Ok(())
}

/// `duplicates.near` through the binary (fa-m35p, plan §11.3): two invoices on
/// the same accounts, 50 bp apart, with the invoice number transposed, form
/// one pair. The same text and amount on another account do not, and an
/// out-of-range tolerance is refused as a usage error.
#[test]
fn procedure_run_pairs_near_duplicate_invoices() -> std::io::Result<()> {
    let dir = tmp("near-duplicates")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Near Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"6000","name":"Supplies","type":"Expense","unit":"USD"},{"code":"7000","name":"Utilities","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P01"]);
    let path = write(&dir, "invoice.txt", "INVOICE 1043 (a person's upload)");
    let added = ok(&[
        "document",
        "add",
        &path,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = field(&added, "oid").unwrap_or_default().to_string();
    let post = |key: &str, date: &str, account: &str, amount: &str, description: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{account}","amount":"{amount} USD"}},{{"side":"credit","account":"2000","amount":"{amount} USD"}}],"description":"{description}"}}"#
            ),
        );
        let posted = ok(&["post", "--intent", &intent, "--evidence", &evidence]);
        field(&posted, "vid").unwrap_or_default().to_string()
    };
    let first = post(
        "first",
        "2026-01-10",
        "6000",
        "1000.00",
        "Invoice 1043 Acme Supplies",
    );
    post(
        "other",
        "2026-01-11",
        "7000",
        "1000.00",
        "Invoice 1043 Acme Supplies",
    );
    let second = post(
        "second",
        "2026-01-20",
        "6000",
        "1005.00",
        "INVOICE #1034 - ACME SUPPLIES",
    );

    let out = ok(&["procedure", "run", "duplicates.near"]);
    let data = doc(&out);
    assert_eq!(text(&data, "procedure"), "duplicates.near");
    let findings = arr(&data, "findings");
    assert_eq!(findings.len(), 1, "one pair: {out}");
    assert_eq!(
        findings[0].get("severity").and_then(Json::as_str),
        Some("Low"),
        "{out}"
    );
    let statistic = findings[0].get("statistic").expect("statistic");
    assert_eq!(int(statistic, "value"), Some(88), "similarity_pct: {out}");
    assert_eq!(int(statistic, "population"), Some(3), "{out}");
    let cited: Vec<&str> = findings[0]
        .get("cites")
        .and_then(Json::as_arr)
        .expect("cites")
        .iter()
        .filter(|c| c.get("kind").and_then(Json::as_str) == Some("entry"))
        .filter_map(|c| c.get("entry").and_then(Json::as_str))
        .collect();
    assert_eq!(
        cited,
        vec![first.as_str(), second.as_str()],
        "earlier, then later: {out}"
    );

    let (code, out, _) = fa(
        Some(&book),
        &[
            "procedure",
            "run",
            "duplicates.near",
            "--param",
            "tolerance_bp=10001",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("tolerance_bp"), "{out}");
    Ok(())
}

/// `graph.ponzi_motif` through the binary (fa-m35p, plan §11.4): with the
/// cash and investor_capital roles assigned by `fa chart role`, a new
/// investor's subscription that pays an earlier investor's distribution is
/// flagged High, citing the payout and the new money. Without the cash role
/// the procedure is refused, never run over nothing.
#[test]
fn procedure_run_flags_new_investor_money_paying_earlier_investors() -> std::io::Result<()> {
    let dir = tmp("ponzi-motif")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Fund Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2000","name":"Investor capital","type":"Liability","unit":"USD"},{"code":"6000","name":"Distributions","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P01"]);
    ok(&["period", "open", "FY2026-P02"]);
    for code in ["INV-A", "INV-B"] {
        let party = write(
            &dir,
            &format!("{code}.json"),
            &format!(r#"{{"code":"{code}","kind":"Counterparty","name":"Investor {code}"}}"#),
        );
        ok(&["party", "add", &party]);
    }
    let path = write(&dir, "wire.txt", "WIRE CONFIRMATIONS (a person's upload)");
    let added = ok(&[
        "document",
        "add",
        &path,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = field(&added, "oid").unwrap_or_default().to_string();
    // The investor is named on the leg that is not cash.
    let post = |key: &str, date: &str, debit: &str, credit: &str, amount: &str, party: &str| {
        let leg = |side: &str, account: &str| {
            let named = if account == "1000" {
                String::new()
            } else {
                format!(r#","party":"{party}""#)
            };
            format!(r#"{{"side":"{side}","account":"{account}"{named},"amount":"{amount} USD"}}"#)
        };
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{},{}],"description":"{key}"}}"#,
                leg("debit", debit),
                leg("credit", credit)
            ),
        );
        let posted = ok(&["post", "--intent", &intent, "--evidence", &evidence]);
        field(&posted, "vid").unwrap_or_default().to_string()
    };
    // 30-day windows from Jan 5: A subscribes in the first; in the second, B
    // subscribes 600.00 and A is paid 500.00, booked as an expense.
    post("a-in", "2026-01-05", "1000", "2000", "1000.00", "INV-A");
    let b_in = post("b-in", "2026-02-10", "1000", "2000", "600.00", "INV-B");
    let a_paid = post("a-paid", "2026-02-15", "6000", "1000", "500.00", "INV-A");

    let run = |extra: &[&str]| {
        let mut argv = vec![
            "procedure",
            "run",
            "graph.ponzi_motif",
            "--param",
            "window_days=30",
        ];
        argv.extend_from_slice(extra);
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    let (code, out, _) = run(&[]);
    assert_eq!(code, 3, "no account holds the cash role yet: {out}");
    assert!(out.contains("cash"), "{out}");

    ok(&["chart", "role", "1000", "cash"]);
    ok(&["chart", "role", "2000", "investor_capital"]);
    let (code, out, err) = run(&[]);
    assert_eq!(code, 0, "{out}\n{err}");
    let data = doc(&out);
    assert_eq!(text(&data, "procedure"), "graph.ponzi_motif");
    let findings = arr(&data, "findings");
    assert_eq!(findings.len(), 1, "the second window only: {out}");
    assert_eq!(
        findings[0].get("severity").and_then(Json::as_str),
        Some("High"),
        "no operating cash came in to pay A: {out}"
    );
    let statistic = findings[0].get("statistic").expect("statistic");
    assert_eq!(
        int(statistic, "value"),
        Some(12_000),
        "600.00 of 500.00: {out}"
    );
    assert_eq!(int(statistic, "population"), Some(3), "{out}");
    let cited: Vec<&str> = findings[0]
        .get("cites")
        .and_then(Json::as_arr)
        .expect("cites")
        .iter()
        .filter_map(|c| c.get("entry").and_then(Json::as_str))
        .collect();
    assert_eq!(
        cited,
        vec![a_paid.as_str(), b_in.as_str()],
        "the payout, then the new money: {out}"
    );
    Ok(())
}

/// `fa procedure list|run`: Lantern over a persisted book through the CLI
/// (plan §11, Appendix D). The planted round amount is found and cited by
/// its posted vid; a parameter override changes the result; the registry
/// refuses what it does not know, naming the fix; historical folds refuse
/// to run without an effective date; a tracing law runs once its inputs
/// are passed by handle and refuses a source that never deposited.
#[test]
fn procedures_run_over_a_persisted_book_and_cite_resolving_handles() -> std::io::Result<()> {
    let dir = tmp("procedures")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    let refused = |args: &[&str]| -> (i32, String) {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, _) = fa(Some(&book), &argv);
        (code, out)
    };
    ok(&["book", "create", "--name", "Procedures Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1010","name":"Bank B","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let source = write(&dir, "source.txt", "INVOICE (procedure fixture)");
    let added = ok(&[
        "document",
        "add",
        &source,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    let ev = field(&added, "oid").unwrap_or_default().to_string();
    let round = write(
        &dir,
        "round.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"round-rent","legs":[{"side":"debit","account":"6000","amount":"5000.00 USD"},{"side":"credit","account":"1000","amount":"5000.00 USD"}],"description":"March rent, round"}"#,
    );
    let posted = ok(&["post", "--intent", &round, "--evidence", &ev]);
    let round_vid = field(&posted, "vid").unwrap_or_default().to_string();
    let plain = write(
        &dir,
        "plain.json",
        r#"{"effective_date":"2026-03-11","idempotency_key":"plain-rent","legs":[{"side":"debit","account":"6000","amount":"1234.56 USD"},{"side":"credit","account":"1000","amount":"1234.56 USD"}],"description":"March rent, not round"}"#,
    );
    ok(&["post", "--intent", &plain, "--evidence", &ev]);

    // The registry is listed in full, with its pinned defaults.
    let listed = ok(&["procedure", "list"]);
    let listed_doc = doc(&listed);
    let rows = arr(&listed_doc, "procedures");
    assert_eq!(rows.len(), 72, "{listed}");
    for id in [
        "graph.kiting",
        "graph.party_concentration",
        "graph.ultimate_beneficiary",
        "graph.party_communities",
        "graph.party_circular_flows",
        "graph.party_layering",
        "jet.round_amounts",
        "jet.weekend_holiday",
        "solvency.balance_sheet_test",
        "ponzi.net_investment",
        "damages.attested_baseline",
        "recon.bank_statement_drift",
    ] {
        assert!(
            rows.iter()
                .any(|r| r.get("id").and_then(Json::as_str) == Some(id)),
            "{id}: {listed}"
        );
    }
    // A corpus-calibrated procedure carries its measurement exactly as
    // lantern_calibration.toml pins it (fa-4psc); every other row says null.
    let calibration = fa_registry::lantern_calibration::LanternCalibration::embedded()
        .expect("lantern_calibration.toml");
    let row_of = |id: &str| -> &Json {
        let row = rows
            .iter()
            .find(|r| r.get("id").and_then(Json::as_str) == Some(id));
        assert!(row.is_some(), "{id}: {listed}");
        row.unwrap_or(&Json::Null)
    };
    let round = row_of("jet.round_amounts");
    assert_eq!(text(round, "calibration"), "corpus", "{listed}");
    let measured = round.get("measured").cloned().unwrap_or(Json::Null);
    let p = calibration
        .row("jet.round_amounts")
        .expect("jet.round_amounts is measured");
    assert_eq!(
        int(&measured, "seeds"),
        Some(i128::from(calibration.seeds)),
        "{listed}"
    );
    for (key, value) in [
        ("true_positives", i128::from(p.true_positives)),
        ("false_positives", i128::from(p.false_positives)),
        ("false_negatives", i128::from(p.false_negatives)),
        ("precision_bps", i128::from(p.precision_bps)),
        ("precision_lower_bps", i128::from(p.precision_lower_bps)),
        ("precision_upper_bps", i128::from(p.precision_upper_bps)),
        ("recall_bps", i128::from(p.recall_bps)),
        ("recall_lower_bps", i128::from(p.recall_lower_bps)),
        ("recall_upper_bps", i128::from(p.recall_upper_bps)),
        ("clean_entries", i128::from(p.clean_entries)),
        ("clean_flagged", i128::from(p.clean_flagged)),
        ("clean_rate_upper_bps", i128::from(p.clean_rate_upper_bps)),
    ] {
        assert_eq!(int(&measured, key), Some(value), "{key}: {listed}");
    }
    let unmeasured = row_of("solvency.balance_sheet_test");
    assert_ne!(text(unmeasured, "calibration"), "corpus", "{listed}");
    assert_eq!(unmeasured.get("measured"), Some(&Json::Null), "{listed}");
    // Human mode states the measurement on the procedure's line.
    let (code, human, err) = fa(Some(&book), &["procedure", "list"]);
    assert_eq!(code, 0, "{human}{err}");
    assert!(
        human
            .lines()
            .any(|line| line.starts_with("jet.round_amounts ")
                && line.contains(&format!(
                    "on fa-gen synthetic corpora, {} seeds",
                    calibration.seeds
                ))
                && line.contains("not a field estimate")),
        "{human}"
    );

    // The planted round amount is found, cited by the posted entry's vid.
    let out = ok(&["procedure", "run", "jet.round_amounts"]);
    let data = doc(&out);
    assert_eq!(text(&data, "procedure"), "jet.round_amounts");
    assert_eq!(text(&data, "claim"), "statistical");
    let findings = arr(&data, "findings");
    assert_eq!(findings.len(), 1, "{out}");
    let cites = findings[0]
        .get("cites")
        .and_then(Json::as_arr)
        .expect("cites");
    assert!(
        cites.iter().any(|c| {
            c.get("kind").and_then(Json::as_str) == Some("entry")
                && c.get("entry").and_then(Json::as_str) == Some(round_vid.as_str())
        }),
        "the finding cites the round entry by vid: {out}"
    );
    assert_eq!(int(&data, "finding_count"), Some(1));
    assert!(int(&data, "population").is_some_and(|n| n >= 2), "{out}");
    assert!(
        data.get("effective_through") == Some(&Json::Null),
        "no effective date was declared: {out}"
    );
    // A parameter override is honoured: at round_power 6 nothing is round.
    let none = ok(&[
        "procedure",
        "run",
        "jet.round_amounts",
        "--param",
        "round_power=6",
    ]);
    assert_eq!(int(&doc(&none), "finding_count"), Some(0), "{none}");
    assert_eq!(
        arr(&doc(&none), "parameters")
            .iter()
            .find(|p| p.get("name").and_then(Json::as_str) == Some("round_power"))
            .and_then(|p| int(p, "value")),
        Some(6)
    );
    // An effective date selects the historical folds; aging runs with it.
    let aged = ok(&[
        "procedure",
        "run",
        "aging.open_items",
        "--effective-through",
        "2026-04-30",
    ]);
    assert_eq!(text(&doc(&aged), "effective_through"), "2026-04-30");
    // A tracing law runs once its inputs are passed by handle: the round
    // rent is the deposit into 6000; the later rent is a clean inflow, so
    // the lowest intermediate balance never dips below the deposit.
    let traced = ok(&[
        "procedure",
        "run",
        "trace.libr",
        "--effective-through",
        "2026-04-30",
        "--account",
        "6000",
        "--source",
        &round_vid,
    ]);
    let traced_doc = doc(&traced);
    let traced_findings = arr(&traced_doc, "findings");
    assert_eq!(traced_findings.len(), 1, "{traced}");
    assert_eq!(
        traced_findings[0]
            .get("statistic")
            .and_then(|st| int(st, "value")),
        Some(500_000),
        "{traced}"
    );
    // fa-1tvm: --budget caps the run's work. Within it the run reports what
    // the unbudgeted run does; one unit is too few, and the run is refused
    // mid-run with exit 3 and no finding; a zero budget is a usage error.
    let unbudgeted = ok(&["procedure", "run", "jet.round_amounts"]);
    let budgeted = ok(&[
        "procedure",
        "run",
        "jet.round_amounts",
        "--budget",
        "1000000",
    ]);
    assert_eq!(
        arr(&doc(&budgeted), "findings"),
        arr(&doc(&unbudgeted), "findings"),
        "{budgeted}"
    );
    let (code, out) = refused(&["procedure", "run", "jet.round_amounts", "--budget", "1"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("work budget"), "{out}");
    assert!(!out.contains("\"findings\""), "no partial finding: {out}");
    let (code, out) = refused(&["procedure", "run", "jet.round_amounts", "--budget", "0"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("--budget"), "{out}");
    // Planted negatives, each naming the fix.
    let (code, out) = refused(&["procedure", "run", "aging.open_items"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("effective_through"), "{out}");
    let (code, out) = refused(&["procedure", "run", "graph.kiting"]);
    assert_eq!(code, 7, "{out}");
    let denial = doc(&out);
    assert_eq!(
        text(denial.get("refusal").expect("capability refusal"), "code"),
        "FA-REF-011"
    );
    assert!(text(&denial, "fix").contains("--grant reconcile"), "{out}");
    assert!(denial.get("findings").is_none(), "{out}");
    let (code, out) = refused(&[
        "procedure",
        "run",
        "graph.kiting@65535",
        "--grant",
        "reconcile",
        "--grant",
        "privileged",
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("not an available procedure version"), "{out}");
    assert!(out.contains("fa procedure list"), "{out}");
    let (code, out) = refused(&[
        "procedure",
        "run",
        "jet.round_amounts",
        "--param",
        "round_power=two",
    ]);
    assert_eq!(code, 2, "{out}");
    let (code, out) = refused(&[
        "procedure",
        "run",
        "jet.round_amounts",
        "--param",
        "no_such=1",
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("not a registered parameter"), "{out}");
    let (code, out) = refused(&[
        "procedure",
        "run",
        "trace.libr",
        "--effective-through",
        "2026-04-30",
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("account"), "{out}");
    let (code, out) = refused(&[
        "procedure",
        "run",
        "trace.libr",
        "--effective-through",
        "2026-04-30",
        "--account",
        "1000",
        "--source",
        &round_vid,
    ]);
    assert_eq!(code, 2, "a credit to cash is not a deposit into it: {out}");
    assert!(out.contains("source"), "{out}");
    Ok(())
}
/// `fa doctor` (plan §15.3, bead fa-12x slice 2): every check with its
/// status and fix; exit 0 only when none failed, else the first failure's
/// class after the report. A missing book is environment (4) naming `fa
/// book create`; a key file others can read is a warning naming `chmod
/// 600`; registers behind the journal are a warning naming `fa registers
/// advance` (a verified basis is lag, never drift), and triage puts that
/// remedy first in next_actions.
#[test]
fn doctor_reports_every_check_and_its_fix_and_exits_with_the_first_failure() -> std::io::Result<()>
{
    // No book directory at all.
    let (code, out, _) = fa(None, &["doctor", "--json"]);
    assert_eq!(code, 4, "{out}");
    assert!(
        doctor_checks(&out).contains(&("book_dir".into(), "fail".into())),
        "{out}"
    );
    assert_eq!(
        field(out.lines().last().unwrap_or_default(), "class"),
        Some("environment")
    );
    let dir = tmp("doctor")?;
    let missing = dir.join("nowhere");
    let (code, out, _) = fa(Some(&missing), &["doctor", "--json"]);
    assert_eq!(code, 4, "{out}");
    assert!(out.contains("fa book create --name <name> --book"), "{out}");

    // A healthy book: every check ok, in order.
    let (book, ev, dir2) = envelope_book("doctor-book")?;
    let (code, out, err) = fa(Some(&book), &["doctor", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "healthy"), Some("true"), "{out}");
    let checks = doctor_checks(&out);
    assert_eq!(
        checks.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        vec![
            "registries",
            "book_dir",
            "keys",
            "writer_lease",
            "book",
            "symbols",
            "registers",
            "projections",
            "assets",
            "availability",
            "accumulator"
        ],
        "{out}"
    );
    assert!(checks.iter().all(|(_, st)| st == "ok"), "{out}");
    // Human mode: one line per check, the verdict last.
    let (code, human, _) = fa(Some(&book), &["doctor"]);
    assert_eq!(code, 0);
    assert!(human.trim_end().ends_with("healthy"), "{human}");

    // A key file others can read: refused with FA-REF-155, exit 4, and the exact fix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let keys = book.join("book.keys");
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o644))?;
        let (code, out, _) = fa(Some(&book), &["doctor", "--json"]);
        assert_eq!(code, 4, "{out}");
        assert!(
            doctor_checks(&out).contains(&("keys".into(), "fail".into())),
            "{out}"
        );
        assert!(out.contains("FA-REF-155"), "{out}");
        assert!(
            out.contains(&format!("chmod 600 {}", keys.display())),
            "{out}"
        );
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o600))?;
    }

    // Registers behind the journal: materialize March, then post into it.
    let entry = write(
        &dir2,
        "rent.json",
        r#"{"effective_date":"2026-03-05","description":"rent","idempotency_key":"rent-d1","legs":[{"side":"debit","account":"6000","amount":"5.00 USD"},{"side":"credit","account":"1000","amount":"5.00 USD"}]}"#,
    );
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
    };
    ok(&["post", "--intent", &entry, "--evidence", &ev, "--json"]);
    ok(&[
        "registers",
        "materialize",
        "--period",
        "FY2026-P03",
        "--yes",
        "--json",
    ]);
    let more = write(
        &dir2,
        "more.json",
        r#"{"effective_date":"2026-03-06","description":"more rent","idempotency_key":"rent-d2","legs":[{"side":"debit","account":"6000","amount":"7.00 USD"},{"side":"credit","account":"1000","amount":"7.00 USD"}]}"#,
    );
    ok(&["post", "--intent", &more, "--evidence", &ev, "--json"]);
    let (code, out, _) = fa(Some(&book), &["doctor", "--json"]);
    assert_eq!(code, 0, "lag is a warning, not a failure: {out}");
    assert!(
        doctor_checks(&out).contains(&("registers".into(), "warn".into())),
        "{out}"
    );
    assert!(
        out.contains("fa registers advance --period FY2026-P03"),
        "{out}"
    );
    // triage names the same remedy in next_actions, ahead of the routine read.
    let (code, out, _) = fa(Some(&book), &["triage", "--json"]);
    assert_eq!(code, 0, "{out}");
    let line = json::parse(out.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
    let data = line.get("data").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&data, "health"), "ok", "{out}");
    assert_eq!(text(&data, "daemon"), "absent", "{out}");
    let commands: Vec<&str> = arr(&line, "next_actions")
        .iter()
        .map(|n| text(n, "command"))
        .collect();
    assert_eq!(
        commands.first().copied(),
        Some("fa registers advance --period FY2026-P03 --json"),
        "{out}"
    );
    assert_eq!(
        commands.last().copied(),
        Some("fa tb --period FY2026-P03 --json"),
        "{out}"
    );
    // The remedy clears the warning.
    ok(&["registers", "advance", "--period", "FY2026-P03", "--json"]);
    let (code, out, _) = fa(Some(&book), &["doctor", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        doctor_checks(&out).iter().all(|(_, st)| st == "ok"),
        "{out}"
    );
    Ok(())
}

/// `fa triage` and `fa next` (plan §15.3): the book's state and the next
/// command, from a new book through to one ready to post.
#[test]
fn triage_names_the_next_step_from_the_books_state() -> std::io::Result<()> {
    let dir = tmp("triage")?;
    let book = dir.join("book");
    let next_of = |out: &str| -> (String, Vec<String>) {
        let line = json::parse(out.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
        let data = line.get("data").cloned().unwrap_or(Json::Null);
        (
            text(&data, "health").to_string(),
            arr(&line, "next_actions")
                .iter()
                .map(|n| text(n, "command").to_string())
                .collect(),
        )
    };
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Triage Co", "--json"]);
    let (health, next) = next_of(&ok(&["triage", "--json"]));
    assert_eq!(health, "ok");
    // Triage names runnable commands only, never a placeholder (fa-yugf.96,
    // H16): with no accounts, the templates a chart can be installed from.
    assert_eq!(
        next.first().map(String::as_str),
        Some("fa chart templates --json")
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    let (_, next) = next_of(&ok(&["triage", "--json"]));
    assert_eq!(
        next.first().map(String::as_str),
        Some("fa period create --fiscal-year 2026 --json")
    );
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    let (_, next) = next_of(&ok(&["triage", "--json"]));
    let open_first = next.first().map(String::as_str).unwrap_or_default();
    assert!(
        open_first.starts_with("fa period open FY2026-") && open_first.ends_with(" --json"),
        "the first Future period is the one to open: {next:?}"
    );
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let out = ok(&["triage", "--json"]);
    let (_, next) = next_of(&out);
    assert_eq!(
        next,
        vec!["fa tb --period FY2026-P03 --json".to_string()],
        "{out}"
    );
    assert!(out.contains(r#""open_periods":["FY2026-P03"]"#), "{out}");
    // No tick yet: nothing is due (FA-CFG-02).
    for key in ["due_holds", "due_reversals", "blocked_reversals"] {
        assert!(out.contains(&format!(r#""{key}":0"#)), "{key}: {out}");
    }
    // `fa next`: the same first step, as data.
    let out = ok(&["next", "--json"]);
    let d = doc(&out);
    assert_eq!(
        text(&d, "command"),
        "fa tb --period FY2026-P03 --json",
        "{out}"
    );
    assert!(!text(&d, "why").is_empty(), "{out}");
    // Human mode: one summary line.
    let human = ok(&["triage"]);
    assert!(human.contains("FY2026-P03"), "{human}");
    Ok(())
}

/// `fa-os2` (plan §7.1): retail 4-4-5 / 4-5-4 / 5-4-4 and 52/53-week fiscal
/// calendars create 52- and 53-week fiscal years, post and report end-to-end,
/// and invalid book specifications fail before creating the directory or keys.
#[test]
fn retail_and_weekly_52_53_calendars_and_book_create_validation() -> std::io::Result<()> {
    let dir = tmp("retail-calendar")?;

    // Planted negatives: invalid calendar, adjustment_periods > 4, and
    // oversized book name fail with exit 2 and never create the book dir.
    let bad_book = dir.join("never-created");
    for args in [
        vec![
            "book",
            "create",
            "--name",
            "Bad Calendar",
            "--calendar",
            "4-4-5:nearest:funday",
            "--json",
        ],
        vec![
            "book",
            "create",
            "--name",
            "Bad Adj",
            "--adjustment-periods",
            "5",
            "--json",
        ],
        vec![
            "book",
            "create",
            "--name",
            "Bad Conflict",
            "--calendar",
            "4-4-5:nearest:saturday:12",
            "--year-start-month",
            "1",
            "--json",
        ],
    ] {
        let (code, out, err) = fa(Some(&bad_book), &args);
        assert_eq!(code, 2, "args={args:?}\n{out}\n{err}");
        assert!(
            !bad_book.exists(),
            "failed book create must not leave directory or keys: {args:?}"
        );
    }
    let long_name = "N".repeat(257);
    let (code, out, err) = fa(
        Some(&bad_book),
        &["book", "create", "--name", &long_name, "--json"],
    );
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(!bad_book.exists());

    // Positive: 4-4-5 retail calendar with Nearest Saturday in December and 1 adjustment period.
    // FY2025 under Nearest Saturday to Dec 31 ends on Saturday 2026-01-03 (a 53-week year:
    // 2024-12-29 ..= 2026-01-03, where P12 has 6 weeks = 42 days).
    let book = dir.join("retail-book");
    let (code, out, err) = fa(
        Some(&book),
        &[
            "book",
            "create",
            "--name",
            "Retail 445 Co",
            "--calendar",
            "4-4-5:nearest:saturday:12",
            "--adjustment-periods",
            "1",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, info_out, err) = fa(Some(&book), &["book", "info", "--json"]);
    assert_eq!(code, 0, "{info_out}\n{err}");
    let info = doc(&info_out);
    assert_eq!(text(&info, "calendar"), "fiscal");

    let (code, out, err) = fa(
        Some(&book),
        &["period", "create", "--fiscal-year", "2025", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let created = doc(&out);
    assert_eq!(arr(&created, "periods").len(), 15, "{out}");

    let (code, list_out, err) = fa(Some(&book), &["period", "list", "--json"]);
    assert_eq!(code, 0, "{list_out}\n{err}");
    let periods = doc(&list_out);
    let list = arr(&periods, "periods");
    assert_eq!(list.len(), 15, "{periods:?}");
    let p01 = &list[0];
    assert_eq!(text(p01, "code"), "FY2025-P01");
    assert_eq!(text(p01, "start"), "2024-12-29");
    assert_eq!(text(p01, "end"), "2025-01-26");
    let p12 = &list[11];
    assert_eq!(text(p12, "code"), "FY2025-P12");
    assert_eq!(text(p12, "start"), "2025-11-23");
    assert_eq!(text(p12, "end"), "2026-01-04");
    let adj = &list[13];
    assert_eq!(text(adj, "code"), "FY2025-A1");
    assert_eq!(text(adj, "start"), "2026-01-03");
    assert_eq!(text(adj, "end"), "2026-01-04");

    // Post in the 53rd week (2026-01-02 falls into FY2025-P12) and run Trial Balance.
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","leaf":true,"unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart, "--json"]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "open", "FY2025-P12", "--json"]).0,
        0
    );
    let ev = source_doc(&dir, &book);
    let entry = write(
        &dir,
        "entry.json",
        r#"{"effective_date":"2026-01-02","description":"53rd week retail sales","idempotency_key":"wk53-1","legs":[{"side":"debit","account":"1000","amount":"530.00 USD"},{"side":"credit","account":"4000","amount":"530.00 USD"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &entry, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains(r#""period":"FY2025-P12""#), "{out}");

    let tb = report(&book, &["tb", "--period", "FY2025-P12", "--json"]);
    assert!(tb.contains(r#""effective_through":"2026-01-03""#), "{tb}");
    assert!(tb.contains(r#""530.00 USD""#), "{tb}");

    // Also verify 52-53 week calendar (13x4) via CLI.
    let wk_book = dir.join("weekly-book");
    let (code, out, err) = fa(
        Some(&wk_book),
        &[
            "book",
            "create",
            "--name",
            "Weekly 52-53 Co",
            "--calendar",
            "52-53:last:friday:12",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, out, err) = fa(
        Some(&wk_book),
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(arr(&doc(&out), "periods").len(), 16, "{out}");
    Ok(())
}

/// fa-94qd (plan §7.2 `Custom`): a custom calendar's declared years, a short
/// first year and a thirteen-period year of four-week periods, post and
/// close on the real binary; an undeclared year is refused, and malformed
/// period lists never create the book.
#[test]
fn a_custom_thirteen_period_calendar_posts_and_closes() -> std::io::Result<()> {
    use fa_time::DateDay;
    let dir = tmp("custom-calendar")?;
    let day = |y, m, d| DateDay::from_ymd(y, m, d).expect("a day");
    let year_json = |fy: i32, spans: &[(DateDay, DateDay)]| {
        let periods: Vec<String> = spans
            .iter()
            .map(|(s, e)| format!(r#"{{"start":"{}","end":"{}"}}"#, s.render(), e.render()))
            .collect();
        format!(
            r#"{{"fiscal_year":{fy},"periods":[{}]}}"#,
            periods.join(",")
        )
    };
    let stub = [
        (day(2025, 11, 1), day(2025, 11, 30)),
        (day(2025, 12, 1), day(2026, 1, 3)),
    ];
    let mut thirteen = Vec::new();
    let mut start = day(2026, 1, 4);
    for _ in 0..13 {
        let end = start.add_days(27).expect("a day");
        thirteen.push((start, end));
        start = end.succ().expect("a day");
    }
    let periods = |years: &[String]| format!(r#"{{"years":[{}]}}"#, years.join(","));

    // Planted negatives: each fails with exit 2 and never creates the book.
    let bad_book = dir.join("never-created");
    let mut overlapping = thirteen.clone();
    overlapping[5].0 = overlapping[4].1;
    let mut gapped = thirteen.clone();
    gapped[5].0 = gapped[4].1.succ().expect("a day").succ().expect("a day");
    for (what, text) in [
        (
            "overlapping periods",
            periods(&[year_json(2026, &overlapping)]),
        ),
        ("a gap", periods(&[year_json(2026, &gapped)])),
        (
            "years out of order",
            periods(&[year_json(2026, &thirteen), year_json(2025, &stub)]),
        ),
        ("no years", periods(&[])),
    ] {
        let file = write(&dir, "bad-periods.json", &text);
        let (code, out, err) = fa(
            Some(&bad_book),
            &[
                "book",
                "create",
                "--name",
                "Bad Custom",
                "--calendar",
                "custom",
                "--periods",
                &file,
                "--json",
            ],
        );
        assert_eq!(code, 2, "{what}: {out}\n{err}");
        assert!(!bad_book.exists(), "{what}: nothing created");
    }
    for args in [
        vec![
            "book",
            "create",
            "--name",
            "No List",
            "--calendar",
            "custom",
            "--json",
        ],
        vec![
            "book",
            "create",
            "--name",
            "Not Custom",
            "--periods",
            "periods.json",
            "--json",
        ],
    ] {
        let (code, out, err) = fa(Some(&bad_book), &args);
        assert_eq!(code, 2, "args={args:?}\n{out}\n{err}");
        assert!(!bad_book.exists());
    }

    let book = dir.join("custom-book");
    let file = write(
        &dir,
        "periods.json",
        &periods(&[year_json(2025, &stub), year_json(2026, &thirteen)]),
    );
    let (code, out, err) = fa(
        Some(&book),
        &[
            "book",
            "create",
            "--name",
            "Custom 13 Co",
            "--calendar",
            "custom",
            "--periods",
            &file,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, out, err) = fa(Some(&book), &["calendar", "show", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let shown = doc(&out);
    assert_eq!(text(&shown, "kind"), "custom");
    let declared: Vec<Option<i128>> = arr(&shown, "fiscal_years")
        .iter()
        .map(|y| match y {
            Json::Int(n) => Some(*n),
            _ => None,
        })
        .collect();
    assert_eq!(declared, [Some(2025), Some(2026)], "{out}");

    let (code, out, err) = fa(
        Some(&book),
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let created = doc(&out);
    let codes: Vec<&str> = arr(&created, "periods")
        .iter()
        .map(|p| p.as_str().expect("a period code"))
        .collect();
    assert_eq!(codes.len(), 16, "{out}");
    assert_eq!(codes[12], "FY2026-P13");
    assert_eq!(&codes[13..], ["FY2026-OPEN", "FY2026-A1", "FY2026-CLOSE"]);
    let (code, out, _) = fa(
        Some(&book),
        &["period", "create", "--fiscal-year", "2027", "--json"],
    );
    assert_eq!(code, 2, "an undeclared year: {out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-100"), "{out}");
    assert!(out.contains("2025..=2026"), "{out}");

    // Post into the thirteenth period and close it.
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","leaf":true,"unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart, "--json"]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "open", "FY2026-P13", "--json"]).0,
        0
    );
    let ev = source_doc(&dir, &book);
    let entry = write(
        &dir,
        "entry.json",
        r#"{"effective_date":"2026-12-20","description":"period 13 sales","idempotency_key":"p13-1","legs":[{"side":"debit","account":"1000","amount":"1300.00 USD"},{"side":"credit","account":"4000","amount":"1300.00 USD"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &entry, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains(r#""period":"FY2026-P13""#), "{out}");
    // A date past the last declared year resolves to no period: the same
    // law refusal as any unresolvable date (exit 3), never a foundation
    // failure (exit 5), and nothing is written.
    let (_, before, _) = fa(Some(&book), &["book", "info", "--json"]);
    let undeclared = write(
        &dir,
        "undeclared.json",
        r#"{"effective_date":"2027-03-01","description":"after the calendar","idempotency_key":"undeclared-1","legs":[{"side":"debit","account":"1000","amount":"1.00 USD"},{"side":"credit","account":"4000","amount":"1.00 USD"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &undeclared, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-020"), "{out}");
    assert!(out.contains("outside every fiscal year"), "{out}");
    let (_, after, _) = fa(Some(&book), &["book", "info", "--json"]);
    let known_at = |line: &str| {
        robot_line(line)
            .get("coordinate")
            .and_then(|coordinate| coordinate.get("known_at"))
            .cloned()
    };
    assert!(known_at(&before).is_some(), "{before}");
    assert_eq!(known_at(&after), known_at(&before), "{after}");
    let tb = report(&book, &["tb", "--period", "FY2026-P13", "--json"]);
    assert!(tb.contains(r#""effective_through":"2027-01-02""#), "{tb}");
    assert!(tb.contains(r#""1300.00 USD""#), "{tb}");
    let (code, out, err) = fa(
        Some(&book),
        &[
            "period",
            "close",
            "FY2026-P13",
            "--reason",
            "Scheduled",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    Ok(())
}

/// Retains the euro's rate of one day, in hundredths of a dollar, and returns
/// its `D:<oid>` with the event that recorded it.
fn euro_rate(book: &Path, dir: &Path, date: &str, hundredths: u32) -> (String, String) {
    let quote = write(
        dir,
        &format!("spot-{date}.json"),
        &format!(
            r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{hundredths}","rate_den":"100","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1767225600000000000,"purpose":"spot_close","source":"ECB reference rate"}}"#
        ),
    );
    let (code, out, err) = fa(
        Some(book),
        &["fx", "rate", "add", "--from-json", &quote, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let oid = field(&out, "oid").expect("rate oid");
    (format!("D:{oid}"), out)
}

/// The intent field that values a euro entry of `date` at 1.10 USD.
fn euro_value(book: &Path, dir: &Path, date: &str) -> String {
    let (rate, _) = euro_rate(book, dir, date, 110);
    format!(r#""fx":{{"law":"SpotClose","rates":["{rate}"]}}"#)
}

/// fa-thp + fa-waow (plan §4.4, FA-INV-02.unit-version): `fa unit add` and
/// `fa unit version` journal immutable unit definitions and exact
/// `ExactPowerOfTen` precision cutovers; posting a superseded unit version
/// on/after cutover refuses `FA-REF-214`; historical pre-cutover trial
/// balances replay byte-for-byte unchanged; and a spanning stock trial
/// balance folds `EUR@v0 + EUR@v1` losslessly into exact scale-4 `EUR@v1`.
#[test]
fn unit_add_version_cutover_and_spanning_trial_balance_fold_end_to_end() -> std::io::Result<()> {
    let dir = tmp("unit-evolution-e2e")?;
    let book = dir.join("book");
    assert_eq!(
        fa(
            Some(&book),
            &["book", "create", "--name", "Precision Co", "--json"]
        )
        .0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"EUR"},
            {"code":"1400","name":"Bullion","type":"Asset","leaf":true,"unit":"any"},
            {"code":"3000","name":"Capital","type":"Equity","leaf":true,"unit":"any"},
            {"code":"3100","name":"Retained Earnings","type":"Equity","leaf":true,"unit":"EUR"},
            {"code":"4000","name":"Revenue","type":"Revenue","leaf":true,"unit":"EUR"}
        ]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart, "--json"]).0, 0);
    assert_eq!(
        fa(
            Some(&book),
            &["period", "create", "--fiscal-year", "2026", "--json"]
        )
        .0,
        0
    );
    for p in ["FY2026-P03", "FY2026-P04"] {
        assert_eq!(fa(Some(&book), &["period", "open", p, "--json"]).0, 0);
    }
    let ev = source_doc(&dir, &book);

    // The year-end close needs every sale's value in the book's own USD.
    let spot = |date: &str, hundredths: u32| -> String {
        let (rate, _) = euro_rate(&book, &dir, date, hundredths);
        format!(r#""fx":{{"law":"SpotClose","rates":["{rate}"]}}"#)
    };

    // 1. Historical March entry in EUR@v0 (100.00 EUR) on a USD-base book.
    let march_rate = spot("2026-03-15", 110);
    let march_intent = write(
        &dir,
        "march.json",
        &format!(
            r#"{{"effective_date":"2026-03-15","description":"march sale","idempotency_key":"m-1",{march_rate},"legs":[{{"side":"debit","account":"1000","amount":"100.00 EUR"}},{{"side":"credit","account":"4000","amount":"100.00 EUR"}}]}}"#
        ),
    );
    let (code, out, err) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &march_intent,
            "--evidence",
            &ev,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let march_tb_before = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    let march_before_seq = int(&doc(&march_tb_before), "known_at")
        .expect("march known_at")
        .to_string();

    // 2. Register a new custom commodity unit `XAU` at scale 6 + idempotent retry.
    let (code, out, err) = fa(
        Some(&book),
        &[
            "unit",
            "add",
            "XAU",
            "--scale",
            "6",
            "--kind",
            "commodity",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("unit_registered"), "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(false)));
    let (code, retry_out, err) = fa(
        Some(&book),
        &[
            "unit",
            "add",
            "XAU",
            "--scale",
            "6",
            "--kind",
            "commodity",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{retry_out}\n{err}");
    assert_eq!(
        doc(&retry_out).get("already_recorded"),
        Some(&Json::Bool(true))
    );

    // 2b. Currency registration with --iso-code and all --iso-code usage guards (#52290).
    let (code, nzd_out, err) = fa(
        Some(&book),
        &[
            "unit",
            "add",
            "NZD",
            "--scale",
            "2",
            "--kind",
            "currency",
            "--iso-code",
            "554",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{nzd_out}\n{err}");
    assert_eq!(
        field(&nzd_out, "event"),
        Some("unit_registered"),
        "{nzd_out}"
    );
    let nzd_data = doc(&nzd_out);
    let nzd_unit = nzd_data.get("unit").expect("unit object");
    assert_eq!(int(nzd_unit, "iso4217"), Some(554), "{nzd_out}");

    let (code, missing_iso, _) = fa(
        Some(&book),
        &[
            "unit", "add", "SGD", "--scale", "2", "--kind", "currency", "--json",
        ],
    );
    assert_eq!(code, 2, "{missing_iso}");
    assert!(missing_iso.contains("--iso-code"), "{missing_iso}");

    let (code, commodity_iso, _) = fa(
        Some(&book),
        &[
            "unit",
            "add",
            "XAG",
            "--scale",
            "6",
            "--kind",
            "commodity",
            "--iso-code",
            "554",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{commodity_iso}");

    let (code, bad_iso, _) = fa(
        Some(&book),
        &[
            "unit",
            "add",
            "SGD",
            "--scale",
            "2",
            "--kind",
            "currency",
            "--iso-code",
            "abc",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{bad_iso}");

    // 3. Non-power-of-ten law and non-increasing scale are refused with exit 2.
    let (code, bad_law, _) = fa(
        Some(&book),
        &[
            "unit",
            "version",
            "EUR",
            "--scale",
            "4",
            "--effective-from",
            "2026-04-01",
            "--law",
            "Redenominate",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{bad_law}");
    assert!(bad_law.contains("ExactPowerOfTen"), "{bad_law}");

    let (code, bad_scale, _) = fa(
        Some(&book),
        &[
            "unit",
            "version",
            "EUR",
            "--scale",
            "2",
            "--effective-from",
            "2026-04-01",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{bad_scale}");

    // 4. Version non-base EUR -> EUR@v1 (scale 4) effective 2026-04-01 under ExactPowerOfTen + retry.
    let (code, out, err) = fa(
        Some(&book),
        &[
            "unit",
            "version",
            "EUR",
            "--scale",
            "4",
            "--effective-from",
            "2026-04-01",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("unit_versioned"), "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(false)));
    let (code, retry_ver, err) = fa(
        Some(&book),
        &[
            "unit",
            "version",
            "EUR",
            "--scale",
            "4",
            "--effective-from",
            "2026-04-01",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{retry_ver}\n{err}");
    assert_eq!(
        doc(&retry_ver).get("already_recorded"),
        Some(&Json::Bool(true))
    );

    // 5. `fa unit list --book` lists XAU, EUR@v0, EUR@v1 and the cutover.
    let (code, list_out, err) = fa(Some(&book), &["unit", "list", "--json"]);
    assert_eq!(code, 0, "{list_out}\n{err}");
    assert_eq!(field(&list_out, "event"), Some("units"), "{list_out}");
    let list_data = doc(&list_out);
    assert!(
        arr(&list_data, "units")
            .iter()
            .any(|u| text(u, "code") == "XAU" && int(u, "scale") == Some(6)),
        "{list_out}"
    );
    assert!(
        arr(&list_data, "units")
            .iter()
            .any(|u| text(u, "code") == "EUR"
                && int(u, "version") == Some(1)
                && int(u, "scale") == Some(4)),
        "{list_out}"
    );
    let cutovers = arr(&list_data, "cutovers");
    assert_eq!(cutovers.len(), 1, "{list_out}");
    assert_eq!(text(&cutovers[0], "from_unit"), "EUR@v0");
    assert_eq!(text(&cutovers[0], "to_unit"), "EUR@v1");
    assert_eq!(text(&cutovers[0], "effective_from"), "2026-04-01");
    assert_eq!(text(&cutovers[0], "law"), "ExactPowerOfTen");

    // 6. Post in newly added unit XAU succeeds.
    let xau_intent = write(
        &dir,
        "xau.json",
        r#"{"effective_date":"2026-04-02","description":"gold contribution","idempotency_key":"xau-1","legs":[{"side":"debit","account":"1400","amount":"10.000000 XAU"},{"side":"credit","account":"3000","amount":"10.000000 XAU"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &xau_intent, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");

    // 7. Posting EUR@v0 on/after 2026-04-01 is refused with FA-REF-214.
    let old_eur_intent = write(
        &dir,
        "old-eur.json",
        r#"{"effective_date":"2026-04-05","description":"stale scale","idempotency_key":"old-1","legs":[{"side":"debit","account":"1000","amount":"50.00 EUR@v0"},{"side":"credit","account":"4000","amount":"50.00 EUR@v0"}]}"#,
    );
    let (code, refused_out, _) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &old_eur_intent,
            "--evidence",
            &ev,
            "--json",
        ],
    );
    assert_eq!(code, 3, "{refused_out}");
    assert_eq!(
        field(&refused_out, "refusal_id"),
        Some("FA-REF-214"),
        "{refused_out}"
    );
    assert!(refused_out.contains("EUR@v1"), "{refused_out}");

    // 8. Posting EUR@v1 on 2026-04-05 into EUR single-unit accounts succeeds.
    let april_rate = spot("2026-04-05", 120);
    let new_eur_intent = write(
        &dir,
        "new-eur.json",
        &format!(
            r#"{{"effective_date":"2026-04-05","description":"april precision sale","idempotency_key":"a-1",{april_rate},"legs":[{{"side":"debit","account":"1000","amount":"50.1234 EUR@v1"}},{{"side":"credit","account":"4000","amount":"50.1234 EUR@v1"}}]}}"#
        ),
    );
    let (code, out, err) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &new_eur_intent,
            "--evidence",
            &ev,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");

    // 9. Historical March TB at its pre-evolution known_at replays identically
    // (same amounts, same `"100.00 EUR"` spelling, null unit_conversions).
    let march_tb_after = report(
        &book,
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &march_before_seq,
            "--json",
        ],
    );
    assert_eq!(
        doc(&march_tb_after).get("rows"),
        doc(&march_tb_before).get("rows"),
        "historical March TB must remain byte-for-byte invariant:\nbefore={march_tb_before}\nafter={march_tb_after}"
    );
    assert_eq!(
        doc(&march_tb_after).get("unit_conversions"),
        Some(&Json::Null),
        "{march_tb_after}"
    );

    // 10. Spanning stock TB through April folds 100.00 EUR@v0 + 50.1234 EUR@v1
    // losslessly into exact 150.1234 EUR@v1 under ExactPowerOfTen.
    let april_tb = report(&book, &["tb", "--period", "FY2026-P04", "--json"]);
    let april_data = doc(&april_tb);
    assert_eq!(
        april_data.get("balanced"),
        Some(&Json::Bool(true)),
        "{april_tb}"
    );
    let cash_row = arr(&april_data, "rows")
        .iter()
        .find(|r| text(r, "code") == "1000")
        .expect("cash row");
    assert_eq!(text(cash_row, "debits"), "150.1234 EUR@v1", "{april_tb}");
    let conversions = arr(&april_data, "unit_conversions");
    assert_eq!(conversions.len(), 1, "{april_tb}");
    assert_eq!(text(&conversions[0], "from_unit"), "EUR@v0");
    assert_eq!(text(&conversions[0], "to_unit"), "EUR@v1");
    assert_eq!(text(&conversions[0], "factor"), "100");
    assert_eq!(text(&conversions[0], "law"), "ExactPowerOfTen");
    assert_eq!(text(&conversions[0], "effective_from"), "2026-04-01");

    // 11. Year-end close review across the EUR@v0 -> EUR@v1 cutover renders
    // each residual in its exact native unit (`-100.00 EUR@v0` and
    // `-50.1234 EUR@v1`, never mislabeling v1 mantissas as `EUR@v0`) beside
    // its recorded value: 100.00 at 1.10, and 50.1234 at 1.20 to the cent.
    let (code, out, err) = fa(Some(&book), &["period", "open", "FY2026-CLOSE", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, out, err) = fa(
        Some(&book),
        &[
            "close",
            "map",
            "--route",
            "4000:3100",
            "--effective-from",
            "2026-01-01",
            "--key",
            "routes-2026",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let wp_path = write(
        &dir,
        "close-wp.txt",
        "Year-end closing workpaper across EUR@v0 and EUR@v1",
    );
    let (code, wp_out, err) = fa(
        Some(&book),
        &[
            "document",
            "add",
            &wp_path,
            "--kind",
            "Workpaper",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{wp_out}\n{err}");
    let close_ev = text(&doc(&wp_out), "oid").to_string();
    let (code, close_review, err) = fa(
        Some(&book),
        &[
            "close",
            "year-end",
            "--fiscal-year",
            "2026",
            "--period",
            "FY2026-CLOSE",
            "--key",
            "ye-2026-review",
            "--evidence",
            &close_ev,
            "--review-only",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{close_review}\n{err}");
    assert_eq!(
        field(&close_review, "event"),
        Some("closing_reviewed"),
        "{close_review}"
    );
    let close_data = doc(&close_review);
    let close_residuals = arr(&close_data, "residuals");
    assert_eq!(close_residuals.len(), 2, "{close_review}");
    let v0_res = close_residuals
        .iter()
        .find(|r| text(r, "net") == "-100.00 EUR@v0")
        .unwrap_or_else(|| panic!("missing EUR@v0 residual: {close_review}"));
    assert_eq!(text(v0_res, "base_net"), "-110.00 USD", "{close_review}");
    let v1_res = close_residuals
        .iter()
        .find(|r| text(r, "net") == "-50.1234 EUR@v1")
        .unwrap_or_else(|| panic!("missing EUR@v1 residual: {close_review}"));
    assert_eq!(text(v1_res, "base_net"), "-60.15 USD", "{close_review}");

    let (code, close_plan, err) = fa(
        Some(&book),
        &[
            "close",
            "year-end",
            "--fiscal-year",
            "2026",
            "--period",
            "FY2026-CLOSE",
            "--key",
            "ye-2026-plan",
            "--evidence",
            &close_ev,
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{close_plan}\n{err}");
    assert_eq!(field(&close_plan, "event"), Some("plan"), "{close_plan}");
    let plan_data = doc(&close_plan);
    let plan_legs = arr(&plan_data, "legs");
    assert_eq!(plan_legs.len(), 4, "{close_plan}");
    assert!(
        plan_legs
            .iter()
            .any(|l| text(l, "account") == "4000" && text(l, "amount") == "100.00 EUR@v0"),
        "{close_plan}"
    );
    assert!(
        plan_legs
            .iter()
            .any(|l| text(l, "account") == "4000" && text(l, "amount") == "50.1234 EUR@v1"),
        "{close_plan}"
    );
    Ok(())
}

#[test]
fn bare_unit_code_resolves_by_effective_date_across_post_invoice_and_tb() -> std::io::Result<()> {
    let dir = tmp("bare-unit-date-resolution")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Date-Resolved Units Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"EUR"},
            {"code":"1200","name":"Accounts Receivable","type":"Asset","unit":"EUR"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"EUR"}
        ]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    ok(&["period", "open", "FY2026-P04"]);
    let ev = source_doc(&dir, &book);

    // Schedule precision upgrade EUR@v0 (scale 2) -> EUR@v1 (scale 4) effective
    // 2026-04-01 BEFORE posting March entries, so bare "EUR" in March MUST
    // resolve to EUR@v0 while bare "EUR" in April MUST resolve to EUR@v1.
    ok(&[
        "unit",
        "version",
        "EUR",
        "--scale",
        "4",
        "--effective-from",
        "2026-04-01",
        "--law",
        "ExactPowerOfTen",
        "--key",
        "ver-eur-v1",
    ]);

    // A day's rate means the version its postings mean, although the newer one
    // is registered already, and says so.
    let rate = |date: &str, version: &str| -> String {
        let (oid, recorded) = euro_rate(&book, &dir, date, 110);
        assert_eq!(field(&recorded, "quote_unit"), Some(version), "{recorded}");
        oid
    };
    let fx = |oid: String| format!(r#""fx":{{"law":"SpotClose","rates":["{oid}"]}}"#);

    // 1. Bare "EUR" on 2026-03-20 (before cutover) posts cleanly as EUR@v0.
    let mar_post = write(
        &dir,
        "mar-post.json",
        &format!(
            r#"{{"effective_date":"2026-03-20","idempotency_key":"mar-bare-eur","legs":[{{"side":"debit","account":"1000","amount":"100.00 EUR"}},{{"side":"credit","account":"4000","amount":"100.00 EUR"}}],"description":"March bare EUR",{}}}"#,
            fx(rate("2026-03-20", "EUR@v0"))
        ),
    );
    let posted_mar = ok(&["post", "--intent", &mar_post, "--evidence", &ev]);
    assert_eq!(field(&posted_mar, "event"), Some("posted"), "{posted_mar}");

    // 2. Typed `fa invoice` on 2026-03-22 with bare "EUR" posts cleanly as EUR@v0.
    let party = write(
        &dir,
        "cust-1.json",
        r#"{"code":"CUST-1","kind":"Customer","name":"Customer One"}"#,
    );
    ok(&["party", "add", &party]);
    let mar_rate = rate("2026-03-22", "EUR@v0");
    let mar_inv = ok(&[
        "invoice",
        "--party",
        "CUST-1",
        "--number",
        "INV-MAR-1",
        "--date",
        "2026-03-22",
        "--receivable",
        "1200",
        "--revenue",
        "4000",
        "--line",
        "qty=2 unit_price=\"25.00 EUR\" item=Widget",
        "--fx-rate",
        &mar_rate,
        "--evidence",
        &ev,
    ]);
    assert_eq!(field(&mar_inv, "event"), Some("posted"), "{mar_inv}");

    // 3. Bare "50.1234 EUR" on 2026-03-25 (before cutover) resolves to EUR@v0
    // (scale 2) and is refused with exit 2 (ExceedsScale) rather than silently
    // jumping to EUR@v1.
    let mar_overscale = write(
        &dir,
        "mar-overscale.json",
        r#"{"effective_date":"2026-03-25","idempotency_key":"mar-overscale","legs":[{"side":"debit","account":"1000","amount":"50.1234 EUR"},{"side":"credit","account":"4000","amount":"50.1234 EUR"}],"description":"March 4dp bare EUR"}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &mar_overscale,
            "--evidence",
            &ev,
            "--json",
        ],
    );
    assert_eq!(
        code, 2,
        "4dp bare EUR before cutover must refuse exit 2: {out}\n{err}"
    );

    // 4. Bare "50.1234 EUR" on 2026-04-05 (after cutover) resolves to EUR@v1.
    let apr_post = write(
        &dir,
        "apr-post.json",
        &format!(
            r#"{{"effective_date":"2026-04-05","idempotency_key":"apr-bare-eur","legs":[{{"side":"debit","account":"1000","amount":"50.1234 EUR"}},{{"side":"credit","account":"4000","amount":"50.1234 EUR"}}],"description":"April bare EUR",{}}}"#,
            fx(rate("2026-04-05", "EUR@v1"))
        ),
    );
    let posted_apr = ok(&["post", "--intent", &apr_post, "--evidence", &ev]);
    assert_eq!(field(&posted_apr, "event"), Some("posted"), "{posted_apr}");

    // 5. Typed `fa invoice` on 2026-04-06 with bare 4dp "EUR" posts cleanly as EUR@v1.
    let apr_rate = rate("2026-04-06", "EUR@v1");
    let apr_inv = ok(&[
        "invoice",
        "--party",
        "CUST-1",
        "--number",
        "INV-APR-1",
        "--date",
        "2026-04-06",
        "--receivable",
        "1200",
        "--revenue",
        "4000",
        "--line",
        "qty=1 unit_price=\"12.3456 EUR\" item=Widget",
        "--fx-rate",
        &apr_rate,
        "--evidence",
        &ev,
    ]);
    assert_eq!(field(&apr_inv, "event"), Some("posted"), "{apr_inv}");

    // 6. Explicit `@v0` on/after cutover and `@v1` before cutover STILL refuse
    // with FA-REF-214 UNIT_SUPERSEDED (never silently overridden).
    let bad_v0 = write(
        &dir,
        "explicit-v0-apr.json",
        r#"{"effective_date":"2026-04-07","idempotency_key":"bad-v0","legs":[{"side":"debit","account":"1000","amount":"10.00 EUR@v0"},{"side":"credit","account":"4000","amount":"10.00 EUR@v0"}],"description":"Explicit v0 after cutover"}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &bad_v0, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-214"), "{out}");

    let bad_v1 = write(
        &dir,
        "explicit-v1-mar.json",
        r#"{"effective_date":"2026-03-26","idempotency_key":"bad-v1","legs":[{"side":"debit","account":"1000","amount":"10.0000 EUR@v1"},{"side":"credit","account":"4000","amount":"10.0000 EUR@v1"}],"description":"Explicit v1 before cutover"}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &bad_v1, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-214"), "{out}");

    // 7. Spanning Trial Balance folds March EUR@v0 (100.00 cash + 50.00 AR =
    // 150.00 revenue) + April EUR@v1 (50.1234 cash + 12.3456 AR = 62.4690
    // revenue) into exact EUR@v1 totals (150.1234 cash, 62.3456 AR, 212.4690 rev)
    // naming ExactPowerOfTen.
    let tb = ok(&["tb", "--as-of", "2026-04-30"]);
    let tb_data = doc(&tb);
    let tb_rows = arr(&tb_data, "rows");
    let cash = tb_rows
        .iter()
        .find(|r| text(r, "code") == "1000")
        .unwrap_or_else(|| panic!("missing folded 1000 row: {tb}"));
    assert_eq!(text(cash, "debits"), "150.1234 EUR@v1", "{tb}");
    let ar = tb_rows
        .iter()
        .find(|r| text(r, "code") == "1200")
        .unwrap_or_else(|| panic!("missing folded 1200 row: {tb}"));
    assert_eq!(text(ar, "debits"), "62.3456 EUR@v1", "{tb}");
    let rev = tb_rows
        .iter()
        .find(|r| text(r, "code") == "4000")
        .unwrap_or_else(|| panic!("missing folded 4000 row: {tb}"));
    assert_eq!(text(rev, "credits"), "212.4690 EUR@v1", "{tb}");
    let conversions = arr(&tb_data, "unit_conversions");
    assert_eq!(conversions.len(), 1, "{tb}");
    assert_eq!(text(&conversions[0], "law"), "ExactPowerOfTen", "{tb}");
    assert_eq!(text(&conversions[0], "from_unit"), "EUR@v0", "{tb}");
    assert_eq!(text(&conversions[0], "to_unit"), "EUR@v1", "{tb}");
    assert_eq!(text(&conversions[0], "factor"), "100", "{tb}");
    Ok(())
}

#[test]
fn dated_obligation_and_versioned_account_bounds_respect_unit_evolution() -> Result<(), String> {
    let dir = tmp("fa-unit-obligation-bounds").map_err(|e| e.to_string())?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Obligation Bounds Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"6000","name":"Expense","type":"Expense","unit":"EUR"}
        ]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    ok(&["period", "open", "FY2026-P04"]);
    let ev = source_doc(&dir, &book);

    // Register EUR@v1 (scale 4) effective 2026-04-01 before opening an EUR@v0
    // payable account with a 500.00 ceiling.
    ok(&[
        "unit",
        "version",
        "EUR",
        "--scale",
        "4",
        "--effective-from",
        "2026-04-01",
        "--law",
        "ExactPowerOfTen",
        "--key",
        "ver-eur-v1",
    ]);

    // Opening an EUR@v0 account with upper_bound "500.00" MUST parse at EUR@v0's
    // scale (2 -> 50,000), NOT silently 100x-scale at EUR@v1's scale (4 -> 5,000,000).
    let ap_acct = write(
        &dir,
        "ap-2000.json",
        r#"{"code":"2000","name":"Accounts Payable","type":"Liability","unit":"EUR@v0","lower_bound":"0.00","upper_bound":"500.00"}"#,
    );
    ok(&[
        "chart",
        "open",
        &ap_acct,
        "--opened",
        "2026-01-01",
        "--key",
        "open-2000",
    ]);

    // Posting 200.00 EUR pre-cutover with bare-unit obligation_maturity
    // installments MUST resolve both leg and installment to EUR@v0 and succeed.
    let ok_ob = write(
        &dir,
        "mar-payable.json",
        &format!(
            r#"{{"effective_date":"2026-03-20","idempotency_key":"mar-ap-200","legs":[{{"side":"debit","account":"6000","amount":"200.00 EUR"}},{{"side":"credit","account":"2000","amount":"200.00 EUR"}}],"obligation_maturity":[{{"ordinal":1,"status":"contractual","installments":[{{"due_date":"2026-04-15","amount":"200.00 EUR"}}]}}],"description":"March payable with obligation maturity",{}}}"#,
            euro_value(&book, &dir, "2026-03-20")
        ),
    );
    let posted = ok(&["post", "--intent", &ok_ob, "--evidence", &ev]);
    assert_eq!(field(&posted, "event"), Some("posted"), "{posted}");

    // Posting another 400.00 EUR brings AP to 600.00 > 500.00 upper_bound and
    // MUST be refused with FA-REF-091 naming 500.00 EUR@v0 (proving upper_bound
    // was NOT silently 100x-scaled to 50000.00 EUR@v0).
    let over_cap = write(
        &dir,
        "mar-payable-over.json",
        &format!(
            r#"{{"effective_date":"2026-03-21","idempotency_key":"mar-ap-over","legs":[{{"side":"debit","account":"6000","amount":"400.00 EUR"}},{{"side":"credit","account":"2000","amount":"400.00 EUR"}}],"description":"Exceeds 500.00 EUR@v0 ceiling",{}}}"#,
            euro_value(&book, &dir, "2026-03-21")
        ),
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &over_cap, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-091"), "{out}");
    assert!(out.contains("above the upper bound 500.00 EUR@v0"), "{out}");
    Ok(())
}

#[test]
fn pre_cutover_certified_reports_and_historical_reads_replay_identically_after_unit_version()
-> Result<(), String> {
    let dir = tmp("fa-unit-replay-invariance").map_err(|e| e.to_string())?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Replay Invariance Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"EUR"},
            {"code":"3000","name":"Capital","type":"Equity","unit":"EUR"}
        ]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    ok(&["period", "open", "FY2026-P04"]);
    let ev = source_doc(&dir, &book);

    let post_file = write(
        &dir,
        "mar-cap.json",
        &format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"mar-cap-100","legs":[{{"side":"debit","account":"1000","amount":"100.00 EUR"}},{{"side":"credit","account":"3000","amount":"100.00 EUR"}}],"description":"March capital contribution",{}}}"#,
            euro_value(&book, &dir, "2026-03-15")
        ),
    );
    let posted = ok(&["post", "--intent", &post_file, "--evidence", &ev]);
    let seq_before = int(&doc(&posted), "recorded_at").expect("recorded_at");
    let seq_before_str = seq_before.to_string();

    // Certify TB, ExplainBalance, OpenItems, and BalanceSheet BEFORE `unit version EUR`.
    let mut certified: Vec<(&str, String, String)> = Vec::new();
    for (label, argv) in [
        ("tb", vec!["tb", "--period", "FY2026-P03", "--certify"]),
        (
            "explain",
            vec![
                "explain",
                "balance",
                "1000",
                "--period",
                "FY2026-P03",
                "--certify",
            ],
        ),
        (
            "open-items",
            vec!["open-items", "--account", "1000", "--certify"],
        ),
        (
            "balance-sheet",
            vec![
                "statement",
                "balance-sheet",
                "--for",
                "FY2026-P03",
                "--certify",
            ],
        ),
    ] {
        let out = ok(&argv);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{label}: {out}");
        assert!(lines[0].contains("100.00 EUR"), "{label}: {}", lines[0]);
        assert!(!lines[0].contains("EUR@v0"), "{label}: {}", lines[0]);
        let oid = text(&doc(lines[1]), "oid").to_string();
        certified.push((label, format!("{}\n", lines[0]), oid));
    }

    // Now evolve non-base EUR from scale 2 (v0) -> scale 4 (v1) effective 2026-04-01.
    ok(&[
        "unit",
        "version",
        "EUR",
        "--scale",
        "4",
        "--effective-from",
        "2026-04-01",
        "--law",
        "ExactPowerOfTen",
        "--key",
        "ver-eur-v1",
    ]);

    // 1. Every pre-cutover certificate MUST replay byte-for-byte identically
    //    (still rendering "100.00 EUR", never leaking later "EUR@v0").
    for (label, original, oid) in &certified {
        let replayed = ok(&["replay", &format!("C:{oid}")]);
        assert_eq!(
            replayed, *original,
            "{label} replay drifted after unit version"
        );
    }

    // 2. Historical `fa statement balance-sheet --as-known-at <seq_before>`
    //    MUST preserve "100.00 EUR" spelling (no "EUR@v0" leak).
    let hist_bs = ok(&[
        "statement",
        "balance-sheet",
        "--for",
        "FY2026-P03",
        "--as-known-at",
        &seq_before_str,
    ]);
    assert!(hist_bs.contains("100.00 EUR"), "{hist_bs}");
    assert!(!hist_bs.contains("EUR@v0"), "{hist_bs}");

    // 3. Historical `fa explain register 1000 --unit EUR --as-known-at <seq_before>`
    //    MUST resolve `--unit EUR` to EUR@v0 (returning the 100.00 EUR cell, not
    //    empty `[]`) and render "100.00 EUR" without "EUR@v0".
    let hist_ex = ok(&[
        "explain",
        "register",
        "1000",
        "--period",
        "FY2026-P03",
        "--unit",
        "EUR",
        "--as-known-at",
        &seq_before_str,
    ]);
    let ex_doc = doc(&hist_ex);
    let ex_cells = arr(&ex_doc, "cells");
    assert_eq!(ex_cells.len(), 1, "{hist_ex}");
    assert_eq!(text(&ex_cells[0], "debits"), "100.00 EUR", "{hist_ex}");
    assert!(!hist_ex.contains("EUR@v0"), "{hist_ex}");
    Ok(())
}

#[test]
fn gl_summary_roll_forward_detail_and_aging_replay_identically_after_unit_version()
-> Result<(), String> {
    let dir = tmp("unit-ver-gl-replay").map_err(|e| e.to_string())?;
    let book = dir.join("book");
    let ok = |argv: &[&str]| -> String {
        let mut full = argv.to_vec();
        full.push("--json");
        let (code, out, err) = fa(Some(&book), &full);
        assert_eq!(code, 0, "fa {argv:?} failed ({code}): {out}{err}");
        out
    };

    ok(&["book", "create", "--name", "Unit GL Replay Test"]);
    let chart_file = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"10","name":"Assets","type":"Asset","leaf":false,"unit":"EUR"},
            {"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"EUR","parent":"10"},
            {"code":"1200","name":"AR","type":"Asset","leaf":true,"unit":"EUR","parent":"10"},
            {"code":"30","name":"Equity","type":"Equity","leaf":false,"unit":"EUR"},
            {"code":"3000","name":"Capital","type":"Equity","leaf":true,"unit":"EUR","parent":"30"},
            {"code":"40","name":"Revenue","type":"Revenue","leaf":false,"unit":"EUR"},
            {"code":"4000","name":"Sales","type":"Revenue","leaf":true,"unit":"EUR","parent":"40"}
        ]}"#,
    );
    ok(&["chart", "import", &chart_file]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    ok(&["period", "open", "FY2026-P04"]);
    let ev = source_doc(&dir, &book);

    let post_cap = write(
        &dir,
        "mar-cap.json",
        &format!(
            r#"{{"effective_date":"2026-03-10","idempotency_key":"mar-cap-100","legs":[{{"side":"debit","account":"1000","amount":"100.00 EUR"}},{{"side":"credit","account":"3000","amount":"100.00 EUR"}}],"description":"March capital",{}}}"#,
            euro_value(&book, &dir, "2026-03-10")
        ),
    );
    let posted_cap = ok(&["post", "--intent", &post_cap, "--evidence", &ev]);
    let cap_vid = text(&doc(&posted_cap), "vid").to_string();

    let post_ar = write(
        &dir,
        "mar-ar.json",
        &format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"mar-ar-40","legs":[{{"side":"debit","account":"1200","amount":"40.00 EUR"}},{{"side":"credit","account":"4000","amount":"40.00 EUR"}}],"description":"March invoice",{}}}"#,
            euro_value(&book, &dir, "2026-03-15")
        ),
    );
    let posted_ar = ok(&["post", "--intent", &post_ar, "--evidence", &ev]);
    let seq_before = int(&doc(&posted_ar), "recorded_at").expect("recorded_at");
    let seq_before_str = seq_before.to_string();

    // Certify Summary TB, GL Roll-Forward, GL Detail, and GL Aging BEFORE `unit version EUR`.
    let summary_out = ok(&["tb", "--period", "FY2026-P03", "--summary", "--certify"]);
    let summary_lines: Vec<&str> = summary_out.lines().collect();
    assert_eq!(summary_lines.len(), 2, "summary: {summary_out}");
    assert!(summary_lines[0].contains("100.00 EUR"), "{summary_out}");
    assert!(!summary_lines[0].contains("EUR@v0"), "{summary_out}");
    let summary_oid = text(&doc(summary_lines[1]), "oid").to_string();

    let rf_out = ok(&[
        "gl",
        "roll-forward",
        "--account",
        "1000",
        "--unit",
        "EUR",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--label",
        "March lead",
        "--as-known-at",
        &seq_before_str,
        "--certify",
    ]);
    let rf_lines: Vec<&str> = rf_out.lines().collect();
    assert_eq!(rf_lines.len(), 2, "rf: {rf_out}");
    assert!(rf_lines[0].contains("100.00 EUR"), "{rf_out}");
    assert!(!rf_lines[0].contains("EUR@v0"), "{rf_out}");
    let rf_oid = text(&doc(rf_lines[1]), "oid").to_string();
    assert!(
        text(&doc(rf_lines[1]), "replay_command").contains("--unit 'EUR'"),
        "pre-cutover roll-forward replay_command: {}",
        rf_lines[1]
    );

    let gl_out = ok(&[
        "gl",
        "detail",
        "--account",
        "1000",
        "--unit",
        "EUR",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--label",
        "March detail",
        "--as-known-at",
        &seq_before_str,
        "--certify",
    ]);
    let gl_lines: Vec<&str> = gl_out.lines().collect();
    assert_eq!(gl_lines.len(), 2, "gl detail: {gl_out}");
    assert!(gl_lines[0].contains("100.00 EUR"), "{gl_out}");
    assert!(!gl_lines[0].contains("EUR@v0"), "{gl_out}");
    let gl_oid = text(&doc(gl_lines[1]), "oid").to_string();
    assert!(
        text(&doc(gl_lines[1]), "replay_command").contains("--unit 'EUR'"),
        "pre-cutover detail replay_command: {}",
        gl_lines[1]
    );

    let aging_out = ok(&[
        "gl",
        "aging",
        "--account",
        "1200",
        "--as-of",
        "2026-03-31",
        "--as-known-at",
        &seq_before_str,
        "--certify",
    ]);
    let aging_lines: Vec<&str> = aging_out.lines().collect();
    assert_eq!(aging_lines.len(), 2, "aging: {aging_out}");
    assert!(aging_lines[0].contains("40.00 EUR"), "{aging_out}");
    assert!(!aging_lines[0].contains("EUR@v0"), "{aging_out}");
    let aging_oid = text(&doc(aging_lines[1]), "oid").to_string();

    // Evolve non-base EUR from scale 2 (v0) -> scale 4 (v1) effective 2026-04-01.
    let evolved = ok(&[
        "unit",
        "version",
        "EUR",
        "--scale",
        "4",
        "--effective-from",
        "2026-04-01",
        "--law",
        "ExactPowerOfTen",
        "--key",
        "ver-eur-v1",
    ]);
    let evolved_doc = doc(&evolved);
    let post_cutover_seq = int(evolved_doc.get("cutover").expect("cutover"), "recorded_at")
        .expect("unit version recorded_at")
        .to_string();

    // 1. Summary TB replays byte-for-byte identically (still "100.00 EUR", no "EUR@v0").
    let replay_summary = ok(&["replay", &format!("C:{summary_oid}")]);
    assert_eq!(
        replay_summary.lines().next().unwrap_or(""),
        summary_lines[0],
        "summary tb replay drifted after unit version: {replay_summary}"
    );

    // 2. GL Roll-Forward replays byte-for-byte identically BOTH bare and with bound `--view roll-forward --unit EUR`.
    let replay_rf_bare = ok(&["replay", &format!("C:{rf_oid}")]);
    assert_eq!(
        replay_rf_bare.lines().next().unwrap_or(""),
        rf_lines[0],
        "roll-forward bare replay drifted after unit version: {replay_rf_bare}"
    );
    let replay_rf_bound = ok(&[
        "replay",
        &format!("C:{rf_oid}"),
        "--view",
        "roll-forward",
        "--account",
        "1000",
        "--unit",
        "EUR",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--label",
        "March lead",
        "--as-known-at",
        &seq_before_str,
    ]);
    assert_eq!(
        replay_rf_bound.lines().next().unwrap_or(""),
        rf_lines[0],
        "roll-forward bound replay drifted after unit version: {replay_rf_bound}"
    );

    // 3. GL Detail replays byte-for-byte identically with `--view detail --unit EUR --as-known-at <seq_before>`.
    let replay_gl = ok(&[
        "replay",
        &format!("C:{gl_oid}"),
        "--view",
        "detail",
        "--account",
        "1000",
        "--unit",
        "EUR",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--label",
        "March detail",
        "--as-known-at",
        &seq_before_str,
    ]);
    assert_eq!(
        replay_gl.lines().next().unwrap_or(""),
        gl_lines[0],
        "gl detail replay drifted after unit version: {replay_gl}"
    );

    // 4. GL Aging replays byte-for-byte identically after unit version.
    let replay_aging = ok(&["replay", &format!("C:{aging_oid}")]);
    assert_eq!(
        replay_aging.lines().next().unwrap_or(""),
        aging_lines[0],
        "gl aging replay drifted after unit version: {replay_aging}"
    );

    // 5. Live historical `--unit EUR --as-known-at <seq_before>` and `explain entry`
    //    preserve historical EUR@v0 resolution and exact "100.00 EUR" spelling.
    let hist_rf = ok(&[
        "gl",
        "roll-forward",
        "--account",
        "1000",
        "--unit",
        "EUR",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--as-known-at",
        &seq_before_str,
    ]);
    assert!(hist_rf.contains("100.00 EUR"), "{hist_rf}");
    assert!(!hist_rf.contains("EUR@v0"), "{hist_rf}");

    let hist_entry = ok(&[
        "explain",
        "entry",
        &cap_vid,
        "--as-known-at",
        &seq_before_str,
    ]);
    assert!(hist_entry.contains("100.00 EUR"), "{hist_entry}");
    assert!(!hist_entry.contains("EUR@v0"), "{hist_entry}");

    // 6. Post-cutover certification of EUR@v0 emits explicit `--unit 'EUR@v0'` in
    //    `replay_command` so bound replay resolves EUR@v0 instead of EUR@v1.
    let post_rf = ok(&[
        "gl",
        "roll-forward",
        "--account",
        "1000",
        "--unit",
        "EUR@v0",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--label",
        "Post-cutover v0 lead",
        "--as-known-at",
        &post_cutover_seq,
        "--certify",
    ]);
    let post_rf_lines: Vec<&str> = post_rf.lines().collect();
    assert_eq!(post_rf_lines.len(), 2, "post rf: {post_rf}");
    assert!(post_rf_lines[0].contains("100.00 EUR@v0"), "{post_rf}");
    let post_rf_meta = doc(post_rf_lines[1]);
    assert!(
        text(&post_rf_meta, "replay_command").contains("--unit 'EUR@v0'"),
        "post-cutover v0 replay_command must disambiguate EUR@v0: {}",
        post_rf_lines[1]
    );
    let post_rf_oid = text(&post_rf_meta, "oid").to_string();
    let replay_post_rf = ok(&[
        "replay",
        &format!("C:{post_rf_oid}"),
        "--view",
        "roll-forward",
        "--account",
        "1000",
        "--unit",
        "EUR@v0",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--label",
        "Post-cutover v0 lead",
        "--as-known-at",
        &post_cutover_seq,
    ]);
    assert_eq!(
        replay_post_rf.lines().next().unwrap_or(""),
        post_rf_lines[0],
        "post-cutover v0 bound replay drifted: {replay_post_rf}"
    );
    Ok(())
}

/// A USD book whose euro is kept to four places from 2026-03-20 on. In March
/// account 1000 got 100.00 in `EUR@v0` and 50.1234 in `EUR@v1`, account 1200
/// 40.00 in `EUR@v0` alone, and account 1300 nothing.
fn finer_euro_in_mid_march(name: &str) -> std::io::Result<(PathBuf, PathBuf)> {
    let dir = tmp(name)?;
    let book = dir.join("book");
    let ok = |argv: &[&str]| {
        let (code, out, err) = fa(Some(&book), argv);
        assert_eq!(code, 0, "fa {argv:?} failed ({code}): {out}{err}");
    };
    ok(&["book", "create", "--name", "Finer Euro Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"EUR"},
            {"code":"1200","name":"AR","type":"Asset","leaf":true,"unit":"EUR"},
            {"code":"1300","name":"Deposits","type":"Asset","leaf":true,"unit":"EUR"},
            {"code":"3000","name":"Capital","type":"Equity","leaf":true,"unit":"EUR"},
            {"code":"4000","name":"Sales","type":"Revenue","leaf":true,"unit":"EUR"}
        ]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    ok(&[
        "unit",
        "version",
        "EUR",
        "--scale",
        "4",
        "--effective-from",
        "2026-03-20",
        "--law",
        "ExactPowerOfTen",
        "--key",
        "finer-euro",
        "--json",
    ]);
    for (key, date, accounts, amount) in [
        ("capital", "2026-03-05", ["1000", "3000"], "100.00 EUR"),
        ("invoice", "2026-03-10", ["1200", "4000"], "40.00 EUR"),
        ("sale", "2026-03-25", ["1000", "4000"], "50.1234 EUR"),
    ] {
        post_euros(&dir, &book, key, date, accounts, amount);
    }
    Ok((dir, book))
}

/// Debits the first account and credits the second; the entry's vid.
fn post_euros(
    dir: &Path,
    book: &Path,
    key: &str,
    date: &str,
    accounts: [&str; 2],
    amount: &str,
) -> String {
    let [debit, credit] = accounts;
    let evidence = source_doc(dir, book);
    let intent = write(
        dir,
        &format!("{key}.json"),
        &format!(
            r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount}"}},{{"side":"credit","account":"{credit}","amount":"{amount}"}}],"description":"{key}",{}}}"#,
            euro_value(book, dir, date)
        ),
    );
    let argv = [
        "post",
        "--intent",
        &intent,
        "--evidence",
        &evidence,
        "--json",
    ];
    let (code, out, err) = fa(Some(book), &argv);
    assert_eq!(code, 0, "{key}: {out}{err}");
    field(&out, "vid").expect("the entry's vid").to_string()
}

/// fa-nt9x (plan §4.4): `--unit EUR` on a list covers every precision version
/// that entries through its last day are in, each version in its own rows and
/// by its own name. The newest version alone left March's first 100.00 EUR
/// out of all four lists without a word.
#[test]
fn a_currency_code_alone_lists_every_version_of_it() -> std::io::Result<()> {
    let (dir, book) = finer_euro_in_mid_march("unit-ver-lists")?;
    let ok = |argv: &[&str]| -> String {
        let mut full = argv.to_vec();
        full.push("--json");
        let (code, out, err) = fa(Some(&book), &full);
        assert_eq!(code, 0, "fa {argv:?} failed ({code}): {out}{err}");
        out
    };
    let pairs = |out: &str, rows: &str, amount: &str| -> Vec<(String, String)> {
        arr(&doc(out), rows)
            .iter()
            .map(|row| (text(row, "unit").to_string(), text(row, amount).to_string()))
            .collect()
    };
    let owned = |expected: &[(&str, &str)]| -> Vec<(String, String)> {
        expected
            .iter()
            .map(|(unit, amount)| ((*unit).to_string(), (*amount).to_string()))
            .collect()
    };
    let coarse = ("EUR@v0", "100.00 EUR@v0");
    let fine = ("EUR@v1", "50.1234 EUR@v1");

    for (view, rows) in [("detail", "cells"), ("roll-forward", "rows")] {
        let list = |unit: &str, to: &str| {
            let out = ok(&[
                "gl",
                view,
                "--account",
                "1000",
                "--unit",
                unit,
                "--from",
                "2026-03-01",
                "--to",
                to,
            ]);
            pairs(&out, rows, "closing")
        };
        assert_eq!(list("EUR", "2026-03-31"), owned(&[coarse, fine]), "{view}");
        // Before the finer euro began there is only the old one to list.
        assert_eq!(list("EUR", "2026-03-19"), owned(&[coarse]), "{view}");
        // A spelling with its version is that version alone.
        assert_eq!(list("EUR@v0", "2026-03-31"), owned(&[coarse]), "{view}");
        assert_eq!(list("EUR@v1", "2026-03-31"), owned(&[fine]), "{view}");
        // Naming a version twice lists it once.
        let twice = list("EUR,EUR@v0", "2026-03-31");
        assert_eq!(twice, owned(&[coarse, fine]), "{view}");
    }

    let equity = |unit: &str| {
        let out = ok(&[
            "statement",
            "equity-roll-forward",
            "--for",
            "FY2026-P03",
            "--unit",
            unit,
        ]);
        pairs(&out, "units", "closing_total_equity")
    };
    let coarse_equity = ("EUR@v0", "140.00 EUR@v0");
    assert_eq!(equity("EUR"), owned(&[coarse_equity, fine]));
    assert_eq!(equity("EUR@v0"), owned(&[coarse_equity]));

    let register = |unit: &str| {
        let out = ok(&[
            "explain",
            "register",
            "1000",
            "--period",
            "FY2026-P03",
            "--unit",
            unit,
        ]);
        (
            pairs(&out, "cells", "net"),
            arr(&doc(&out), "contributions").len(),
        )
    };
    assert_eq!(register("EUR"), (owned(&[coarse, fine]), 2));
    assert_eq!(register("EUR@v0"), (owned(&[coarse]), 1));
    // A rendered register shows one unit. It says which ones there are, and
    // the command it names renders the first.
    let page = dir.join("register-1000.md").display().to_string();
    let render = |unit: &str| {
        fa(
            Some(&book),
            &[
                "explain",
                "register",
                "1000",
                "--period",
                "FY2026-P03",
                "--unit",
                unit,
                "--render",
                "md",
                "--out",
                &page,
                "--json",
            ],
        )
    };
    let (code, both, err) = render("EUR");
    assert_eq!(code, 2, "{both}{err}");
    assert!(both.contains("EUR@v0 and EUR@v1"), "{both}");
    assert!(both.contains("add --unit EUR@v0"), "{both}");
    assert!(!std::path::Path::new(&page).exists());
    let (code, first, err) = render("EUR@v0");
    assert_eq!(code, 0, "{first}{err}");

    // The receipt of a certified list names each version it covers, so its
    // replay asks for the same rows however often the euro changes again.
    let certified = ok(&[
        "gl",
        "roll-forward",
        "--account",
        "1000",
        "--unit",
        "EUR",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--certify",
    ]);
    let lines: Vec<&str> = certified.lines().collect();
    assert_eq!(lines.len(), 2, "{certified}");
    let receipt = doc(lines[1]);
    let command = text(&receipt, "replay_command");
    assert!(
        command.contains("--unit 'EUR@v0' --unit 'EUR@v1'"),
        "{command}"
    );
    let replayed = ok(&["replay", &format!("C:{}", text(&receipt, "oid"))]);
    assert_eq!(replayed.lines().next(), Some(lines[0]));
    Ok(())
}

/// fa-ckwf: an explained balance is one fold over every unit of the account,
/// with one digest and one certificate. It took `--unit` and answered with
/// every unit all the same. It refuses the flag and names `explain register`,
/// which shows that unit alone at the same coordinate.
#[test]
fn explain_balance_refuses_a_unit_and_names_the_register() -> std::io::Result<()> {
    let (_dir, book) = finer_euro_in_mid_march("explain-balance-unit")?;
    let run = |argv: &[&str]| fa(Some(&book), argv);
    let nets = |out: &str| -> Vec<String> {
        arr(&doc(out), "cells")
            .iter()
            .map(|cell| text(cell, "net").to_string())
            .collect()
    };
    let balance = [
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
        "--json",
    ];
    let (code, whole, err) = run(&balance);
    assert_eq!(code, 0, "{whole}{err}");
    assert_eq!(nets(&whole), ["100.00 EUR@v0", "50.1234 EUR@v1"]);
    let whole = doc(&whole);
    let known_at = int(&whole, "known_at")
        .expect("the explained sequence")
        .to_string();

    for extra in [
        &["--certify"][..],
        &[],
        &["--summary"],
        &["--as-known-at", &known_at],
        &["--as-originally-reported"],
    ] {
        let mut argv = balance.to_vec();
        argv.extend_from_slice(&["--unit", "EUR@v0"]);
        argv.extend_from_slice(extra);
        let (code, refused, err) = run(&argv);
        assert_eq!(code, 2, "{argv:?}: {refused}{err}");
        assert_eq!(
            text(&doc(&refused), "message"),
            "--unit is not a flag of `fa explain balance`; it belongs to explain register",
            "{argv:?}"
        );
    }
    for coordinate in [&["--as-known-at", &known_at][..], &[]] {
        let mut argv = vec!["explain", "register"];
        argv.extend_from_slice(&balance[2..]);
        argv.extend_from_slice(&["--unit", "EUR@v0"]);
        argv.extend_from_slice(coordinate);
        let (code, one, err) = run(&argv);
        assert_eq!(code, 0, "{argv:?}: {one}{err}");
        assert_eq!(nets(&one), ["100.00 EUR@v0"], "{argv:?}");
    }

    // Two rows of one currency tell each other apart by name as well.
    let named: Vec<&str> = arr(&whole, "cells")
        .iter()
        .map(|cell| text(cell, "unit"))
        .collect();
    assert_eq!(named, ["EUR@v0", "EUR@v1"]);
    Ok(())
}

/// fa-nt9x: a balance proof covers one precision version. With postings in
/// several, a code alone is refused by name instead of proving the newest
/// version's part as if it were the balance; with postings in one, it is that
/// one, not a newer version's zero.
#[test]
fn a_balance_proof_never_leaves_out_another_version() -> std::io::Result<()> {
    let (dir, book) = finer_euro_in_mid_march("unit-ver-proof")?;
    let run = |argv: &[&str]| {
        let mut full = argv.to_vec();
        full.push("--json");
        fa(Some(&book), &full)
    };
    let done = |argv: &[&str]| -> String {
        let (code, out, err) = run(argv);
        assert_eq!(code, 0, "{argv:?}: {out}{err}");
        out
    };
    // The clock record lets the totals-only bundle below say March is over.
    done(&["sweep", "now"]);
    let checkpoint = done(&["checkpoint", "create", "--grant", "witness"]);
    let march = text(&doc(&checkpoint), "oid").to_string();
    let proof = |account: &str, unit: &str, extra: &[&str]| {
        let mut argv = vec!["proof", "balance", "--account", account, "--unit", unit];
        argv.extend_from_slice(extra);
        run(&argv)
    };
    let proven = |account: &str, unit: &str, extra: &[&str]| -> i128 {
        let (code, out, err) = proof(account, unit, extra);
        assert_eq!(code, 0, "{account} {unit}: {out}{err}");
        doc(&out)
            .get("claim")
            .and_then(|claim| int(claim, "unit"))
            .expect("the unit the proof covers")
    };
    let coarse = proven("1000", "EUR@v0", &[]);
    let fine = proven("1000", "EUR@v1", &[]);
    assert_ne!(coarse, fine);

    // The refusal prints one command for each version, and they run as printed.
    for extra in [
        &[][..],
        &["--as-of", "2026-03-31"],
        &["--state", march.as_str()],
    ] {
        let (code, out, err) = proof("1000", "EUR", extra);
        assert_eq!(code, 2, "{extra:?}: {out}{err}");
        assert!(
            out.contains("account 1000 has postings in EUR@v0 and EUR@v1"),
            "{out}"
        );
        let refusal = doc(&out);
        let printed: Vec<&str> = text(&refusal, "fix")
            .split('`')
            .skip(1)
            .step_by(2)
            .collect();
        let expected = ["EUR@v0", "EUR@v1"].map(|version| {
            let start = ["fa proof balance --account 1000 --unit", version];
            [&start[..], extra].concat().join(" ")
        });
        assert_eq!(printed, expected);
        for (command, unit) in printed.iter().zip([coarse, fine]) {
            let words: Vec<&str> = command.split(' ').skip(1).collect();
            let proved = doc(&done(&words));
            let claim = proved.get("claim").expect("the proof's claim");
            assert_eq!(int(claim, "unit"), Some(unit));
        }
    }
    let (code, out, err) = run(&["bundle", "produce", "--balance", "1000:EUR:2026-03-31"]);
    assert_eq!(code, 2, "{out}{err}");
    assert!(
        out.contains("--balance 1000:EUR@v0:2026-03-31 --balance 1000:EUR@v1:2026-03-31"),
        "{out}"
    );
    // A totals-only bundle sums both versions at four places, 150.1234, under
    // the code alone.
    let (code, out, err) = run(&[
        "bundle",
        "produce",
        "--totals-only",
        "--balance",
        "1000:EUR@v0:2026-03-31",
    ]);
    assert_eq!(code, 2, "{out}{err}");
    assert!(out.contains("--balance 1000:EUR:2026-03-31"), "{out}");
    let bundle = dir.join("totals.fab").display().to_string();
    let receipt = dir.join("totals.receipt").display().to_string();
    let produced = done(&[
        "bundle",
        "produce",
        "--totals-only",
        "--balance",
        "1000:EUR:2026-03-31",
        "--out",
        &bundle,
        "--receipt-out",
        &receipt,
    ]);
    let key: [u8; 32] = text(&doc(&produced), "checkpoint_public_key")
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .expect("a 32-byte key");
    let summed = fa_verify::totals::verify_totals_bundle(
        &std::fs::read(&bundle)?,
        &[key],
        &fa_verify::totals::TotalsBundleExpectation {
            account_code: "1000".into(),
            unit_code: "EUR".into(),
            day: fa_time::DateDay::from_ymd(2026, 3, 31).unwrap().0,
            utc_offset_seconds: None,
        },
    )
    .expect("the verifier accepts the bundle")
    .balance;
    assert_eq!((summed.net, summed.scale), (1_501_234, 4));

    // Through the day before the change the account has the old euro only.
    assert_eq!(proven("1000", "EUR", &["--as-of", "2026-03-19"]), coarse);
    // Postings in one version: that one. No postings: the one in force.
    assert_eq!(proven("1200", "EUR", &[]), coarse);
    assert_eq!(proven("1300", "EUR", &[]), fine);

    // A proof is about its checkpoint. What account 1200 got after it does not
    // count until there is a newer one.
    post_euros(
        &dir,
        &book,
        "late-invoice",
        "2026-03-26",
        ["1200", "4000"],
        "5.0000 EUR",
    );
    assert_eq!(proven("1200", "EUR", &[]), coarse);
    done(&["checkpoint", "create", "--grant", "witness"]);
    assert_eq!(proven("1200", "EUR", &["--state", &march]), coarse);
    let (code, out, err) = proof("1200", "EUR", &[]);
    assert_eq!(code, 2, "{out}{err}");
    Ok(())
}

/// fa-nt9x (plan §4.4): a reversal keeps its entry's precision version, and no
/// entry is in a version before that version began. Dated inside the period but
/// before the change, one put the finer euro where a list through that day
/// does not look for it.
#[test]
fn a_reversal_cannot_put_a_version_before_its_first_day() -> std::io::Result<()> {
    let (dir, book) = finer_euro_in_mid_march("unit-ver-reversal")?;
    let sale = post_euros(
        &dir,
        &book,
        "second-sale",
        "2026-03-27",
        ["1000", "4000"],
        "7.0001 EUR",
    );
    let reverse = |day: &str| {
        fa(
            Some(&book),
            &[
                "reverse",
                &sale,
                "--reason",
                "WrongAmount",
                "--effective",
                day,
                "--json",
            ],
        )
    };
    let closing = |to: &str| -> Vec<String> {
        let (code, out, err) = fa(
            Some(&book),
            &[
                "gl",
                "detail",
                "--account",
                "1000",
                "--unit",
                "EUR",
                "--from",
                "2026-03-01",
                "--to",
                to,
                "--json",
            ],
        );
        assert_eq!(code, 0, "{out}{err}");
        arr(&doc(&out), "cells")
            .iter()
            .map(|cell| text(cell, "closing").to_string())
            .collect()
    };
    let before = ["100.00 EUR@v0", "57.1235 EUR@v1"];
    assert_eq!(closing("2026-03-31"), before);

    let (code, refused, err) = reverse("2026-03-19");
    assert_eq!(code, 3, "{refused}{err}");
    let refusal = doc(&refused);
    assert_eq!(text(&refusal, "refusal_id"), "FA-REF-214");
    assert!(
        text(&refusal, "message").contains("2026-03-19"),
        "{refused}"
    );
    assert!(
        text(&refusal, "fix").contains("on or after 2026-03-20"),
        "{refused}"
    );
    assert_eq!(closing("2026-03-31"), before);

    let (code, reversed, err) = reverse("2026-03-20");
    assert_eq!(code, 0, "{reversed}{err}");
    assert_eq!(closing("2026-03-19"), ["100.00 EUR@v0"]);
    assert_eq!(closing("2026-03-20"), ["100.00 EUR@v0", "-7.0001 EUR@v1"]);
    assert_eq!(closing("2026-03-31"), ["100.00 EUR@v0", "50.1234 EUR@v1"]);
    Ok(())
}

/// fa-a0fn (plan §4.4, §11.5): a tracing law adds up one precision version of
/// a currency. A deposit of 100.00 euro of which 60 went out after the change
/// was reported as still there in full. Every law, and the exhibit, now
/// refuses such an account, and what the refusal prints works.
#[test]
fn a_trace_never_leaves_out_another_version() -> std::io::Result<()> {
    let (dir, book) = finer_euro_in_mid_march("unit-ver-trace")?;
    let post = |key: &str, date: &str, accounts: [&str; 2], amount: &str| {
        post_euros(&dir, &book, key, date, accounts, amount)
    };
    let deposit = post("deposit", "2026-03-11", ["1300", "3000"], "100.00 EUR");
    post("withdrawal", "2026-03-26", ["1200", "1300"], "60.0000 EUR");
    let run_with = |law: &str, more: &[&str], account: &str, source: &str, through: &str| {
        let mut argv = vec![
            "procedure",
            "run",
            law,
            "--account",
            account,
            "--source",
            source,
            "--effective-through",
            through,
            "--json",
        ];
        argv.extend_from_slice(more);
        fa(Some(&book), &argv)
    };
    let run = |law: &str, account: &str, source: &str, through: &str| {
        run_with(law, &[], account, source, through)
    };
    let refused = |(code, out, err): (i32, String, String), says: &[&str], fix: &[&str]| {
        assert_eq!(code, 3, "{out}{err}");
        let refusal = doc(&out);
        for part in says {
            assert!(text(&refusal, "message").contains(part), "{part}: {out}");
        }
        for part in fix {
            assert!(text(&refusal, "fix").contains(part), "{part}: {out}");
        }
        text(&refusal, "fix").to_string()
    };

    // One account: its own first movement in the finer euro counts.
    let one_account: [(&str, &[&str]); 5] = [
        ("trace.libr", &[]),
        ("trace.fifo", &[]),
        ("trace.lifo", &[]),
        ("trace.pro_rata", &[]),
        ("trace.restitution_order", &["--param", "scope=0"]),
    ];
    for (law, more) in one_account {
        refused(
            run_with(law, more, "1300", &deposit, "2026-03-31"),
            &[law, "EUR@v0", "account 1300 moved in EUR@v1 on 2026-03-26"],
            &["--effective-through 2026-03-25"],
        );
        let (code, out, err) = run_with(law, more, "1300", &deposit, "2026-03-25");
        assert_eq!(code, 0, "{law}: {out}{err}");
        let still_there = arr(&doc(&out), "findings")[0]
            .get("statistic")
            .and_then(|statistic| int(statistic, "value"));
        assert_eq!(still_there, Some(10_000), "{law}: {out}");
    }
    // A network: the money could be on any asset account, and 1000 moved first.
    for law in [
        "trace.network_libr",
        "trace.network_fifo",
        "trace.network_lifo",
        "trace.network_pro_rata",
        "trace.restitution_order",
    ] {
        refused(
            run(law, "1300", &deposit, "2026-03-31"),
            &[law, "EUR@v0", "account 1000 moved in EUR@v1 on 2026-03-25"],
            &["--effective-through 2026-03-24"],
        );
        let (code, out, err) = run(law, "1300", &deposit, "2026-03-24");
        assert_eq!(code, 0, "{law}: {out}{err}");
    }

    // The printed list names both movements, each in its own version.
    let fix = refused(
        run("trace.libr", "1300", &deposit, "2026-03-31"),
        &[],
        &["`fa gl detail --account 1300 --unit EUR --from 2026-03-26 --to 2026-03-31`"],
    );
    let command = fix.split('`').nth(1).expect("a command");
    let mut argv: Vec<&str> = command.split(' ').skip(1).collect();
    argv.push("--json");
    let (code, out, err) = fa(Some(&book), &argv);
    assert_eq!(code, 0, "{command}: {out}{err}");
    let closing: Vec<String> = arr(&doc(&out), "cells")
        .iter()
        .map(|cell| text(cell, "closing").to_string())
        .collect();
    assert_eq!(closing, ["100.00 EUR@v0", "-60.0000 EUR@v1"]);

    // Money that was there before the deposit counts too, and no earlier last
    // day would leave it out.
    let finer = post("finer", "2026-03-27", ["1000", "3000"], "5.0000 EUR");
    let fix = refused(
        run("trace.libr", "1000", &finer, "2026-03-31"),
        &["EUR@v1", "account 1000 moved in EUR@v0 on 2026-03-05"],
        &["`fa gl detail --account 1000 --unit EUR --from 2026-03-05 --to 2026-03-31`"],
    );
    assert!(!fix.contains("--effective-through"), "{fix}");

    // The exhibit draws one version too; a refused one leaves no file.
    let exhibit = |through: &str, file: &Path| {
        fa(
            Some(&book),
            &[
                "trace",
                "libr",
                "--account",
                "1300",
                "--source",
                &deposit,
                "--effective-through",
                through,
                "--render",
                "svg",
                "--out",
                &file.display().to_string(),
                "--json",
            ],
        )
    };
    let file = dir.join("flow.svg");
    refused(
        exhibit("2026-03-31", &file),
        &["account 1300 moved in EUR@v1 on 2026-03-26"],
        &["--effective-through 2026-03-25"],
    );
    assert!(!file.exists(), "a refused exhibit left a file");
    let (code, out, err) = exhibit("2026-03-25", &file);
    assert_eq!(code, 0, "{out}{err}");
    assert!(file.exists(), "{out}");
    Ok(())
}

/// The exhibit beside a trace draws the movements that the trace counted, and
/// names the last day. It ignored that day: money that moved later was in the
/// picture, and a withdrawal that was taken back later was missing from it.
#[test]
fn a_traced_exhibit_draws_what_the_trace_counted() -> std::io::Result<()> {
    let (dir, book) = finer_euro_in_mid_march("trace-exhibit")?;
    let post = |key: &str, date: &str, accounts: [&str; 2], amount: &str| {
        post_euros(&dir, &book, key, date, accounts, amount)
    };
    let deposit = post("deposit", "2026-03-11", ["1300", "3000"], "100.00 EUR");
    let taken = post("taken", "2026-03-12", ["1200", "1300"], "60.00 EUR");
    let undo = [
        "reverse",
        &taken,
        "--reason",
        "WrongAmount",
        "--effective",
        "2026-03-16",
        "--json",
    ];
    let (code, out, err) = fa(Some(&book), &undo);
    assert_eq!(code, 0, "{out}{err}");
    post("spent", "2026-03-18", ["1200", "1300"], "25.00 EUR");

    for (through, still_there, drawn, absent) in [
        ("2026-03-14", 4_000, &["60.00 EUR"][..], &["25.00 EUR"][..]),
        ("2026-03-17", 10_000, &[], &["60.00 EUR", "25.00 EUR"]),
        ("2026-03-18", 7_500, &["25.00 EUR"], &["60.00 EUR"]),
    ] {
        let file = dir.join(format!("{through}.svg"));
        let argv = [
            "trace",
            "libr",
            "--account",
            "1300",
            "--source",
            &deposit,
            "--effective-through",
            through,
            "--render",
            "svg",
            "--out",
            &file.display().to_string(),
            "--json",
        ];
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{through}: {out}{err}");
        let traced = doc(out.lines().next().unwrap_or_default());
        let counted = arr(&traced, "findings")[0]
            .get("statistic")
            .and_then(|statistic| int(statistic, "value"));
        assert_eq!(counted, Some(still_there), "{through}: {out}");

        let picture = std::fs::read_to_string(&file)?;
        assert!(picture.contains(&format!("Effective: through {through}")));
        for amount in drawn {
            assert!(picture.contains(amount), "{through}, {amount}: {picture}");
        }
        for amount in absent {
            assert!(!picture.contains(amount), "{through}, {amount}: {picture}");
        }
    }
    Ok(())
}

#[test]
fn migration_tb_and_event_resources_respect_unit_evolution_dates() -> Result<(), String> {
    let dir = tmp("unit-ver-mig-event").map_err(|e| e.to_string())?;
    let book = dir.join("book");
    let ok = |argv: &[&str]| -> String {
        let mut full = argv.to_vec();
        full.push("--json");
        let (code, out, err) = fa(Some(&book), &full);
        assert_eq!(code, 0, "fa {argv:?} failed ({code}): {out}{err}");
        out
    };

    ok(&["book", "create", "--name", "Unit Migration Event Co"]);
    let chart_file = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"EUR"},
            {"code":"3000","name":"Capital","type":"Equity","leaf":true,"unit":"EUR"}
        ]}"#,
    );
    ok(&["chart", "import", &chart_file]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-OPEN"]);
    ok(&["period", "soft-close", "FY2026-OPEN"]);
    ok(&[
        "period",
        "close",
        "FY2026-OPEN",
        "--reason",
        "Scheduled",
        "--yes",
    ]);
    let lock_plan = dir.join("lock_open.plan");
    let lock_plan_s = lock_plan.to_str().ok_or("lock plan path")?;
    let lock_planned = ok(&[
        "period",
        "lock",
        "FY2026-OPEN",
        "--reason",
        "Scheduled",
        "--plan-out",
        lock_plan_s,
    ]);
    let lock_digest = text(&doc(&lock_planned), "proposal_digest").to_string();
    let lock_app_vid = text(
        &doc(&ok(&[
            "approve",
            "--proposal",
            &lock_digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
        ])),
        "approval_vid",
    )
    .to_string();
    ok(&[
        "period",
        "lock",
        "FY2026-OPEN",
        "--plan",
        lock_plan_s,
        "--approval",
        &lock_app_vid,
    ]);
    ok(&["period", "open", "FY2026-P03"]);
    ok(&["period", "open", "FY2026-P04"]);
    let ev = source_doc(&dir, &book);

    // Evolve non-base EUR from scale 2 (v0) -> scale 4 (v1) effective 2026-04-01.
    ok(&[
        "unit",
        "version",
        "EUR",
        "--scale",
        "4",
        "--effective-from",
        "2026-04-01",
        "--law",
        "ExactPowerOfTen",
        "--key",
        "ver-eur-v1",
    ]);

    // 1. Pre-cutover migration TB (opening_date 2026-01-01) with bare `"unit":"EUR"`
    //    AND explicit `"unit":"EUR@v0"` MUST both parse as EUR@v0 (scale 2, NOT
    //    100x-scaled to EUR@v1) and tie out against the opening migration chunk.
    let tb_doc_path = write(&dir, "legacy_tb.json", r#"{"legacy":"tb-2026-01-01"}"#);
    let added_tb = ok(&[
        "document",
        "add",
        &tb_doc_path,
        "--kind",
        "Spreadsheet",
        "--grade",
        "HumanUpload",
    ]);
    let tb_oid = text(&doc(&added_tb), "oid").to_string();

    let run_intent = write(
        &dir,
        "mig_open.json",
        &format!(
            r#"{{
                "run_key":"go-live-2026",
                "source_system":"netsuite",
                "mode":"OpeningOnly",
                "trial_balance":"{tb_oid}",
                "opening_date":"2026-01-01",
                "lines":[
                    {{"account":"1000","unit":"EUR","debit":"500.00"}},
                    {{"account":"3000","unit":"EUR@v0","credit":"500.00"}}
                ]
            }}"#
        ),
    );
    let mig_opened = ok(&["migrate", "open", "--intent", &run_intent]);
    let run_vid = text(&doc(&mig_opened), "run_vid").to_string();

    let chunk_intent = write(
        &dir,
        "mig_chunk.json",
        &format!(
            r#"{{
                "effective_date":"2026-01-01",
                "effective_period":"FY2026-OPEN",
                "idempotency_key":"mig-chunk-1",
                "evidence":["{tb_oid}"],
                "legs":[
                    {{"side":"debit","account":"1000","amount":"500.00 EUR"}},
                    {{"side":"credit","account":"3000","amount":"500.00 EUR"}}
                ],
                "description":"Opening balance migration chunk"
            }}"#
        ),
    );
    let stage_plan_path = dir.join("mig_stage.plan");
    let stage_plan_s = stage_plan_path.to_str().ok_or("plan path")?;
    let stage_planned = ok(&[
        "migrate",
        "stage",
        "go-live-2026",
        "--intent",
        &chunk_intent,
        "--plan-out",
        stage_plan_s,
    ]);
    let stage_digest = text(&doc(&stage_planned), "proposal_digest").to_string();
    let app1 = text(
        &doc(&ok(&[
            "approve",
            "--proposal",
            &stage_digest,
            "--as",
            "mig_approver_1",
            "--sign-key",
            &signing_key(&book, "mig_approver_1"),
        ])),
        "approval_vid",
    )
    .to_string();
    let app2 = text(
        &doc(&ok(&[
            "approve",
            "--proposal",
            &stage_digest,
            "--as",
            "mig_approver_2",
            "--sign-key",
            &signing_key(&book, "mig_approver_2"),
        ])),
        "approval_vid",
    )
    .to_string();
    ok(&[
        "migrate",
        "stage",
        "go-live-2026",
        "--plan",
        stage_plan_s,
        "--approval",
        &app1,
        "--approval",
        &app2,
    ]);

    let mig_shown = ok(&["migrate", "show", &run_vid]);
    let mig_doc = doc(&mig_shown);
    assert_eq!(
        mig_doc.get("ties_out"),
        Some(&Json::Bool(true)),
        "{mig_shown}"
    );
    assert_eq!(int(&mig_doc, "chunk_count"), Some(1), "{mig_shown}");

    // Planted negative: explicit `"unit":"EUR@v0"` with 4 fractional digits MUST
    // fail usage (exit 2) rather than stripping `@v0` to EUR@v1 (scale 4).
    let bad_mig = write(
        &dir,
        "mig_open_bad_scale.json",
        &format!(
            r#"{{
                "run_key":"go-live-bad-scale",
                "source_system":"netsuite",
                "mode":"OpeningOnly",
                "trial_balance":"{tb_oid}",
                "opening_date":"2026-01-01",
                "lines":[
                    {{"account":"1000","unit":"EUR@v0","debit":"500.0001"}},
                    {{"account":"3000","unit":"EUR@v0","credit":"500.0001"}}
                ]
            }}"#
        ),
    );
    let (bad_mig_code, bad_mig_out, bad_mig_err) = fa(
        Some(&book),
        &["migrate", "open", "--intent", &bad_mig, "--json"],
    );
    assert_eq!(
        bad_mig_code, 2,
        "EUR@v0 must reject 4 fractional digits: {bad_mig_out}{bad_mig_err}"
    );

    // 2. REA `fa event record --resource` resolves bare EUR by effective/occurred date:
    //    pre-cutover accepts scale 2 and rejects 4 decimals; post-cutover accepts scale 4.
    let ev_pre = ok(&[
        "event",
        "record",
        "--code",
        "EV-PRE",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-15",
        "--resource",
        "cash:100.00 EUR",
        "--evidence",
        &ev,
    ]);
    assert_eq!(field(&ev_pre, "event"), Some("event_recorded"), "{ev_pre}");

    let (ev_pre_bad_code, ev_pre_bad_out, ev_pre_bad_err) = fa(
        Some(&book),
        &[
            "event",
            "record",
            "--code",
            "EV-PRE-BAD",
            "--kind",
            "sale",
            "--occurred-on",
            "2026-03-15",
            "--resource",
            "cash:100.0001 EUR",
            "--evidence",
            &ev,
            "--json",
        ],
    );
    assert_eq!(
        ev_pre_bad_code, 2,
        "pre-cutover event resource must reject 4 fractional digits: {ev_pre_bad_out}{ev_pre_bad_err}"
    );

    let ev_post = ok(&[
        "event",
        "record",
        "--code",
        "EV-POST",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-04-15",
        "--resource",
        "cash:100.0001 EUR",
        "--evidence",
        &ev,
    ]);
    assert_eq!(
        field(&ev_post, "event"),
        Some("event_recorded"),
        "{ev_post}"
    );
    Ok(())
}

/// A field no reader knows is a typo. Dropping it posts an entry without its
/// memo, opens an account without its limit or splits a pool by another
/// method, and the entry stands for good. Every such file is refused with
/// the field named, writes nothing, and leaves its key free: the corrected
/// file is then accepted under the same key.
#[test]
fn a_misspelled_field_in_an_input_file_is_refused_and_nothing_is_written() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("misspelled-fields")?;
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    let head = || {
        robot_line(&ok(&["book", "info"]))
            .get("coordinate")
            .and_then(|coordinate| int(coordinate, "known_at"))
            .expect("the book's sequence")
    };
    let legs = |debit: &str, credit: &str, amount: &str| {
        format!(
            r#""legs":[{{"side":"debit","account":"{debit}","amount":"{amount}"}},{{"side":"credit","account":"{credit}","amount":"{amount}"}}]"#
        )
    };
    let intent = |key: &str, rest: &str| {
        format!(r#"{{"effective_date":"2026-03-10","idempotency_key":"{key}",{rest}}}"#)
    };
    for (code, kind) in [
        ("1200", "Asset"),
        ("4000", "Revenue"),
        ("6100", "Expense"),
        ("6200", "Expense"),
    ] {
        let account = write(
            &dir,
            &format!("open-{code}.json"),
            &format!(r#"{{"code":"{code}","name":"A {code}","type":"{kind}","unit":"USD"}}"#),
        );
        ok(&["chart", "open", &account, "--opened", "2026-03-01"]);
    }
    let invoice = write(
        &dir,
        "invoice.json",
        &intent("invoice", &legs("1200", "4000", "100.00 USD")),
    );
    let invoice = text_of(
        &ok(&["post", "--intent", &invoice, "--evidence", &ev]),
        "vid",
    );

    let rent = legs("6000", "1000", "1.00 USD");
    let payment = legs("1000", "1200", "40.00 USD");
    let valued = r#""valuation_adjustments":[{"valuation_id":"VAL-1","account":"1000","basis_law":"signed_delta","effective_date":"2026-03-10","amount":"2.00 USD"}]"#;
    let pool = r#"{"source":"6000","source_side":"credit","total":"10.00 USD","effective_date":"2026-03-20","idempotency_key":"pool","method":"largest_remainder","targets":[{"account":"6100","weight":1},{"account":"6200","weight":1}]}"#;
    let chart: &[&str] = &["chart", "open", "FILE", "--opened", "2026-03-01"];
    let post: &[&str] = &["post", "--intent", "FILE", "--evidence", &ev];
    let post_as_cited: &[&str] = &["post", "--intent", "FILE"];
    let settle: &[&str] = &["settle", "--intent", "FILE", "--evidence", &ev, "--dry-run"];
    let allocate: &[&str] = &["allocate", "--intent", "FILE", "--dry-run"];
    // Command, the correct file, what to replace in it by what, the refusal.
    let rows: Vec<(&[&str], String, &str, &str, &str)> = vec![
        (
            chart,
            r#"{"code":"1001","name":"Till","type":"Asset","unit":"USD","upper_bound":"5.00"}"#
                .into(),
            r#""upper_bound""#,
            r#""uper_bound""#,
            "accounts[0]: unknown or repeated field `uper_bound`; did you mean `upper_bound`?",
        ),
        (
            chart,
            r#"{"code":"1002","name":"Tills","type":"Asset","unit":"USD","leaf":false}"#.into(),
            r#""leaf":false"#,
            r#""leaf":"false""#,
            "accounts[0]: `leaf` must be true or false",
        ),
        (
            post,
            intent(
                "leg",
                &rent.replace(r#""6000","#, r#""6000","memo":"March","#),
            ),
            r#""memo""#,
            r#""memmo""#,
            "legs[0]: unknown or repeated field `memmo`; did you mean `memo`?",
        ),
        (
            post_as_cited,
            intent(
                "citation",
                &format!(r#""evidence":[{{"document_oid":"{ev}","role":"Source"}}],{rent}"#),
            ),
            r#""role""#,
            r#""rolle""#,
            "evidence[0]: unknown or repeated field `rolle`; did you mean `role`?",
        ),
        (
            post,
            intent("valued", &format!("{valued},{rent}")),
            r#""2.00 USD"}"#,
            r#""2.00 USD","supersede":"VAL-0"}"#,
            "valuation_adjustments[0]: unknown or repeated field `supersede`; did you mean `supersedes`?",
        ),
        (
            post,
            intent("valued-window", &format!("{valued},{rent}")),
            r#""2026-03-10","amount""#,
            r#""2026-03-10","effective_from":"2026-03-01","amount""#,
            "valuation_adjustments[0]: name either `effective_date`, or `effective_from` with `effective_through`",
        ),
        (
            settle,
            intent(
                "one-leg",
                &format!(
                    r#"{payment},"payment_leg":1,"targets":[{{"entry":"{invoice}","ordinal":0}}]"#
                ),
            ),
            r#""ordinal""#,
            r#""ordinl""#,
            "targets[0]: unknown or repeated field `ordinl`; did you mean `ordinal`?",
        ),
        (
            settle,
            intent(
                "group",
                &format!(
                    r#"{payment},"payments":[{{"payment_leg":1,"targets":[{{"entry":"{invoice}","ordinal":0}}]}}]"#
                ),
            ),
            r#""payment_leg":1"#,
            r#""payment_leg":1,"amount":"5.00 USD""#,
            "payments[0]: unknown or repeated field `amount`",
        ),
        (
            allocate,
            pool.into(),
            r#""method""#,
            r#""methd""#,
            "allocation intent: unknown or repeated field `methd`; did you mean `method`?",
        ),
        (
            allocate,
            pool.into(),
            r#""weight":1}]"#,
            r#""weight":1,"dimensons":{}}]"#,
            "targets[1]: unknown or repeated field `dimensons`; did you mean `dimensions`?",
        ),
        (
            allocate,
            pool.into(),
            r#""weight":1}]"#,
            r#""weight":1,"basis":9}]"#,
            "targets[1]: `basis` and `weight` name the same field",
        ),
        (
            allocate,
            pool.into(),
            r#""targets""#,
            r#""rounding":"HalfEven","targets""#,
            "allocation method `largest_remainder` does not use `rounding`",
        ),
    ];
    for (i, (command, good, from, to, refusal)) in rows.iter().enumerate() {
        assert_eq!(good.matches(from).count(), 1, "row {i}: {from} in {good}");
        let bad = write(&dir, &format!("bad-{i}.json"), &good.replace(from, to));
        let good = write(&dir, &format!("good-{i}.json"), good);
        let with = |file: &str| -> (i32, String, String) {
            let args: Vec<&str> = command
                .iter()
                .map(|word| if *word == "FILE" { file } else { *word })
                .collect();
            run(&args)
        };
        let before = head();
        let (code, out, err) = with(&bad);
        assert_eq!(code, 2, "row {i}: {out}{err}");
        assert!(
            text_of(&out, "message").contains(refusal),
            "row {i}: expected `{refusal}` in {out}"
        );
        assert_eq!(head(), before, "row {i}: a refused file writes nothing");
        let (code, out, err) = with(&good);
        assert_eq!(code, 0, "row {i}: the corrected file: {out}{err}");
    }

    // A calendar is fixed at creation: a dropped field could never be repaired.
    let other = dir.join("calendar-book");
    let calendar =
        r#"{"years":[{"fiscal_year":2026,"periods":[{"start":"2026-01-01","end":"2026-01-31"}]}]}"#;
    let create = |text: &str| {
        let periods = write(&dir, "periods.json", text);
        fa(
            Some(&other),
            &[
                "book",
                "create",
                "--name",
                "Calendar Co",
                "--calendar",
                "custom",
                "--periods",
                &periods,
                "--json",
            ],
        )
    };
    let (code, out, err) = create(&calendar.replace(r#""2026-01-31"}"#, r#""2026-01-31","nd":1}"#));
    assert_eq!(code, 2, "{out}{err}");
    assert!(
        text_of(&out, "message").contains(
            "fiscal year 2026 period 1: unknown or repeated field `nd`; did you mean `end`?"
        ),
        "{out}"
    );
    let (code, out, err) = create(calendar);
    assert_eq!(code, 0, "{out}{err}");
    Ok(())
}

#[test]
fn allocations_and_rendered_exhibits_respect_unit_evolution() -> Result<(), String> {
    let dir = tmp("unit-ver-alloc-render").map_err(|e| e.to_string())?;
    let book = dir.join("book");
    let ok = |argv: &[&str]| -> String {
        let mut full = argv.to_vec();
        full.push("--json");
        let (code, out, err) = fa(Some(&book), &full);
        assert_eq!(code, 0, "fa {argv:?} failed ({code}): {out}{err}");
        out
    };

    // Fuel in litres: a quantity is allocated without a rate, a currency other
    // than the book's own is not.
    ok(&["book", "create", "--name", "Unit Alloc Render Co"]);
    ok(&["unit", "add", "LTR", "--scale", "2", "--kind", "commodity"]);
    let chart_file = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Fuel Store","type":"Asset","leaf":true,"unit":"LTR"},
            {"code":"6000","name":"Fuel Pool","type":"Expense","leaf":true,"unit":"LTR"},
            {"code":"6010","name":"Dept A","type":"Expense","leaf":true,"unit":"LTR"},
            {"code":"6020","name":"Dept B","type":"Expense","leaf":true,"unit":"LTR"}
        ]}"#,
    );
    ok(&["chart", "import", &chart_file]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    ok(&["period", "open", "FY2026-P04"]);
    let ev = source_doc(&dir, &book);

    let post_fuel = write(
        &dir,
        "mar-fuel.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"mar-fuel-100","legs":[{"side":"debit","account":"6000","amount":"100.00 LTR"},{"side":"credit","account":"1000","amount":"100.00 LTR"}],"description":"March fuel pool"}"#,
    );
    let posted = ok(&["post", "--intent", &post_fuel, "--evidence", &ev]);
    let seq_before = int(&doc(&posted), "recorded_at")
        .expect("recorded_at")
        .to_string();

    // Evolve LTR from scale 2 (v0) -> scale 4 (v1) effective 2026-04-01.
    ok(&[
        "unit",
        "version",
        "LTR",
        "--scale",
        "4",
        "--effective-from",
        "2026-04-01",
        "--law",
        "ExactPowerOfTen",
        "--key",
        "ver-ltr-v1",
    ]);

    // 1. Pre-cutover waterfall allocation with bare `"cap": "60.00 LTR"` MUST resolve
    //    both `total` and `cap` to LTR@v0 (scale 2), succeeding cleanly.
    let waterfall_ok = write(
        &dir,
        "alloc-waterfall.json",
        r#"{
            "source": "6000",
            "source_side": "debit",
            "total": "100.00 LTR",
            "effective_date": "2026-03-20",
            "idempotency_key": "alloc-wf-ok",
            "description": "Pre-cutover waterfall allocation",
            "method": "waterfall",
            "targets": [
                {"account": "6010", "cap": "60.00 LTR"},
                {"account": "6020", "cap": "100.00 LTR"}
            ]
        }"#,
    );
    let wf_rev = ok(&["allocate", "--intent", &waterfall_ok, "--review-only"]);
    assert_eq!(
        field(&wf_rev, "event"),
        Some("allocation_reviewed"),
        "{wf_rev}"
    );

    // Planted negative: pre-cutover waterfall `"cap": "60.0001 LTR"` MUST fail usage
    // (exit 2) because bare LTR on 2026-03-20 resolves to scale-2 LTR@v0, not LTR@v1.
    let waterfall_bad = write(
        &dir,
        "alloc-waterfall-bad.json",
        r#"{
            "source": "6000",
            "source_side": "debit",
            "total": "100.00 LTR",
            "effective_date": "2026-03-20",
            "idempotency_key": "alloc-wf-bad",
            "description": "Pre-cutover invalid scale waterfall cap",
            "method": "waterfall",
            "targets": [
                {"account": "6010", "cap": "60.0001 LTR"},
                {"account": "6020", "cap": "100.00 LTR"}
            ]
        }"#,
    );
    let (wf_bad_code, wf_bad_out, wf_bad_err) = fa(
        Some(&book),
        &[
            "allocate",
            "--intent",
            &waterfall_bad,
            "--review-only",
            "--json",
        ],
    );
    assert_eq!(
        wf_bad_code, 2,
        "pre-cutover waterfall cap must reject 4 decimals: {wf_bad_out}{wf_bad_err}"
    );

    // 2. Pre-cutover tiered balance allocation with omitted `"unit"` and bare
    //    `"upper_bound": "40.00 LTR"` MUST resolve to LTR@v0 cleanly.
    let tiered_ok = write(
        &dir,
        "alloc-tiered.json",
        r#"{
            "source": "6000",
            "source_period": "FY2026-P03",
            "effective_date": "2026-03-25",
            "idempotency_key": "alloc-tiered-ok",
            "description": "Pre-cutover tiered balance allocation",
            "method": "tiered",
            "targets": [
                {"account": "6010"},
                {"account": "6020"}
            ],
            "brackets": [
                {"upper_bound": "40.00 LTR", "weights": [1, 1]},
                {"upper_bound": "unbounded", "weights": [3, 1]}
            ]
        }"#,
    );
    let tiered_rev = ok(&["allocate", "--intent", &tiered_ok, "--review-only"]);
    assert_eq!(
        field(&tiered_rev, "event"),
        Some("allocation_reviewed"),
        "{tiered_rev}"
    );

    // 3. Historical Markdown TB exhibit at `seq_before` MUST preserve clean "LTR"
    //    spelling without leaking later "LTR@v0" into the rendered document.
    let hist_md_out = ok(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &seq_before,
        "--render",
        "md",
    ]);
    let hist_md_lines: Vec<&str> = hist_md_out.lines().collect();
    assert_eq!(hist_md_lines.len(), 2, "hist md: {hist_md_out}");
    let hist_md_doc = doc(hist_md_lines[1]);
    let hist_md = text(&hist_md_doc, "markdown");
    assert!(hist_md.contains("100.00"), "hist md: {hist_md}");
    assert!(hist_md.contains("LTR"), "hist md: {hist_md}");
    assert!(
        !hist_md.contains("LTR@v0"),
        "historical TB exhibit leaked LTR@v0: {hist_md}"
    );

    // 4. Post-cutover Markdown TB exhibit (with both LTR@v0 and LTR@v1 in the book)
    //    MUST disambiguate LTR@v0 vs LTR@v1 explicitly when rendering both versions.
    let post_apr = write(
        &dir,
        "apr-fuel.json",
        r#"{"effective_date":"2026-04-10","idempotency_key":"apr-fuel-25","legs":[{"side":"debit","account":"6000","amount":"25.1250 LTR"},{"side":"credit","account":"1000","amount":"25.1250 LTR"}],"description":"April precision fuel"}"#,
    );
    ok(&["post", "--intent", &post_apr, "--evidence", &ev]);
    let post_md_out = ok(&["tb", "--period", "FY2026-P04", "--render", "md"]);
    let post_md_lines: Vec<&str> = post_md_out.lines().collect();
    assert_eq!(post_md_lines.len(), 2, "post md: {post_md_out}");
    let post_md_doc = doc(post_md_lines[1]);
    let post_md = text(&post_md_doc, "markdown");
    assert!(
        post_md.contains("25.1250") && post_md.contains("LTR@v1"),
        "post-cutover TB exhibit must show LTR@v1: {post_md}"
    );
    Ok(())
}

#[test]
fn proof_diff_asset_and_rule_inputs_respect_unit_evolution() -> Result<(), String> {
    let dir = tmp("unit-ver-proof-diff-asset-rule").map_err(|e| e.to_string())?;
    let book = dir.join("book");
    let ok = |argv: &[&str]| -> String {
        let mut full = argv.to_vec();
        full.push("--json");
        let (code, out, err) = fa(Some(&book), &full);
        assert_eq!(code, 0, "fa {argv:?} failed ({code}): {out}{err}");
        out
    };

    ok(&["book", "create", "--name", "Unit Proof Diff Asset Rule Co"]);
    let chart_file = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"EUR Cash","type":"Asset","leaf":true,"unit":"EUR"},
            {"code":"1005","name":"USD Cash","type":"Asset","leaf":true,"unit":"USD"},
            {"code":"1500","name":"Equipment","type":"Asset","leaf":true,"unit":"USD"},
            {"code":"1510","name":"Accum Depr","type":"Asset","normal_balance":"credit","leaf":true,"unit":"USD"},
            {"code":"4000","name":"EUR Revenue","type":"Revenue","leaf":true,"unit":"EUR"},
            {"code":"6000","name":"Depr Expense","type":"Expense","leaf":true,"unit":"USD"}
        ]}"#,
    );
    ok(&["chart", "import", &chart_file]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    ok(&["period", "open", "FY2026-P04"]);
    let ev = source_doc(&dir, &book);

    // 1. Pre-cutover base-currency acquisition + asset schedule (`asset_cost.rs`
    //    admits base-currency acquisitions), plus pre-cutover non-base EUR post,
    //    checkpoint, event, and unactivated Canon rule.
    let acq_intent = write(
        &dir,
        "acq.json",
        r#"{"effective_date":"2026-03-05","idempotency_key":"acq-laptop","legs":[{"side":"debit","account":"1500","amount":"1000.00 USD"},{"side":"credit","account":"1005","amount":"1000.00 USD"}],"description":"Buy laptop"}"#,
    );
    let acq_out = ok(&["post", "--intent", &acq_intent, "--evidence", &ev]);
    let acq_doc = doc(&acq_out);
    let acq_vid = text(&acq_doc, "vid").to_string();

    let eur_intent = write(
        &dir,
        "eur-sale.json",
        &format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"eur-sale-1","legs":[{{"side":"debit","account":"1000","amount":"1000.00 EUR"}},{{"side":"credit","account":"4000","amount":"1000.00 EUR"}}],"description":"Pre-cutover EUR sale",{}}}"#,
            euro_value(&book, &dir, "2026-03-05")
        ),
    );
    let eur_out = ok(&["post", "--intent", &eur_intent, "--evidence", &ev]);
    let seq_after_post = int(&doc(&eur_out), "recorded_at")
        .expect("eur sale recorded_at")
        .to_string();

    let review_path = dir.join("laptop.review").display().to_string();
    let sched_rev = ok(&[
        "schedule",
        "asset",
        "create",
        "laptop",
        "--kind",
        "depreciation",
        "--acquisition",
        &acq_vid,
        "--leg",
        "0",
        "--first-period",
        "FY2026-P03",
        "--periods",
        "1",
        "--salvage",
        "100.00 USD",
        "--expense",
        "6000",
        "--accumulated",
        "1510",
        "--rounding-law",
        "HalfEven",
        "--date",
        "2026-03-05",
        "--key",
        "sched-laptop",
        "--review-out",
        &review_path,
    ]);
    let review_digest = text(&doc(&sched_rev), "review_digest").to_string();
    let sched_rec = ok(&[
        "schedule",
        "asset",
        "create",
        "laptop",
        "--review",
        &review_path,
        "--digest",
        &review_digest,
    ]);
    let seq_after_sched = int(&doc(&sched_rec), "recorded_at")
        .or_else(|| {
            doc(&sched_rec)
                .get("schedule")
                .and_then(|s| int(s, "recorded_at"))
        })
        .expect("schedule recorded_at")
        .to_string();

    let old_cp = ok(&["checkpoint", "create", "--grant", "witness"]);
    let old_state_oid = text(&doc(&old_cp), "oid").to_string();

    ok(&[
        "event",
        "record",
        "--code",
        "EV-PRE",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-15",
        "--resource",
        "cash:100.00 EUR",
        "--evidence",
        &ev,
    ]);
    let rule_file = write(
        &dir,
        "sale_fee.rule",
        r#"rule sale_fee v1 for event Sale {
  inputs { fee: amount("EUR") }
  let cash = event.resource("cash", "EUR")
  debit "1000" cash + fee
  credit "4000" cash + fee
}"#,
    );
    let proposed = ok(&["rule", "propose", &rule_file]);
    let rule_digest = text(&doc(&proposed), "ir_digest").to_string();

    // 2. Evolve non-base EUR from scale 2 (v0) -> scale 4 (v1) effective 2026-04-01.
    ok(&[
        "unit",
        "version",
        "EUR",
        "--scale",
        "4",
        "--effective-from",
        "2026-04-01",
        "--law",
        "ExactPowerOfTen",
        "--key",
        "ver-eur-v1",
    ]);
    ok(&["checkpoint", "create", "--grant", "witness"]);

    // 3. Historical `fa diff` at pre-cutover `--to` preserves "EUR" without "EUR@v0".
    let before_post = (seq_after_post.parse::<u64>().expect("a sequence") - 1).to_string();
    let hist_diff = ok(&[
        "diff",
        "--from",
        &before_post,
        "--to",
        &seq_after_post,
        "--period",
        "FY2026-P03",
    ]);
    assert!(hist_diff.contains("1000.00 EUR"), "{hist_diff}");
    assert!(!hist_diff.contains("EUR@v0"), "{hist_diff}");

    // 4. Historical `schedule asset show` and `register` preserve "USD" without "USD@v0".
    let hist_show = ok(&[
        "schedule",
        "asset",
        "show",
        "laptop",
        "--as-known-at",
        &seq_after_sched,
    ]);
    assert!(hist_show.contains("100.00 USD"), "{hist_show}");
    assert!(!hist_show.contains("USD@v0"), "{hist_show}");

    let hist_reg = ok(&[
        "schedule",
        "asset",
        "register",
        "--as-known-at",
        &seq_after_sched,
    ]);
    assert!(hist_reg.contains("1000.00 USD"), "{hist_reg}");
    assert!(!hist_reg.contains("USD@v0"), "{hist_reg}");

    // 5. `fa proof balance`: pre-cutover `--state` resolves bare EUR to v0;
    //    latest checkpoint with `--as-of 2026-03-31` resolves bare EUR to v0;
    //    latest checkpoint with `--as-of 2026-04-30` still proves the 1000.00 EUR
    //    this account holds, all of it posted in v0, and not v1's zero; the
    //    version in force is what an account without postings gets (fa-nt9x).
    let old_proof = ok(&[
        "proof",
        "balance",
        "--state",
        &old_state_oid,
        "--account",
        "1000",
        "--unit",
        "EUR",
    ]);
    let old_unit = doc(&old_proof)
        .get("claim")
        .and_then(|p| int(p, "unit"))
        .expect("old proof unit");

    let dated_pre_proof = ok(&[
        "proof",
        "balance",
        "--account",
        "1000",
        "--unit",
        "EUR",
        "--as-of",
        "2026-03-31",
    ]);
    let dated_pre_unit = doc(&dated_pre_proof)
        .get("claim")
        .and_then(|p| int(p, "unit"))
        .expect("dated pre proof unit");
    assert_eq!(
        dated_pre_unit, old_unit,
        "pre-cutover --as-of must resolve EUR@v0: {dated_pre_proof}"
    );

    let dated_post_unit = |account: &str| {
        let proof = ok(&[
            "proof",
            "balance",
            "--account",
            account,
            "--unit",
            "EUR",
            "--as-of",
            "2026-04-30",
        ]);
        doc(&proof)
            .get("claim")
            .and_then(|p| int(p, "unit"))
            .expect("dated post proof unit")
    };
    assert_eq!(dated_post_unit("1000"), old_unit);
    let in_force = dated_post_unit("1005");
    assert!(
        in_force > old_unit,
        "an account without EUR postings gets EUR@v1 (> {old_unit}), not {in_force}"
    );

    // 6. `fa rule eval` and `fa rule test` resolve bare EUR inputs/resources/legs
    //    on the event's `occurred_on` date after EUR@v1 cutover, and reject 4 decimals.
    let eval_ok = ok(&[
        "rule",
        "eval",
        "--rule",
        &rule_digest,
        "--event",
        "EV-PRE",
        "--input",
        "fee=10.00 EUR",
    ]);
    assert_eq!(
        field(&eval_ok, "event"),
        Some("rule_evaluated"),
        "{eval_ok}"
    );
    assert!(eval_ok.contains("110.00"), "{eval_ok}");

    let (eval_bad_code, eval_bad_out, eval_bad_err) = fa(
        Some(&book),
        &[
            "rule",
            "eval",
            "--rule",
            &rule_digest,
            "--event",
            "EV-PRE",
            "--input",
            "fee=10.0001 EUR",
            "--json",
        ],
    );
    assert_eq!(
        eval_bad_code, 2,
        "pre-cutover rule eval input must reject 4 decimals: {eval_bad_out}{eval_bad_err}"
    );

    let golden_file = write(
        &dir,
        "pre_cutover_sale.toml",
        r#"[event]
kind = "sale"
occurred_on = "2026-03-15"
resources = ["cash:100.00 EUR"]

[inputs]
fee = "10.00 EUR"

[expect]
legs = ["debit 1000 110.00 EUR", "credit 4000 110.00 EUR"]
"#,
    );
    let test_ok = ok(&[
        "rule",
        "test",
        "--rule",
        &rule_digest,
        "--golden",
        &golden_file,
    ]);
    assert_eq!(int(&doc(&test_ok), "passed"), Some(1), "{test_ok}");
    assert_eq!(int(&doc(&test_ok), "failed"), Some(0), "{test_ok}");
    Ok(())
}

/// Acceptance test (`fa-r8zg.18`): attempting `fa unit version USD` on a USD
/// book refuses with exit 3 (`FA-REF-214`, `condition: base_unit`), leaves the
/// book unchanged, keeps April collections of March invoices and functional
/// trial balance / balance sheet working, and still permits versioning an
/// unused non-base unit.
#[test]
fn refused_base_currency_cutover_keeps_collections_and_statements_working() -> Result<(), String> {
    let dir = tmp("unit-ver-refuse-base-usd").map_err(|e| e.to_string())?;
    let book = dir.join("book");
    let ok = |argv: &[&str]| -> String {
        let mut full = argv.to_vec();
        full.push("--json");
        let (code, out, err) = fa(Some(&book), &full);
        assert_eq!(code, 0, "fa {argv:?} failed ({code}): {out}{err}");
        out
    };

    ok(&["book", "create", "--name", "Base Cutover Guard Co"]);
    let chart_file = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},
            {"code":"1200","name":"Accounts Receivable","type":"Asset","leaf":true,"unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","leaf":true,"unit":"USD"}
        ]}"#,
    );
    ok(&["chart", "import", &chart_file]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    ok(&["period", "open", "FY2026-P04"]);
    let ev = source_doc(&dir, &book);
    let customer = write(
        &dir,
        "cust.json",
        r#"{"code":"C-1","kind":"Customer","name":"Acme Customer"}"#,
    );
    ok(&["party", "add", &customer]);

    // 1. Post a March 50.00 USD invoice and verify functional TB + BS succeed.
    let inv_out = ok(&[
        "invoice",
        "--party",
        "C-1",
        "--number",
        "INV-001",
        "--date",
        "2026-03-15",
        "--receivable",
        "1200",
        "--revenue",
        "4000",
        "--line",
        r#"qty=1 unit_price="50.00 USD" item=Consulting"#,
        "--evidence",
        &ev,
    ]);
    assert_eq!(field(&inv_out, "event"), Some("posted"), "{inv_out}");
    let inv_vid = field(&inv_out, "vid").expect("invoice vid").to_string();
    let march_tb = ok(&["tb", "--period", "FY2026-P03", "--functional"]);
    assert_eq!(
        field(&march_tb, "event"),
        Some("functional_stock_balance"),
        "{march_tb}"
    );
    let march_bs = ok(&[
        "statement",
        "balance-sheet",
        "--for",
        "FY2026-P03",
        "--functional",
    ]);
    assert_eq!(field(&march_bs, "event"), Some("statement"), "{march_bs}");

    let info_before = ok(&["book", "info"]);
    let head_before = field(&info_before, "known_at")
        .expect("book known_at before")
        .to_string();

    // 2. Attempt to version the book's base currency USD -> MUST refuse with exit 3 (FA-REF-214)
    //    and leave the book frontier completely unchanged.
    let (ver_code, ver_out, ver_err) = fa(
        Some(&book),
        &[
            "unit",
            "version",
            "USD",
            "--scale",
            "4",
            "--effective-from",
            "2026-04-01",
            "--key",
            "try-base-usd",
            "--json",
        ],
    );
    assert_eq!(
        ver_code, 3,
        "versioning base currency USD must refuse with exit 3: {ver_out}{ver_err}"
    );
    assert_eq!(field(&ver_out, "event"), Some("error"), "{ver_out}");
    assert_eq!(
        field(&ver_out, "refusal_id"),
        Some("FA-REF-214"),
        "{ver_out}"
    );
    assert!(
        ver_out.contains("base_unit") && ver_out.contains("USD"),
        "refusal must name base_unit and USD: {ver_out}"
    );
    let info_after = ok(&["book", "info"]);
    let head_after = field(&info_after, "known_at")
        .expect("book known_at after")
        .to_string();
    assert_eq!(
        head_after, head_before,
        "refused base-unit cutover must not advance the book frontier"
    );

    // 3. Collect the March invoice in April -> posts cleanly, and April functional
    //    trial balance, functional balance sheet, and `fa doctor` all remain green.
    let rcpt_out = ok(&[
        "receipt",
        "--party",
        "C-1",
        "--number",
        "RCPT-001",
        "--date",
        "2026-04-05",
        "--cash",
        "1000",
        "--receivable",
        "1200",
        "--amount",
        "50.00 USD",
        "--applies",
        &inv_vid,
        "--evidence",
        &ev,
    ]);
    assert_eq!(field(&rcpt_out, "event"), Some("posted"), "{rcpt_out}");

    let april_tb = ok(&["tb", "--period", "FY2026-P04", "--functional"]);
    assert_eq!(
        field(&april_tb, "event"),
        Some("functional_stock_balance"),
        "{april_tb}"
    );
    let april_bs = ok(&[
        "statement",
        "balance-sheet",
        "--for",
        "FY2026-P04",
        "--functional",
    ]);
    assert_eq!(field(&april_bs, "event"), Some("statement"), "{april_bs}");
    let doctor_out = ok(&["doctor"]);
    assert_eq!(
        doc(&doctor_out).get("healthy"),
        Some(&Json::Bool(true)),
        "{doctor_out}"
    );

    // 4. Cutover of an unused non-base custom/commodity unit still succeeds.
    let add_out = ok(&[
        "unit",
        "add",
        "XAU",
        "--scale",
        "2",
        "--kind",
        "commodity",
        "--key",
        "add-unused-xau",
    ]);
    assert_eq!(
        field(&add_out, "event"),
        Some("unit_registered"),
        "{add_out}"
    );
    let xau_ver = ok(&[
        "unit",
        "version",
        "XAU",
        "--scale",
        "4",
        "--effective-from",
        "2026-04-01",
        "--key",
        "ver-unused-xau",
    ]);
    assert_eq!(
        field(&xau_ver, "event"),
        Some("unit_versioned"),
        "{xau_ver}"
    );
    Ok(())
}
