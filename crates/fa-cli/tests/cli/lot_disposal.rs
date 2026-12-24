//! A governed inventory disposal through the same public review/plan/commit path.

use super::*;

#[path = "lot_disposal/certified.rs"]
mod certified;
#[path = "lot_disposal/invoice.rs"]
mod invoice;
#[path = "lot_disposal/scenario.rs"]
mod scenario;

fn run(book: &Path, step: &str, args: &[&str]) -> (i32, String, String) {
    let (code, out, err) = fa(Some(book), args);
    let envelope = json::parse(out.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
    let known_at = envelope
        .get("coordinate")
        .and_then(|coordinate| coordinate.get("known_at"));
    eprintln!(
        "{step}: argv={args:?} exit={code} event={:?} refusal={:?} known_at={known_at:?}",
        field(&out, "event"),
        field(&out, "refusal_id")
    );
    (code, out, err)
}

fn ok(book: &Path, step: &str, args: &[&str]) -> String {
    let (code, out, err) = run(book, step, args);
    assert_eq!(code, 0, "{step}: argv={args:?}\nstdout={out}\nstderr={err}");
    out
}

/// The plan's suggested commit as the argv `run` takes (it supplies
/// `--book`). A suggestion must commit as written: the plan binds its
/// capability, so a missing `--grant` is a different capability.
fn suggested_commit(plan: &str) -> Vec<String> {
    let line = json::parse(plan.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
    let command = arr(&line, "next_actions")
        .first()
        .map(|action| text(action, "command").to_string())
        .unwrap_or_default();
    let mut words = command
        .split_whitespace()
        .map(|word| word.trim_matches('\'').to_string());
    assert_eq!(words.next().as_deref(), Some("fa"), "{command}");
    let mut argv = Vec::new();
    while let Some(word) = words.next() {
        if word == "--book" {
            words.next();
        } else {
            argv.push(word);
        }
    }
    argv
}

/// A launch-bound session receives a batch on stdin (`--intent -`), never
/// as a host path (fa-yha).
fn ok_bound_batch(book: &Path, step: &str, token: &str, batch: &str, draft: &str) -> String {
    use std::io::Write;
    let args = [
        "--token", token, "batch", "--intent", "-", "--draft", draft, "--json",
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .env_remove("FA_BOOK")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run fa");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(&std::fs::read(batch).expect("batch file"))
        .expect("forward the batch");
    let output = child.wait_with_output().expect("fa exits");
    let out = String::from_utf8_lossy(&output.stdout).into_owned();
    let err = String::from_utf8_lossy(&output.stderr).into_owned();
    let code = output.status.code().unwrap_or(-1);
    check_robot_output(&args, code, &out);
    assert_eq!(code, 0, "{step}: argv={args:?}\nstdout={out}\nstderr={err}");
    out
}

fn frontier(book: &Path) -> Json {
    let out = ok(book, "frontier", &["book", "info", "--json"]);
    json::parse(out.trim())
        .unwrap()
        .get("coordinate")
        .unwrap()
        .get("known_at")
        .unwrap()
        .clone()
}

fn setup(law: &str) -> std::io::Result<(PathBuf, PathBuf, String)> {
    setup_in_unit(law, "SHARE")
}

fn setup_in_unit(law: &str, quantity_unit: &str) -> std::io::Result<(PathBuf, PathBuf, String)> {
    let dir = tmp("law-bound-lot-disposal")?;
    let book = dir.join("book");
    ok(
        &book,
        "book",
        &["book", "create", "--name", "Inventory Co", "--json"],
    );
    let chart = write(
        &dir,
        "chart.json",
        &r#"{"accounts":[
        {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
        {"code":"1400","name":"Inventory","type":"Asset","unit":"any"},
        {"code":"1499","name":"Quantity offset","type":"Equity","unit":"SHARE"},
        {"code":"5100","name":"Cost of goods sold","type":"Expense","unit":"USD"}
    ]}"#
        .replace("SHARE", quantity_unit),
    );
    ok(&book, "chart", &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        "periods",
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, "open", &["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let policy = ok(
        &book,
        "govern inventory",
        &[
            "chart",
            "lot-policy",
            "set",
            "--account",
            "1400",
            "--law",
            law,
            "--regime",
            "US-GAAP",
            "--date",
            "2026-03-01",
            "--key",
            "inventory-policy",
            "--json",
        ],
    );
    assert_eq!(field(&policy, "event"), Some("lot_policy_recorded"));
    assert_eq!(text(&doc(&policy), "law"), law);
    for (key, date, cost) in [
        ("first-lot", "2026-03-05", "100.00"),
        ("second-lot", "2026-03-10", "20.00"),
    ] {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{
            "effective_date":"{date}","idempotency_key":"{key}","legs":[
                {{"side":"debit","account":"1400","amount":"10.000000 {quantity_unit}"}},
                {{"side":"credit","account":"1499","amount":"10.000000 {quantity_unit}"}},
                {{"side":"debit","account":"1400","amount":"{cost} USD"}},
                {{"side":"credit","account":"1000","amount":"{cost} USD"}}
            ]}}"#
            ),
        );
        ok(
            &book,
            "acquisition",
            &[
                "post",
                "--intent",
                &intent,
                "--evidence",
                &evidence,
                "--json",
            ],
        );
    }
    Ok((dir, book, evidence))
}

#[test]
fn commodity_quote_retries_and_marks_one_actual_lot_without_posting() -> std::io::Result<()> {
    let (dir, book, _) = setup_in_unit("FIFO", "KG")?;
    let lots = doc(&ok(
        &book,
        "lot selection",
        &["gl", "lots", "--account", "1400", "--json"],
    ));
    let selected = arr(&lots, "lots")
        .iter()
        .find(|lot| text(lot, "original_cost") == "100.00 USD")
        .unwrap();
    let entry = text(selected, "entry");
    let ordinal = int(selected, "qty_ordinal").unwrap();
    let write_quote = |num: &str, den: &str, code: &str| {
        write(
            &dir,
            "commodity-quote.json",
            &format!(
                r#"{{"account":"1400","acquisition":"{entry}","quantity_ordinal":{ordinal},"quantity_unit":"{code}","currency":"USD","rate_num":"{num}","rate_den":"{den}","as_of":"2026-03-31","retrieved_at_ns":1,"source":"March scrap settlement"}}"#
            ),
        )
    };
    let add = |path: &str| {
        doc(&ok(
            &book,
            "price assertion",
            &[
                "fx",
                "commodity",
                "rate",
                "add",
                "--from-json",
                path,
                "--json",
            ],
        ))
    };
    let first = add(&write_quote("267", "20", "KG"));
    let retry = add(&write_quote("534", "40", "KG"));
    assert_eq!(first.get("oid"), retry.get("oid"));
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    let oid = format!("D:{}", text(&first, "oid"));
    let before = frontier(&book);
    let marked = doc(&ok(
        &book,
        "commodity mark",
        &["fx", "commodity", "remeasure", "--rate", &oid, "--json"],
    ));
    assert_eq!(text(&marked, "law"), "CommodityLotMark");
    assert_eq!(text(&marked, "open_quantity"), "10.000000 KG");
    assert_eq!(text(&marked, "open_cost"), "100.00 USD");
    assert_eq!(text(&marked, "market_value"), "133.50 USD");
    assert_eq!(text(&marked, "difference_from_cost"), "33.50 USD");
    assert_eq!(frontier(&book), before);
    for (num, den, code) in [("1", "0", "KG"), ("1", "1", "USD")] {
        let path = write_quote(num, den, code);
        assert_ne!(
            run(
                &book,
                "invalid rate",
                &[
                    "fx",
                    "commodity",
                    "rate",
                    "add",
                    "--from-json",
                    &path,
                    "--json"
                ]
            )
            .0,
            0
        );
    }
    assert_eq!(frontier(&book), before);
    let wrong = add(&write_quote("1", "1", "TONNE"));
    let wrong_oid = format!("D:{}", text(&wrong, "oid"));
    assert_ne!(
        run(
            &book,
            "incompatible quantity",
            &[
                "fx",
                "commodity",
                "remeasure",
                "--rate",
                &wrong_oid,
                "--json"
            ]
        )
        .0,
        0
    );
    Ok(())
}

#[test]
fn disposal_review_native_plan_commit_retry_and_weighted_average_remainder_work_together()
-> std::io::Result<()> {
    let (dir, book, evidence) = setup("WeightedAverage")?;
    let before = frontier(&book);
    let review_path = dir.join("first-disposal.review").display().to_string();
    let review_out = ok(
        &book,
        "review disposal",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "10.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-15",
            "--key",
            "first-disposal",
            "--evidence",
            &evidence,
            "--review-out",
            &review_path,
            "--json",
        ],
    );
    assert_eq!(field(&review_out, "event"), Some("lot_disposal_review"));
    let review = doc(&review_out);
    assert_eq!(text(&review, "law"), "WeightedAverage");
    assert_eq!(text(&review, "quantity"), "10.000000 SHARE");
    assert_eq!(
        arr(&review, "legs")
            .iter()
            .filter(|leg| text(leg, "amount") == "60.00 USD")
            .count(),
        2
    );
    assert_eq!(frontier(&book), before);
    let plan_path = dir.join("first-disposal.plan").display().to_string();
    let dry_run = ok(
        &book,
        "rehearse review",
        &[
            "dispose",
            "--review",
            &review_path,
            "--digest",
            text(&review, "review_digest"),
            "--dry-run",
            "--plan-out",
            &plan_path,
            "--json",
        ],
    );
    assert_eq!(field(&dry_run, "event"), Some("plan"));
    assert_eq!(frontier(&book), before);
    let suggested = suggested_commit(&dry_run);
    assert_eq!(
        suggested,
        [
            "commit",
            "--plan",
            plan_path.as_str(),
            "--grant",
            "read",
            "--json"
        ],
        "the disposal's implied read is part of the planned capability"
    );
    let (code, out, err) = run(
        &book,
        "commit without the implied read",
        &["commit", "--plan", &plan_path, "--json"],
    );
    assert_eq!(code, 6, "{out}\n{err}");
    assert!(out.contains("acting capability"), "{out}");
    assert_eq!(frontier(&book), before);
    let suggested: Vec<&str> = suggested.iter().map(String::as_str).collect();
    let committed = ok(&book, "commit the suggested plan", &suggested);
    assert_eq!(field(&committed, "event"), Some("plan_committed"));
    let after = frontier(&book);
    let repeated = ok(
        &book,
        "retry original review",
        &[
            "dispose",
            "--review",
            &review_path,
            "--digest",
            text(&review, "review_digest"),
            "--json",
        ],
    );
    assert_eq!(field(&repeated, "event"), Some("recorded"));
    assert_eq!(frontier(&book), after);

    let remainder = doc(&ok(
        &book,
        "remaining weighted pool",
        &[
            "gl",
            "lots",
            "--account",
            "1400",
            "--relieve",
            "10.000000 SHARE",
            "--law",
            "WeightedAverage",
            "--json",
        ],
    ));
    assert_eq!(
        text(remainder.get("disposal_plan").unwrap(), "total_cost"),
        "60.00 USD"
    );
    let final_sale = ok(
        &book,
        "dispose remaining pool",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "10.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-20",
            "--key",
            "last-disposal",
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(field(&final_sale, "event"), Some("posted"));
    let empty = doc(&ok(
        &book,
        "exhausted inventory",
        &["gl", "lots", "--account", "1400", "--json"],
    ));
    assert_eq!(arr(&empty, "lots").len(), 2);
    for lot in arr(&empty, "lots") {
        assert_eq!(text(lot, "open_quantity"), "0.000000 SHARE");
        assert_eq!(text(lot, "open_cost"), "0.00 USD");
    }
    assert!(
        arr(&empty, "lots")
            .iter()
            .flat_map(|lot| arr(lot, "relieves"))
            .any(|relief| {
                relief.get("qty_ordinal") == Some(&Json::Null)
                    && text(relief, "quantity") == "0.000000 SHARE"
                    && text(relief, "cost") == "40.00 USD"
            }),
        "cost-only applications remain visible in the public schedule"
    );
    Ok(())
}

#[test]
fn manual_cost_plugs_and_unapproved_policy_changes_fail_without_posting() -> std::io::Result<()> {
    let (dir, book, evidence) = setup("FIFO")?;
    let before = frontier(&book);
    let plug = write(
        &dir,
        "cost-plug.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"cost-plug","legs":[{"side":"debit","account":"5100","amount":"0.01 USD"},{"side":"credit","account":"1400","amount":"0.01 USD"}]}"#,
    );
    let (code, out, err) = run(
        &book,
        "manual cost plug",
        &["post", "--intent", &plug, "--evidence", &evidence, "--json"],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-071");
    assert_eq!(frontier(&book), before);
    // fa-r8zg.48: more than the lots hold is refused in the quantities typed.
    let (_, out, err) = run(
        &book,
        "disposal of more than is open",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "25.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-15",
            "--key",
            "too-many",
            "--evidence",
            &evidence,
            "--review-only",
            "--json",
        ],
    );
    assert_eq!(
        text(&doc(&out), "message"),
        "account 1400 Inventory: this disposes of 25.000000 SHARE, but only 20.000000 SHARE is open on 2026-03-15; goods acquired after that date, or held under other dimensions than the disposal names, do not count",
        "{err}"
    );
    assert_eq!(frontier(&book), before);
    let (code, out, err) = run(
        &book,
        "unapproved policy change",
        &[
            "chart",
            "lot-policy",
            "set",
            "--account",
            "1400",
            "--law",
            "LIFO",
            "--regime",
            "US-GAAP",
            "--date",
            "2026-03-20",
            "--key",
            "change-law",
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}\n{err}");
    assert_eq!(frontier(&book), before);
    let path = dir.join("new-policy.review").display().to_string();
    let reviewed = doc(&ok(
        &book,
        "review policy change",
        &[
            "chart",
            "lot-policy",
            "set",
            "--account",
            "1400",
            "--law",
            "LIFO",
            "--regime",
            "US-GAAP",
            "--date",
            "2026-03-20",
            "--key",
            "change-law",
            "--review-out",
            &path,
            "--json",
        ],
    ));
    assert_eq!(frontier(&book), before);
    let mut approvals = Vec::new();
    for principal in ["controller", "reviewer"] {
        let approval = doc(&ok(
            &book,
            "approve policy",
            &[
                "approve",
                "--proposal",
                text(&reviewed, "proposal_digest"),
                "--as",
                principal,
                "--sign-key",
                &signing_key(&book, principal),
                "--json",
            ],
        ));
        approvals.push(text(&approval, "approval_vid").to_string());
    }
    ok(
        &book,
        "publish approved policy",
        &[
            "chart",
            "lot-policy",
            "set",
            "--review",
            &path,
            "--digest",
            text(&reviewed, "review_digest"),
            "--approval",
            &approvals[0],
            "--approval",
            &approvals[1],
            "--json",
        ],
    );
    let selected = doc(&ok(
        &book,
        "show current policy",
        &["chart", "lot-policy", "show", "--account", "1400", "--json"],
    ));
    assert_eq!(text(&selected, "law"), "LIFO");
    let earlier = before.render();
    let historical = ok(
        &book,
        "show the earlier recorded policy",
        &[
            "chart",
            "lot-policy",
            "show",
            "--account",
            "1400",
            "--as-known-at",
            &earlier,
            "--json",
        ],
    );
    assert_eq!(field(&historical, "known_at"), Some(earlier.as_str()));
    assert_eq!(text(&doc(&historical), "law"), "FIFO");
    let (code, out, _) = run(
        &book,
        "reject history on a chart command without a selector",
        &["chart", "list", "--as-known-at", &earlier, "--json"],
    );
    assert_eq!(code, 2, "{out}");
    let current = doc(&ok(
        &book,
        "old effective date under current law",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "12.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-15",
            "--key",
            "current-law",
            "--evidence",
            &evidence,
            "--review-only",
            "--json",
        ],
    ));
    assert_eq!(text(&current, "law"), "LIFO");
    assert_eq!(
        arr(&current, "legs")
            .iter()
            .filter(|leg| text(leg, "amount") == "40.00 USD")
            .count(),
        2
    );
    Ok(())
}

fn disposal_review(book: &Path, evidence: &str, account: &str, key: &str) -> Json {
    doc(&ok(
        book,
        "retain disposal for batch",
        &[
            "dispose",
            "--account",
            account,
            "--quantity",
            "5.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-15",
            "--key",
            key,
            "--evidence",
            evidence,
            "--review-only",
            "--json",
        ],
    ))
}

fn review_member(review: &Json) -> Json {
    json::obj(vec![
        ("review", json::s(text(review, "bytes"))),
        ("review_digest", json::s(text(review, "review_digest"))),
    ])
}

fn retained_disposal(review: &Json) -> fa::PostIntent {
    let bytes = text(review, "bytes")
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    fa::PostIntent::decode(&bytes).unwrap()
}

fn intent_member(intent: &fa::PostIntent) -> Json {
    let bytes: String = intent
        .canonical_bytes()
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    json::obj(vec![
        ("review", json::s(bytes)),
        ("review_digest", json::s(hex_of(&intent.digest().unwrap()))),
    ])
}

fn batch_file(dir: &Path, key: &str, members: Vec<Json>) -> String {
    write(
        dir,
        &format!("{key}.json"),
        &json::obj(vec![
            ("idempotency_key", json::s(key)),
            ("intents", Json::Arr(members)),
        ])
        .render(),
    )
}

fn batch_fixture() -> std::io::Result<(PathBuf, PathBuf, String, Json, Json)> {
    let (dir, book, evidence) = setup("FIFO")?;
    let chart = write(
        &dir,
        "second-inventory.json",
        r#"{"accounts":[{"code":"1401","name":"Second inventory","type":"Asset","unit":"any"}]}"#,
    );
    ok(
        &book,
        "second inventory account",
        &[
            "chart",
            "import",
            &chart,
            "--key",
            "second-inventory-chart",
            "--json",
        ],
    );
    ok(
        &book,
        "second inventory policy",
        &[
            "chart",
            "lot-policy",
            "set",
            "--account",
            "1401",
            "--law",
            "FIFO",
            "--regime",
            "US-GAAP",
            "--date",
            "2026-03-01",
            "--key",
            "second-inventory-policy",
            "--json",
        ],
    );
    let acquisition = write(
        &dir,
        "second-inventory-acquisition.json",
        r#"{
        "effective_date":"2026-03-05","idempotency_key":"second-inventory-acquisition","legs":[
            {"side":"debit","account":"1401","amount":"10.000000 SHARE"},
            {"side":"credit","account":"1499","amount":"10.000000 SHARE"},
            {"side":"debit","account":"1401","amount":"50.00 USD"},
            {"side":"credit","account":"1000","amount":"50.00 USD"}
        ]}"#,
    );
    ok(
        &book,
        "second inventory acquisition",
        &[
            "post",
            "--intent",
            &acquisition,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    let before = frontier(&book);
    let first = disposal_review(&book, &evidence, "1400", "batch-first-disposal");
    let second = disposal_review(&book, &evidence, "1401", "batch-second-disposal");
    assert_eq!(first.get("known_at"), second.get("known_at"));
    assert_eq!(
        frontier(&book),
        before,
        "retaining both proposals must not publish"
    );
    Ok((dir, book, evidence, first, second))
}

fn remaining_lots(book: &Path, account: &str) -> Vec<(String, String)> {
    let lots = doc(&ok(
        book,
        "remaining lots",
        &["gl", "lots", "--account", account, "--json"],
    ));
    let mut remaining = arr(&lots, "lots")
        .iter()
        .map(|lot| {
            (
                text(lot, "open_quantity").to_string(),
                text(lot, "open_cost").to_string(),
            )
        })
        .collect::<Vec<_>>();
    remaining.sort();
    remaining
}

fn lot_agent_token(dir: &Path, book: &Path) -> String {
    let token = dir.join("lot-agent.token").display().to_string();
    ok(
        book,
        "issue inventory agent",
        &[
            "capability",
            "issue",
            "--holder",
            "inventory-agent",
            "--profile",
            "agent",
            "--op",
            "read",
            "--op",
            "post",
            "--out",
            &token,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "post",
            "--json",
        ],
    );
    token
}

fn lot_agent_review(book: &Path, token: &str, evidence: &str, account: &str, key: &str) -> Json {
    lot_agent_review_with_targets(book, token, evidence, account, key, &[])
}

fn lot_agent_review_with_targets(
    book: &Path,
    token: &str,
    evidence: &str,
    account: &str,
    key: &str,
    targets: &[String],
) -> Json {
    let mut args = vec![
        "--token",
        token,
        "dispose",
        "--account",
        account,
        "--quantity",
        "5.000000 SHARE",
        "--quantity-offset",
        "1499",
        "--cost-offset",
        "5100",
        "--date",
        "2026-03-15",
        "--key",
        key,
        "--evidence",
        evidence,
        "--review-only",
        "--json",
    ];
    for target in targets {
        args.extend(["--target", target.as_str()]);
    }
    doc(&ok(book, "agent retains disposal review", &args))
}

#[test]
fn post_only_confined_agent_prepares_and_appends_a_lot_review_without_read() -> std::io::Result<()>
{
    post_only_lot_review_workflow("FIFO")
}

#[test]
fn post_only_confined_agent_selects_specific_lots_without_entry_read() -> std::io::Result<()> {
    post_only_lot_review_workflow("SpecificId")
}

fn post_only_lot_review_workflow(law: &str) -> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};

    let (dir, book, evidence) = setup(law)?;
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let open = || Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
    // The calling owner supplies only a named acquisition handle to the
    // Agent. Choosing the later, cheaper layer distinguishes SpecificId from
    // FIFO; the confined command must authenticate it without a read grant.
    let targets = if law == "SpecificId" {
        let owner = open();
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        let quantity_unit = owner.context().units.lookup("SHARE").unwrap();
        let account = fa_model::account_vid(owner.context().book_id, "1400");
        let source = owner
            .open_items(&read_cap, Some(account), None)
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|item| {
                item.unit_id == quantity_unit.0
                    && item.effective_date == fa_time::DateDay::parse("2026-03-10").unwrap()
            })
            .unwrap();
        vec![format!("{:032x}:{}", source.entry.0, source.ordinal)]
    } else {
        Vec::new()
    };
    let name = "post-only-inventory-review";
    let branch = fa_model::draft_branch(open().context().book_id, name);
    let branch_hex = branch.to_hex();
    let token = dir.join("post-only-lot-agent.token").display().to_string();
    ok(
        &book,
        "issue post-only inventory agent confined to its draft",
        &[
            "capability",
            "issue",
            "--holder",
            "inventory-agent",
            "--profile",
            "agent",
            "--op",
            "post",
            "--branch",
            &branch_hex,
            "--out",
            &token,
            "--grant",
            "issue_capability",
            "--grant",
            "post",
            "--json",
        ],
    );
    let issued = fa_policy::CapabilityToken::decode(&std::fs::read(&token)?).unwrap();
    assert!(issued.capability().holds(fa_policy::Op::Post));
    assert!(!issued.capability().holds(fa_policy::Op::Read));
    assert_eq!(issued.capability().branch(), Some(branch));
    ok(
        &book,
        "open the confined inventory draft",
        &["--token", &token, "draft", "new", name, "--json"],
    );

    let before = frontier(&book);
    for (step, args) in [
        (
            "general balance read remains forbidden",
            vec!["--token", &token, "tb", "--period", "FY2026-P03", "--json"],
        ),
        (
            "direct disposal remains forbidden",
            vec![
                "--token",
                &token,
                "dispose",
                "--account",
                "1400",
                "--quantity",
                "5.000000 SHARE",
                "--quantity-offset",
                "1499",
                "--cost-offset",
                "5100",
                "--date",
                "2026-03-15",
                "--key",
                "direct-confined-disposal",
                "--evidence",
                &evidence,
                "--json",
            ],
        ),
    ] {
        let (code, out, err) = run(&book, step, &args);
        assert_eq!(code, 7, "{step}: {out}\n{err}");
        assert_eq!(
            field(&out, "refusal_id"),
            Some(fa_journal::refusal::code::CAPABILITY)
        );
        assert_eq!(frontier(&book), before, "refused access publishes nothing");
    }
    if let Some(target) = targets.first() {
        let (vid, _) = target.rsplit_once(':').unwrap();
        let (code, out, err) = run(
            &book,
            "named lot source still grants no entry read",
            &["--token", &token, "entry", "show", vid, "--json"],
        );
        assert_eq!(code, 7, "{out}\n{err}");
        assert_eq!(frontier(&book), before);
    }

    // This helper deliberately supplies --review-only without --draft. The
    // source admission must resolve the owned draft from the issued branch.
    let review = lot_agent_review_with_targets(
        &book,
        &token,
        &evidence,
        "1400",
        "confined-lot-review",
        &targets,
    );
    let original = retained_disposal(&review);
    assert_eq!(text(&review, "law"), law);
    let expected_cost = if law == "SpecificId" {
        "10.00 USD"
    } else {
        "50.00 USD"
    };
    assert_eq!(
        arr(&review, "legs")
            .iter()
            .filter(|leg| text(leg, "amount") == expected_cost)
            .count(),
        2
    );
    let batch = batch_file(&dir, "confined-lot-batch", vec![review_member(&review)]);
    let planned = ok_bound_batch(
        &book,
        "append the exact post-only lot review",
        &token,
        &batch,
        name,
    );
    assert_eq!(field(&planned, "event"), Some("draft_planned"));
    let view = open()
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            name,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(view.intents.len(), 1);
    assert_eq!(view.intents[0].intent, original);
    let reviewed_entry = view.intents[0].resolved_entry.as_ref().unwrap();

    let promoted = doc(&ok(
        &book,
        "independent controller promotes the exact confined review",
        &[
            "draft",
            "promote",
            name,
            "--as",
            "controller",
            "--yes",
            "--json",
        ],
    ));
    assert_eq!(arr(&promoted, "entries").len(), 1);
    let vid = fgdb_types::VId(
        u128::from_str_radix(arr(&promoted, "entries")[0].as_str().unwrap(), 16).unwrap(),
    );
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let (posted, at) = open().read_entry(&read_cap, vid).unwrap().unwrap().unwrap();
    assert_eq!(posted, *reviewed_entry);
    assert_eq!(posted.proposal, *original.proposal());
    assert_eq!(Some(i128::from(at.0)), int(&promoted, "recorded_at"));
    assert_eq!(
        remaining_lots(&book, "1400"),
        if law == "SpecificId" {
            vec![
                ("10.000000 SHARE".into(), "100.00 USD".into()),
                ("5.000000 SHARE".into(), "10.00 USD".into()),
            ]
        } else {
            vec![
                ("10.000000 SHARE".into(), "20.00 USD".into()),
                ("5.000000 SHARE".into(), "50.00 USD".into()),
            ]
        }
    );
    Ok(())
}

/// fa-r8zg.48: an agent confined to some accounts learns nothing about the
/// others from `fa dispose`. A hidden account and one the book does not have
/// are refused in the same words, whichever option names them.
#[test]
fn a_scoped_agent_cannot_tell_a_hidden_account_from_a_missing_one() -> std::io::Result<()> {
    let (dir, book, evidence) = setup("FIFO")?;
    let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
    let book_id = fa::Book::open_dir(&book, keys, fa::Entropy::production())
        .unwrap()
        .context()
        .book_id;
    let codes = ["1400", "1499", "5100"];
    for (index, hidden) in codes.into_iter().enumerate() {
        // The holder's name is in every envelope, so it names no account.
        let name = format!("scoped-agent-{index}");
        let branch = fa_model::draft_branch(book_id, &name).to_hex();
        let token = dir.join(format!("{name}.token")).display().to_string();
        let mut issue = vec![
            "capability",
            "issue",
            "--holder",
            &name,
            "--profile",
            "agent",
            "--op",
            "post",
            "--branch",
            &branch,
            "--out",
            &token,
            "--grant",
            "issue_capability",
            "--grant",
            "post",
            "--json",
        ];
        for held in codes.iter().filter(|code| **code != hidden) {
            issue.extend(["--account", *held]);
        }
        ok(&book, "issue an account-scoped agent", &issue);
        ok(
            &book,
            "open the scoped agent's draft",
            &["--token", &token, "draft", "new", &name, "--json"],
        );
        let refused = |named: &str| {
            let [account, quantity_offset, cost_offset] =
                codes.map(|code| if code == hidden { named } else { code });
            let (code, out, err) = run(
                &book,
                "dispose outside the scope",
                &[
                    "--token",
                    &token,
                    "dispose",
                    "--account",
                    account,
                    "--quantity",
                    "5.000000 SHARE",
                    "--quantity-offset",
                    quantity_offset,
                    "--cost-offset",
                    cost_offset,
                    "--date",
                    "2026-03-15",
                    "--key",
                    "outside-scope",
                    "--evidence",
                    &evidence,
                    "--review-only",
                    "--json",
                ],
            );
            assert_eq!(code, 7, "{named}: {out}{err}");
            assert_eq!(
                field(&out, "refusal_id"),
                Some(fa_journal::refusal::code::CAPABILITY)
            );
            assert!(out.contains(named), "the typed code is said back: {out}");
            // The refusal's instance id hashes its message, which names the
            // typed code, so the two ids differ. Its `known_at` is the head
            // after the AccessEvent the refused review commits first (plan
            // §9.7), so it is compared apart. Everything else must match: its
            // `where` too, which would locate an account that exists.
            let mut known_at = Vec::new();
            let lines: Vec<String> = out
                .lines()
                .map(|line| {
                    let mut envelope = json::parse(line).expect("robot JSON");
                    if let Json::Obj(fields) = &mut envelope {
                        if let Some((_, Json::Obj(coordinate))) =
                            fields.iter_mut().find(|(key, _)| key == "coordinate")
                            && let Some((_, at)) =
                                coordinate.iter_mut().find(|(key, _)| key == "known_at")
                        {
                            known_at.push(std::mem::replace(at, Json::Null));
                        }
                        if let Some((_, Json::Obj(data))) =
                            fields.iter_mut().find(|(key, _)| key == "data")
                            && let Some((_, Json::Obj(refusal))) =
                                data.iter_mut().find(|(key, _)| key == "refusal")
                        {
                            refusal.retain(|(key, _)| key != "id");
                        }
                    }
                    envelope.render().replace(named, "ACCOUNT")
                })
                .collect();
            (lines, err.replace(named, "ACCOUNT"), known_at)
        };
        let (hidden_lines, hidden_err, hidden_at) = refused(hidden);
        let (missing_lines, missing_err, missing_at) = refused("9999");
        // Both refusals journal the same one AccessEvent: the second is
        // exactly one commit later, whichever account the first named.
        let [Json::Int(first)] = hidden_at.as_slice() else {
            panic!("{hidden}: one envelope with a known_at, got {hidden_at:?}");
        };
        assert_eq!(missing_at, [Json::Int(first + 1)], "{hidden}");
        assert_eq!(
            (hidden_lines, hidden_err),
            (missing_lines, missing_err),
            "{hidden}"
        );
    }
    Ok(())
}

#[test]
fn agent_lot_reviews_rehearse_in_a_draft_and_promote_with_original_bytes() -> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};

    let (dir, book, evidence, _, _) = batch_fixture()?;
    let token = lot_agent_token(&dir, &book);
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let open = || Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
    let name = "inventory-review";
    ok(
        &book,
        "agent opens draft",
        &["--token", &token, "draft", "new", name, "--json"],
    );
    let mut reviews = Vec::new();
    let mut batches = Vec::new();
    for (account, key) in [("1400", "first-draft-lot"), ("1401", "second-draft-lot")] {
        let Json::Int(before) = frontier(&book) else {
            panic!("book info reports an integer frontier");
        };
        let review = lot_agent_review(&book, &token, &evidence, account, key);
        // A bound session journals its access receipt before it reads
        // (access_log.rs); the review itself publishes no entry.
        assert_eq!(
            frontier(&book),
            Json::Int(before + 1),
            "review preparation publishes only its access record"
        );
        let batch = batch_file(&dir, key, vec![review_member(&review)]);
        let planned = ok_bound_batch(
            &book,
            "append independently reviewed inventory",
            &token,
            &batch,
            name,
        );
        assert_eq!(field(&planned, "event"), Some("draft_planned"));
        reviews.push(retained_disposal(&review));
        batches.push(batch);
    }
    assert!(
        reviews[0]
            .proposal()
            .lot_disposal_basis()
            .unwrap()
            .unwrap()
            .known_at
            < reviews[1]
                .proposal()
                .lot_disposal_basis()
                .unwrap()
                .unwrap()
                .known_at
    );
    let view = open()
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            name,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(view.intents.len(), 2);
    for (planned, original) in view.intents.iter().zip(&reviews) {
        assert_eq!(planned.intent, *original);
    }
    let original_first = remaining_lots(&book, "1400");
    let original_second = remaining_lots(&book, "1401");
    let Json::Int(before) = frontier(&book) else {
        panic!("book info reports an integer frontier");
    };
    let certificate = dir.join("lot-draft.cert").display().to_string();
    let reviewed = ok(
        &book,
        "rehearse complete lot draft",
        &[
            "close",
            "dry-run",
            "--period",
            "FY2026-P03",
            "--draft",
            name,
            "--certificate-out",
            &certificate,
            "--json",
        ],
    );
    let reviewed = doc(reviewed.lines().next().unwrap());
    assert_eq!(int(&reviewed, "plans"), Some(2));
    assert_eq!(arr(&reviewed, "entries").len(), 2);
    // --certificate-out retains the review certificate (a storage-only
    // publication, fa draft_review.rs); no entry posts and no lot moves.
    assert_eq!(
        frontier(&book),
        Json::Int(before + 1),
        "the rehearsal publishes only its retained certificate"
    );
    assert_eq!(remaining_lots(&book, "1400"), original_first);
    assert_eq!(remaining_lots(&book, "1401"), original_second);

    let before_promotion = frontier(&book);
    let (code, out, err) = run(
        &book,
        "agent cannot promote its inventory draft",
        &["--token", &token, "draft", "promote", name, "--json"],
    );
    assert_eq!(code, 7, "{out}\n{err}");
    let (code, out, err) = run(
        &book,
        "draft owner cannot self-approve with an owner capability",
        &[
            "draft",
            "promote",
            name,
            "--as",
            "inventory-agent",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-008"));
    assert_eq!(
        frontier(&book),
        before_promotion,
        "refused promotions publish nothing"
    );

    let promoted = doc(&ok(
        &book,
        "controller promotes exact inventory relief",
        &[
            "draft",
            "promote",
            name,
            "--as",
            "controller",
            "--yes",
            "--json",
        ],
    ));
    // The rehearsal names each entry with its digest; promotion publishes
    // exactly those entries.
    let rehearsed: Vec<&str> = arr(&reviewed, "entries")
        .iter()
        .map(|entry| text(entry, "vid"))
        .collect();
    let published: Vec<&str> = arr(&promoted, "entries")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert_eq!(published, rehearsed);
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    for (vid, original) in arr(&promoted, "entries").iter().zip(&reviews) {
        let vid = fgdb_types::VId(u128::from_str_radix(vid.as_str().unwrap(), 16).unwrap());
        let (entry, at) = open().read_entry(&read_cap, vid).unwrap().unwrap().unwrap();
        assert_eq!(entry.proposal, *original.proposal());
        assert_eq!(Some(i128::from(at.0)), int(&promoted, "recorded_at"));
    }
    assert_eq!(
        remaining_lots(&book, "1400"),
        vec![
            ("10.000000 SHARE".into(), "20.00 USD".into()),
            ("5.000000 SHARE".into(), "50.00 USD".into()),
        ]
    );
    assert_eq!(
        remaining_lots(&book, "1401"),
        vec![("5.000000 SHARE".into(), "25.00 USD".into())]
    );
    let after = frontier(&book);
    let replayed = ok(
        &book,
        "replay original lot draft certificate",
        &["replay", &certificate, "--json"],
    );
    assert_eq!(doc(&replayed), reviewed);
    for batch in &batches {
        let retry = ok_bound_batch(
            &book,
            "retry original draft append after promotion",
            &token,
            batch,
            name,
        );
        assert!(
            retry
                .lines()
                .all(|line| field(line, "already_recorded") == Some("true"))
        );
    }
    let retry = doc(&ok(
        &book,
        "retry independent lot promotion",
        &[
            "draft",
            "promote",
            name,
            "--as",
            "controller",
            "--yes",
            "--json",
        ],
    ));
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(retry.get("entries"), promoted.get("entries"));
    assert_eq!(frontier(&book), after);
    Ok(())
}

#[test]
fn stale_lot_draft_refuses_promotion_without_partial_inventory_relief() -> std::io::Result<()> {
    let (dir, book, evidence, _, _) = batch_fixture()?;
    let token = lot_agent_token(&dir, &book);
    let name = "stale-inventory-review";
    ok(
        &book,
        "agent opens stale draft",
        &["--token", &token, "draft", "new", name, "--json"],
    );
    let first = lot_agent_review(&book, &token, &evidence, "1400", "stale-draft-first");
    let second = lot_agent_review(&book, &token, &evidence, "1401", "stale-draft-second");
    let batch = batch_file(
        &dir,
        "stale-lot-draft",
        vec![review_member(&first), review_member(&second)],
    );
    ok_bound_batch(&book, "append two lot reviews", &token, &batch, name);
    ok(
        &book,
        "competing second inventory disposal",
        &[
            "dispose",
            "--account",
            "1401",
            "--quantity",
            "1.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-15",
            "--key",
            "competing-disposal",
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    let before = frontier(&book);
    let first_before = remaining_lots(&book, "1400");
    let second_before = remaining_lots(&book, "1401");
    let (code, out, err) = run(
        &book,
        "refuse stale second source atomically",
        &[
            "draft",
            "promote",
            name,
            "--as",
            "controller",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 6, "{out}\n{err}");
    assert_eq!(
        field(&out, "refusal_id"),
        Some(fa_journal::refusal::code::PLAN_INVALIDATED)
    );
    assert!(out.contains("batch member 1"), "{out}");
    assert_eq!(frontier(&book), before);
    assert_eq!(remaining_lots(&book, "1400"), first_before);
    assert_eq!(remaining_lots(&book, "1401"), second_before);
    let view = doc(&ok(
        &book,
        "stale draft stays open",
        &["draft", "show", name, "--json"],
    ));
    assert_eq!(text(view.get("draft").unwrap(), "state"), "open");
    Ok(())
}

#[test]
fn inline_disposal_reviews_plan_commit_and_retry_one_atomic_batch() -> std::io::Result<()> {
    let (dir, book, evidence, first, second) = batch_fixture()?;
    let before = frontier(&book);
    let batch = batch_file(
        &dir,
        "two-inventories",
        vec![review_member(&first), review_member(&second)],
    );
    let plan = dir.join("two-inventories.plan").display().to_string();
    let preview = ok(
        &book,
        "plan both reviewed disposals",
        &[
            "batch",
            "--intent",
            &batch,
            "--dry-run",
            "--plan-out",
            &plan,
            "--json",
        ],
    );
    assert_eq!(field(&preview, "event"), Some("batch_plan"));
    assert_eq!(frontier(&book), before);
    let suggested = suggested_commit(&preview);
    assert_eq!(
        suggested,
        [
            "commit",
            "--plan",
            plan.as_str(),
            "--grant",
            "read",
            "--json"
        ],
        "reviewed disposal members imply read"
    );
    let suggested: Vec<&str> = suggested.iter().map(String::as_str).collect();
    let committed = ok(&book, "commit both reviewed disposals", &suggested);
    assert_eq!(field(&committed, "event"), Some("batch_plan_committed"));
    assert_eq!(
        doc(&committed).get("already_recorded"),
        Some(&Json::Bool(false))
    );
    let after = frontier(&book);
    let Json::Int(before_seq) = before else {
        panic!("integer frontier");
    };
    assert_eq!(
        after,
        Json::Int(before_seq + 1),
        "both entries share one publication"
    );
    assert_eq!(
        remaining_lots(&book, "1400"),
        vec![
            ("10.000000 SHARE".into(), "20.00 USD".into()),
            ("5.000000 SHARE".into(), "50.00 USD".into()),
        ]
    );
    assert_eq!(
        remaining_lots(&book, "1401"),
        vec![("5.000000 SHARE".into(), "25.00 USD".into())]
    );
    let repeated = ok(
        &book,
        "retry unchanged review batch",
        &["batch", "--intent", &batch, "--json"],
    );
    assert_eq!(field(&repeated, "event"), Some("batch_posted"));
    assert_eq!(
        doc(&repeated).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(arr(&doc(&repeated), "members").len(), 2);
    assert_eq!(frontier(&book), after);

    let fresh_first = disposal_review(&book, &evidence, "1400", "stale-batch-first");
    let fresh_second = disposal_review(&book, &evidence, "1401", "stale-batch-second");
    let stale = batch_file(
        &dir,
        "stale-batch",
        vec![review_member(&fresh_first), review_member(&fresh_second)],
    );
    let unrelated = write(
        &dir,
        "between-review-and-post.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"between-review-and-post","legs":[{"side":"debit","account":"5100","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    ok(
        &book,
        "intervening ordinary entry",
        &[
            "post",
            "--intent",
            &unrelated,
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    let changed = frontier(&book);
    let (code, out, err) = run(
        &book,
        "refuse stale inline reviews",
        &["batch", "--intent", &stale, "--json"],
    );
    assert_eq!(code, 6, "{out}\n{err}");
    assert_eq!(frontier(&book), changed);
    let retry = ok(
        &book,
        "retry recorded batch after later activity",
        &["batch", "--intent", &batch, "--json"],
    );
    assert_eq!(doc(&retry).get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(frontier(&book), changed);
    Ok(())
}

#[test]
fn inline_disposal_batches_refuse_changed_reviews_and_later_poison_atomically()
-> std::io::Result<()> {
    let (dir, book, _evidence, first, second) = batch_fixture()?;
    let before = frontier(&book);
    let before_first = remaining_lots(&book, "1400");
    let before_second = remaining_lots(&book, "1401");
    let valid = retained_disposal(&second);
    let mut refusals = Vec::new();
    let wrong_digest = format!(
        "{}{}",
        if text(&second, "review_digest").starts_with('0') {
            "1"
        } else {
            "0"
        },
        &text(&second, "review_digest")[1..]
    );
    refusals.push((
        "wrong-digest",
        json::obj(vec![
            ("review", json::s(text(&second, "bytes"))),
            ("review_digest", json::s(wrong_digest)),
        ]),
        2,
    ));
    let path = write(&dir, "must-not-read.review", text(&second, "bytes"));
    for (name, review) in [("nested-host-path", path.as_str()), ("nested-stdin", "-")] {
        refusals.push((
            name,
            json::obj(vec![
                ("review", json::s(review)),
                ("review_digest", json::s(text(&second, "review_digest"))),
            ]),
            2,
        ));
    }
    refusals.push((
        "extra-member-field",
        json::obj(vec![
            ("review", json::s(text(&second, "bytes"))),
            ("review_digest", json::s(text(&second, "review_digest"))),
            ("idempotency_key", json::s("replace-sealed-key")),
        ]),
        2,
    ));
    for name in [
        "wrong-book",
        "wrong-principal",
        "wrong-branch",
        "wrong-class",
        "missing-basis",
    ] {
        let mut proposal = valid.proposal().clone();
        match name {
            "wrong-book" => proposal.book_id.0[0] ^= 1,
            "wrong-principal" => proposal.principal_ref.0 ^= 1,
            "wrong-branch" => proposal.branch_id.0[0] ^= 1,
            "wrong-class" => proposal.class = fa_model::EntryClass::ADJUSTING,
            "missing-basis" => proposal.extensions.clear(),
            _ => unreachable!(),
        }
        let intent = fa::PostIntent::new(proposal, vec![]).unwrap();
        refusals.push((name, intent_member(&intent), 2));
    }
    let with_approval = fa::PostIntent::new(
        valid.proposal().clone(),
        vec![fa_model::ApprovalRef {
            approval_vid: fgdb_types::VId(1),
            approved_digest: valid.proposal().proposal_digest().unwrap(),
        }],
    )
    .unwrap();
    refusals.push(("unexpected-approval", intent_member(&with_approval), 2));
    // This member passes the transport checks with canonical bytes and a new
    // matching digest. Only the independent kernel derivation can reject it,
    // after the first member has already been staged in the transaction.
    let mut poisoned = valid.proposal().clone();
    assert_eq!(poisoned.legs.len(), 4);
    poisoned.legs[2].amount.mantissa += 1;
    poisoned.legs[3].amount.mantissa += 1;
    poisoned.unit_totals = fa_model::EntryPayload::fold_unit_totals(&poisoned.legs).unwrap();
    let poisoned = fa::PostIntent::new(poisoned, vec![]).unwrap();
    refusals.push(("later-cost-plug", intent_member(&poisoned), 3));
    for (name, member, expected_exit) in refusals {
        let path = batch_file(&dir, name, vec![review_member(&first), member]);
        let (code, out, err) = run(&book, name, &["batch", "--intent", &path, "--json"]);
        assert_eq!(code, expected_exit, "{name}: {out}\n{err}");
        assert!(
            text(&doc(&out), "message").contains("member 1"),
            "{name}: {out}"
        );
        assert_eq!(
            frontier(&book),
            before,
            "{name} published part of the batch"
        );
        assert_eq!(remaining_lots(&book, "1400"), before_first, "{name}");
        assert_eq!(remaining_lots(&book, "1401"), before_second, "{name}");
    }
    let valid_batch = batch_file(
        &dir,
        "after-refusals",
        vec![review_member(&first), review_member(&second)],
    );
    let posted = ok(
        &book,
        "commit untouched reviews after every refusal",
        &["batch", "--intent", &valid_batch, "--json"],
    );
    assert_eq!(
        doc(&posted).get("already_recorded"),
        Some(&Json::Bool(false))
    );
    assert_eq!(
        remaining_lots(&book, "1401"),
        vec![("5.000000 SHARE".into(), "25.00 USD".into())]
    );
    Ok(())
}

/// fa-0hs4.9: a direct `fa dispose --dry-run` names the lot law that priced
/// the relief beside the legs it derived, agrees with the review of the same
/// disposal, and writes nothing.
#[test]
fn dispose_dry_run_names_law_and_derived_legs() -> std::io::Result<()> {
    // Lots: 10 SHARE at 100.00 (03-05), then 10 SHARE at 20.00 (03-10).
    for (law, relieved) in [
        ("FIFO", "104.00 USD"),
        ("LIFO", "40.00 USD"),
        ("WeightedAverage", "72.00 USD"),
    ] {
        let (_dir, book, evidence) = setup(law)?;
        let before = frontier(&book);
        let disposal = |mode: &'static str| {
            vec![
                "dispose",
                "--account",
                "1400",
                "--quantity",
                "12.000000 SHARE",
                "--quantity-offset",
                "1499",
                "--cost-offset",
                "5100",
                "--date",
                "2026-03-15",
                "--key",
                "rehearsed-disposal",
                "--evidence",
                evidence.as_str(),
                mode,
                "--json",
            ]
        };
        let rehearsed = ok(&book, "dry run", &disposal("--dry-run"));
        assert_eq!(field(&rehearsed, "event"), Some("plan"), "{law}");
        let plan = doc(&rehearsed);
        let basis = plan.get("lot_disposal").expect("lot_disposal");
        assert_eq!(text(basis, "law"), law);
        assert_eq!(text(basis, "regime"), "US-GAAP");
        assert_eq!(text(basis, "account"), "1400");
        assert_eq!(text(basis, "quantity"), "12.000000 SHARE");
        let legs = arr(&plan, "legs")
            .iter()
            .map(|leg| {
                (
                    text(leg, "account").to_string(),
                    text(leg, "side").to_string(),
                    text(leg, "amount").to_string(),
                )
            })
            .collect::<Vec<_>>();
        for (account, side, amount) in [
            ("1400", "credit", "12.000000 SHARE"),
            ("1499", "debit", "12.000000 SHARE"),
            ("5100", "debit", relieved),
            ("1400", "credit", relieved),
        ] {
            let expected = (account.to_string(), side.to_string(), amount.to_string());
            assert!(
                legs.contains(&expected),
                "{law}: no derived leg {expected:?} in {legs:?}"
            );
        }
        assert_eq!(legs.len(), 4, "{law}: {legs:?}");
        assert_eq!(frontier(&book), before, "{law}: the dry run wrote");

        // The review of the same disposal states the same basis.
        let reviewed = ok(&book, "review", &disposal("--review-only"));
        let review = doc(&reviewed);
        for key in [
            "law",
            "regime",
            "rounding_law",
            "quantity",
            "policy_entry",
            "policy_digest",
            "account_vid",
        ] {
            assert_eq!(text(basis, key), text(&review, key), "{law}: {key}");
        }
        assert_eq!(basis.get("known_at"), review.get("known_at"), "{law}");

        // A human reader of the rehearsal sees the law too.
        let mut human = disposal("--dry-run");
        human.pop();
        let (code, out, err) = fa(Some(&book), &human);
        assert_eq!(code, 0, "{law}: {err}");
        assert!(
            out.contains(&format!(
                "Lot disposal: 12.000000 SHARE from 1400 under {law} (US-GAAP"
            )),
            "{law}: {out}"
        );
        assert_eq!(frontier(&book), before, "{law}: the review wrote");
    }
    Ok(())
}

/// Purchases are entered first, sales afterwards, as paperwork arrives. Under
/// LIFO a purchase dated after the sale would be taken first if it counted:
/// 2.00 a share instead of 10.00.
#[test]
fn a_sale_entered_after_a_later_purchase_takes_the_goods_of_its_own_date() -> std::io::Result<()> {
    // 10 SHARE at 10.00 on 03-05, 10 SHARE at 2.00 on 03-10.
    let (_dir, book, evidence) = invoice::fixture("LIFO")?;
    let dispose = |date: &'static str, key: &'static str, quantity: &'static str| {
        vec![
            "dispose",
            "--account",
            "1400",
            "--quantity",
            quantity,
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            date,
            "--key",
            key,
            "--evidence",
            evidence.as_str(),
            "--json",
        ]
    };
    let refused = |step: &str, args: &[&str]| {
        let before = frontier(&book);
        let (code, out, err) = run(&book, step, args);
        assert_eq!(code, 3, "{step}: {out}\n{err}");
        assert_eq!(frontier(&book), before, "{step}: a refusal wrote");
        doc(&out)
    };

    ok(
        &book,
        "sale of the 7th",
        &dispose("2026-03-07", "sale-7", "4.000000 SHARE"),
    );
    assert_eq!(
        remaining_lots(&book, "1400"),
        [
            ("10.000000 SHARE".to_string(), "20.00 USD".to_string()),
            ("6.000000 SHARE".to_string(), "60.00 USD".to_string()),
        ]
    );
    let line = "qty=2 unit_price=\"25.00 USD\" inventory=1400 quantity_unit=SHARE quantity_offset=1499 cost_offset=5100 lot_law=LIFO";
    assert_eq!(
        invoice::dated_sale_and_its_cost(&book, &evidence, "INV-8", "2026-03-08", line),
        ("2026-03-08".to_string(), "20.00 USD".to_string())
    );

    // 4 are left on the 9th; `fa gl lots` shows 14, so the shortage says for
    // which day it holds.
    let short = refused(
        "more than was there",
        &dispose("2026-03-09", "sale-9", "5.000000 SHARE"),
    );
    assert!(
        text(&short, "message").contains("only 4.000000 SHARE is open on 2026-03-09"),
        "{short:?}"
    );

    // A sale of the 20th takes 10 at 2.00 and 1 at 10.00, so a sale of the
    // 9th would have changed its cost.
    let later = doc(&ok(
        &book,
        "sale of the 20th",
        &dispose("2026-03-20", "sale-20", "11.000000 SHARE"),
    ));
    let later = text(&later, "vid").to_string();
    let blocked = refused(
        "a sale before a recorded sale",
        &dispose("2026-03-09", "sale-9", "3.000000 SHARE"),
    );
    let place = blocked.get("refusal").unwrap().get("where").unwrap();
    assert_eq!(text(place, "later_entry"), later);
    assert_eq!(text(place, "later_date"), "2026-03-20");
    let shown = format!("fa entry show {later}");
    assert!(text(&blocked, "fix").contains(&shown), "{blocked:?}");
    let words: Vec<_> = shown.split(' ').skip(1).chain(["--json"]).collect();
    ok(&book, "the entry it names", &words);

    // The invoice of the 8th once more. Its goods are gone and the later sale
    // is in its way too, but reversing that sale would be wrong advice: the
    // invoice is already entered, and a second person is told so.
    let repeated = invoice::dated_sale(&evidence, "INV-8", "2026-03-08", line);
    let mut second: Vec<_> = repeated.iter().map(String::as_str).collect();
    second.extend(["--as", "second-clerk"]);
    let before = frontier(&book);
    let (code, out, err) = run(&book, "the same invoice by a second person", &second);
    assert_eq!(code, 6, "{out}\n{err}");
    assert_eq!(frontier(&book), before, "a refusal wrote");
    let entered = doc(&out);
    assert_eq!(text(&entered, "refusal_id"), "FA-REF-032", "{entered:?}");
    assert!(
        text(&entered, "message").contains("is already entered") && !out.contains(&later),
        "{entered:?}"
    );
    // The first person's own repeat finds its entry and posts nothing.
    let same: Vec<_> = repeated.iter().map(String::as_str).collect();
    ok(&book, "the same invoice by the same person", &same);
    assert_eq!(frontier(&book), before, "a repeated command wrote");

    // Its way out: reverse the later sale and enter both in date order.
    ok(
        &book,
        "reverse the later sale",
        &["reverse", &later, "--reason", "DataEntryError", "--json"],
    );
    ok(
        &book,
        "sale of the 9th",
        &dispose("2026-03-09", "sale-9", "3.000000 SHARE"),
    );
    ok(
        &book,
        "sale of the 20th again",
        &dispose("2026-03-20", "sale-20-again", "11.000000 SHARE"),
    );
    for (quantity, cost) in remaining_lots(&book, "1400") {
        assert_eq!((&*quantity, &*cost), ("0.000000 SHARE", "0.00 USD"));
    }
    Ok(())
}

fn sale_fixture(law: &str) -> std::io::Result<(PathBuf, PathBuf, String)> {
    let (dir, book, evidence) = setup(law)?;
    let chart = write(
        &dir,
        "sale-accounts.json",
        r#"{"accounts":[
            {"code":"1100","name":"Trade receivables","type":"Asset","unit":"USD"},
            {"code":"4000","name":"Sales revenue","type":"Revenue","unit":"USD"}
        ]}"#,
    );
    ok(
        &book,
        "declare sale accounts before reviewing cost",
        &[
            "chart",
            "import",
            &chart,
            "--key",
            "sale-accounts",
            "--json",
        ],
    );
    Ok((dir, book, evidence))
}

fn ordinary_sale_member(evidence: &str, key: &str) -> Json {
    json::obj(vec![
        ("effective_date", json::s("2026-03-15")),
        ("idempotency_key", json::s(key)),
        (
            "evidence",
            Json::Arr(vec![json::s(evidence.trim_start_matches("D:"))]),
        ),
        (
            "legs",
            json::parse(
                r#"[
                    {"side":"debit","account":"1100","amount":"125.00 USD"},
                    {"side":"credit","account":"4000","amount":"125.00 USD"}
                ]"#,
            )
            .unwrap(),
        ),
    ])
}

#[test]
fn inline_sales_and_lot_reviews_publish_exact_revenue_and_cost_together() -> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};

    for (law, cost) in [("FIFO", 5_000), ("WeightedAverage", 3_000)] {
        for disposal_first in [false, true] {
            let (dir, book, evidence) = sale_fixture(law)?;
            let review = disposal_review(&book, &evidence, "1400", "sold-inventory-cost");
            let original = retained_disposal(&review);
            let sale = ordinary_sale_member(&evidence, "sold-inventory-revenue");
            let mut members = vec![sale.clone(), review_member(&review)];
            if disposal_first {
                members.reverse();
            }
            let before = frontier(&book);
            let before_lots = remaining_lots(&book, "1400");
            let disposal_index = usize::from(!disposal_first);

            // Even canonical review bytes with a matching digest cannot
            // substitute a balanced caller-supplied cost for native relief.
            let mut forged = original.proposal().clone();
            forged.legs[2].amount.mantissa += 1;
            forged.legs[3].amount.mantissa += 1;
            forged.unit_totals = fa_model::EntryPayload::fold_unit_totals(&forged.legs).unwrap();
            let forged = fa::PostIntent::new(forged, vec![]).unwrap();
            let mut poisoned = members.clone();
            poisoned[disposal_index] = intent_member(&forged);
            let bad = batch_file(&dir, "false-sale-cost", poisoned);
            let (status, out, err) = run(
                &book,
                "reject fabricated cost without posting revenue",
                &["batch", "--intent", &bad, "--json"],
            );
            assert_eq!(status, 3, "{out}\n{err}");
            assert!(text(&doc(&out), "message").contains(&format!("member {disposal_index}")));
            assert_eq!(frontier(&book), before);
            assert_eq!(remaining_lots(&book, "1400"), before_lots);

            let batch = batch_file(&dir, "complete-inventory-sale", members);
            let posted = if disposal_first {
                let plan = dir.join("complete-sale.plan").display().to_string();
                let preview = ok(
                    &book,
                    "review sale and native COGS together",
                    &[
                        "batch",
                        "--intent",
                        &batch,
                        "--dry-run",
                        "--plan-out",
                        &plan,
                        "--json",
                    ],
                );
                assert_eq!(field(&preview, "event"), Some("batch_plan"));
                assert_eq!(frontier(&book), before);
                assert_eq!(remaining_lots(&book, "1400"), before_lots);
                let command = suggested_commit(&preview);
                let args: Vec<&str> = command.iter().map(String::as_str).collect();
                let posted = ok(&book, "commit reviewed sale and COGS", &args);
                assert_eq!(field(&posted, "event"), Some("batch_plan_committed"));
                posted
            } else {
                let posted = ok(
                    &book,
                    "post sale and native COGS atomically",
                    &["batch", "--intent", &batch, "--json"],
                );
                assert_eq!(field(&posted, "event"), Some("batch_posted"));
                posted
            };
            assert_eq!(
                doc(&posted).get("already_recorded"),
                Some(&Json::Bool(false))
            );
            let Json::Int(before_seq) = before else {
                panic!("integer book frontier");
            };
            assert_eq!(frontier(&book), Json::Int(before_seq + 1));

            let retry = ok(
                &book,
                "retry the exact mixed batch",
                &["batch", "--intent", &batch, "--json"],
            );
            let outcome = doc(&retry);
            assert_eq!(outcome.get("already_recorded"), Some(&Json::Bool(true)));
            assert_eq!(arr(&outcome, "members").len(), 2);
            assert_eq!(frontier(&book), Json::Int(before_seq + 1));
            let keys = BookKeys::load(&book.join("book.keys")).unwrap();
            let reopened = Book::open_dir(&book, keys, Entropy::production()).unwrap();
            let usd = reopened.context().units.lookup("USD").unwrap();
            let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
            for (index, member) in arr(&outcome, "members").iter().enumerate() {
                let vid = fgdb_types::VId(u128::from_str_radix(text(member, "vid"), 16).unwrap());
                let (entry, at) = reopened
                    .read_entry(&read_cap, vid)
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(i128::from(at.0), before_seq + 1);
                if index == disposal_index {
                    assert_eq!(entry.proposal, *original.proposal());
                    assert_eq!(
                        entry.proposal.legs[2].amount,
                        fa_money::Amount::new(usd, cost)
                    );
                    assert_eq!(
                        entry.proposal.legs[3].amount,
                        fa_money::Amount::new(usd, cost)
                    );
                } else {
                    assert_eq!(entry.proposal.legs.len(), 2);
                    for (leg, account, side) in [
                        (&entry.proposal.legs[0], "1100", fa_money::Side::Debit),
                        (&entry.proposal.legs[1], "4000", fa_money::Side::Credit),
                    ] {
                        assert_eq!(
                            leg.account_ref,
                            fa_model::account_vid(reopened.context().book_id, account)
                        );
                        assert_eq!(leg.side, side);
                        assert_eq!(leg.amount, fa_money::Amount::new(usd, 12_500));
                    }
                }
            }
            drop(reopened);

            let later = write(
                &dir,
                "later-unrelated-sale.json",
                &ordinary_sale_member(&evidence, "later-unrelated-sale").render(),
            );
            ok(
                &book,
                "later sale after the complete inventory sale",
                &["post", "--intent", &later, "--json"],
            );
            let head = frontier(&book);
            let replay = doc(&ok(
                &book,
                "retry original sale after later activity",
                &["batch", "--intent", &batch, "--json"],
            ));
            assert_eq!(replay.get("already_recorded"), Some(&Json::Bool(true)));
            assert_eq!(replay.get("members"), outcome.get("members"));
            assert_eq!(replay.get("recorded_at"), outcome.get("recorded_at"));
            assert_eq!(frontier(&book), head);
        }
    }
    Ok(())
}

#[test]
fn a_post_only_confined_agent_drafts_sale_and_cost_for_independent_promotion() -> std::io::Result<()>
{
    use fa::{Book, BookKeys, Entropy};

    let (dir, book, evidence) = sale_fixture("FIFO")?;
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let open = || Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
    let name = "confined-sale-and-cost";
    let branch = fa_model::draft_branch(open().context().book_id, name).to_hex();
    let token = dir.join("sale-agent.token").display().to_string();
    ok(
        &book,
        "issue a post-only agent for the named sale draft",
        &[
            "capability",
            "issue",
            "--holder",
            "inventory-agent",
            "--profile",
            "agent",
            "--op",
            "post",
            "--branch",
            &branch,
            "--out",
            &token,
            "--grant",
            "issue_capability",
            "--grant",
            "post",
            "--json",
        ],
    );
    let issued = fa_policy::CapabilityToken::decode(&std::fs::read(&token)?).unwrap();
    assert!(!issued.capability().holds(fa_policy::Op::Read));
    ok(
        &book,
        "open the complete sale draft",
        &["--token", &token, "draft", "new", name, "--json"],
    );
    let review = lot_agent_review(&book, &token, &evidence, "1400", "confined-sale-cost");
    let original = retained_disposal(&review);
    let batch = batch_file(
        &dir,
        "confined-complete-sale",
        vec![
            ordinary_sale_member(&evidence, "confined-sale-revenue"),
            review_member(&review),
        ],
    );
    ok_bound_batch(
        &book,
        "retain revenue and exact COGS in one Plan record",
        &token,
        &batch,
        name,
    );
    let retained = open()
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            name,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(retained.intents.len(), 2);
    assert_eq!(retained.intents[0].record, retained.intents[1].record);
    assert_eq!(retained.intents[1].intent, original);
    let original_lots: Vec<(String, String)> = vec![
        ("10.000000 SHARE".into(), "100.00 USD".into()),
        ("10.000000 SHARE".into(), "20.00 USD".into()),
    ];
    assert_eq!(remaining_lots(&book, "1400"), original_lots);
    let before = frontier(&book);
    let (status, out, err) = run(
        &book,
        "draft composition grants no general read authority",
        &["--token", &token, "tb", "--period", "FY2026-P03", "--json"],
    );
    assert_eq!(status, 7, "{out}\n{err}");
    assert_eq!(frontier(&book), before);
    let promoted = doc(&ok(
        &book,
        "independent controller promotes the complete sale",
        &[
            "draft",
            "promote",
            name,
            "--as",
            "controller",
            "--yes",
            "--json",
        ],
    ));
    let Json::Int(before_seq) = before else {
        panic!("integer book frontier");
    };
    assert_eq!(int(&promoted, "recorded_at"), Some(before_seq + 1));
    assert_eq!(arr(&promoted, "entries").len(), 2);
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    for (reference, planned) in arr(&promoted, "entries").iter().zip(&retained.intents) {
        let vid = fgdb_types::VId(u128::from_str_radix(reference.as_str().unwrap(), 16).unwrap());
        let (entry, at) = open().read_entry(&read_cap, vid).unwrap().unwrap().unwrap();
        assert_eq!(entry, *planned.resolved_entry.as_ref().unwrap());
        assert_eq!(i128::from(at.0), before_seq + 1);
    }
    assert_eq!(
        remaining_lots(&book, "1400"),
        vec![
            ("10.000000 SHARE".into(), "20.00 USD".into()),
            ("5.000000 SHARE".into(), "50.00 USD".into()),
        ]
    );
    Ok(())
}
