//! CLI integration tests for revision/restatement cases, audit sampling,
//! reversals, time zones, holds, and dimensions (split from `tests/cli.rs`, fa-r8zg.5).
#![forbid(unsafe_code)]

mod cli_support;
use cli_support::*;

fn book_head(book: &fa::Book) -> fgdb_types::CommitSeq {
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    book.head(&read_cap).unwrap().unwrap()
}

/// fa-75j4 slice 4b: a Revision case corrects a Closed period from the CLI.
/// - The analyst plans the Revision in the case's scenario: `revises` names
///   the posting and the legs are the delta. Without restate the rehearsal is
///   refused by the period law (exit 7).
/// - Two Humans who planned nothing approve the manifest. `fa case post`
///   posts the Revision into the closed March, whose trial balance moves by
///   the delta, and lineage names Revises.
/// - The same intent posted outside the case is refused (FA-REF-178).
#[test]
fn a_revision_case_corrects_a_closed_period_from_the_cli() -> std::io::Result<()> {
    revision_case_statement_comparison(false, false, false)
}

/// The original reporting closure can precede other postings. A restatement
/// comparison must include those intervening changes, not only Post's delta.
#[test]
fn a_case_compares_first_issued_statements_with_its_fixed_post() -> std::io::Result<()> {
    revision_case_statement_comparison(true, false, false)
}

#[test]
fn a_case_without_issuance_compares_first_lock_with_its_fixed_post() -> std::io::Result<()> {
    revision_case_statement_comparison(false, true, false)
}

#[test]
fn a_case_preserves_functional_issuance_valuations_in_its_statement_comparisons()
-> std::io::Result<()> {
    revision_case_statement_comparison(true, false, true)
}

fn revision_case_statement_comparison(
    issued_before_post: bool,
    locked_before_post: bool,
    functional: bool,
) -> std::io::Result<()> {
    let dir = tmp(if functional {
        "revision-functional-issued"
    } else if issued_before_post {
        "revision-issued"
    } else if locked_before_post {
        "revision-locked"
    } else {
        "revision"
    })?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "Revision Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        if functional {
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Office expense","type":"Expense","unit":"USD"},{"code":"1100","name":"Euro cash","type":"Asset","unit":"EUR"},{"code":"6200","name":"Euro expense","type":"Expense","unit":"EUR"}]}"#
        } else {
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Office expense","type":"Expense","unit":"USD"}]}"#
        },
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let expense = write(
        &dir,
        "expense.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"exp","legs":[{"side":"debit","account":"6100","amount":"1000.00 USD"},{"side":"credit","account":"1000","amount":"1000.00 USD"}]}"#,
    );
    let out = ok(&[
        "post",
        "--intent",
        &expense,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let target = field(&out, "vid").unwrap_or_default().to_string();
    if functional {
        let quote = write(
            &dir,
            "original-quote.json",
            r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"6","rate_den":"5","rounding":"HalfEven","as_of":"2026-03-16","retrieved_at_ns":1773619200000000000,"purpose":"spot_close","source":"retained original invoice quote"}"#,
        );
        let rate = doc(&ok(&["fx", "rate", "add", "--from-json", &quote, "--json"]));
        let foreign = write(
            &dir,
            "foreign-expense.json",
            &format!(
                r#"{{"effective_date":"2026-03-16","idempotency_key":"foreign-expense","legs":[{{"side":"debit","account":"6200","amount":"100.00 EUR"}},{{"side":"credit","account":"1100","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
                text(&rate, "oid")
            ),
        );
        ok(&[
            "post",
            "--intent",
            &foreign,
            "--evidence",
            &evidence,
            "--json",
        ]);
    }
    let issue_certificate = |key: &str, certificate: &str| {
        let planned = doc(&ok(&[
            "statement",
            "issue",
            "--certificate",
            certificate,
            "--for",
            "FY2026-P03",
            "--issued-to",
            "auditor",
            "--key",
            key,
            "--dry-run",
            "--json",
        ]));
        let plan = write(&dir, &format!("{key}.plan"), text(&planned, "bytes"));
        let digest = text(&planned, "proposal_digest");
        let approval = field(
            &ok(&[
                "approve",
                "--proposal",
                digest,
                "--as",
                "controller",
                "--sign-key",
                &signing_key(&book, "controller"),
                "--json",
            ]),
            "approval_vid",
        )
        .unwrap()
        .to_string();
        ok(&[
            "statement",
            "issue",
            "--plan",
            &plan,
            "--approval",
            &approval,
            "--json",
        ]);
    };
    let issue_statement = |key: &str| -> i128 {
        let mut statement = vec![
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--certify",
            "--json",
        ];
        if issued_before_post {
            statement.extend(["--compare", "FY2026-P02"]);
        }
        if functional {
            statement.push("--functional");
        }
        let certified = ok(&statement);
        let certificate = format!("C:{}", field(&certified, "oid").unwrap());
        let at = field(&certified, "known_at").unwrap().parse().unwrap();
        issue_certificate(key, &certificate);
        at
    };
    let mut originally_reported = issued_before_post.then(|| {
        let at = issue_statement("original-statements");
        if functional {
            // Importing a new quote never reprices the issued statement or
            // its case comparison. The EUR100 expense keeps its USD120
            // carrying amount on both sides of the eventual comparison.
            let quote = write(
                &dir,
                "later-quote.json",
                r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"9","rate_den":"1","rounding":"HalfEven","as_of":"2026-03-16","retrieved_at_ns":1773705600000000000,"purpose":"spot_close","source":"later quote must not reprice retained entries"}"#,
            );
            ok(&["fx", "rate", "add", "--from-json", &quote, "--json"]);
        }
        // A later publication may reuse the original frontier but introduce
        // another comparative layout and the opposite valuation basis. It
        // is not part of the first issuance: neither its January comparative
        // nor its selector may leak into the original balance sheet or move
        // the opening before January.
        let original_at = at.to_string();
        let mut later_layout_args = vec![
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P01",
            "--as-known-at",
            &original_at,
            "--certify",
            "--json",
        ];
        if !functional {
            later_layout_args.push("--functional");
        }
        let later_layout = ok(&later_layout_args);
        let certificate = format!("C:{}", field(&later_layout, "oid").unwrap());
        assert_eq!(int(&doc(&later_layout), "known_at"), Some(at));
        issue_certificate("later-layout", &certificate);
        let later = write(
            &dir,
            "later-expense.json",
            r#"{"effective_date":"2026-03-20","idempotency_key":"later-expense","legs":[{"side":"debit","account":"6100","amount":"7.00 USD"},{"side":"credit","account":"1000","amount":"7.00 USD"}]}"#,
        );
        ok(&["post", "--intent", &later, "--evidence", &evidence, "--json"]);
        at
    });
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    if locked_before_post {
        let plan = dir.join("lock.plan").display().to_string();
        let planned = ok(&[
            "period",
            "lock",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--plan-out",
            &plan,
            "--json",
        ]);
        let digest = field(&planned, "proposal_digest").unwrap();
        let approved = ok(&[
            "approve",
            "--proposal",
            digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ]);
        let approval = field(&approved, "approval_vid").unwrap();
        let locked = ok(&[
            "period",
            "lock",
            "FY2026-P03",
            "--plan",
            &plan,
            "--approval",
            approval,
            "--json",
        ]);
        originally_reported = Some(field(&locked, "recorded_at").unwrap().parse().unwrap());
    }
    let out = ok(&[
        "case",
        "open",
        "--kind",
        "Revision",
        "--periods",
        "FY2026-P03",
        "--determined-on",
        "2026-04-02",
        "--authority",
        &evidence,
        "--json",
    ]);
    let opened = doc(&out).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&opened, "state"), "Determined", "{out}");
    ok(&["scenario", "fork", "revised", "--as", "analyst", "--json"]);
    let revision = write(
        &dir,
        "revision.json",
        &format!(
            r#"{{"class":"Revision","revises":"{target}","reason":"WrongAmount","idempotency_key":"rev","legs":[{{"side":"debit","account":"6100","amount":"20.00 USD"}},{{"side":"credit","account":"1000","amount":"20.00 USD"}}]}}"#
        ),
    );
    let (code, out) = run(&[
        "scenario", "run", "revised", "--intent", &revision, "--as", "analyst", "--json",
    ]);
    assert_eq!(
        code, 7,
        "a Revision in a Closed period needs restate: {out}"
    );
    ok(&[
        "scenario", "run", "revised", "--intent", &revision, "--as", "analyst", "--grant",
        "restate", "--json",
    ]);
    let rehearsal = dir.join("rehearsal.cert").display().to_string();
    let reviewed = ok(&[
        "scenario",
        "diff",
        "revised",
        "--period",
        "FY2026-P03",
        "--certificate-out",
        &rehearsal,
        "--json",
    ]);
    // fa-waow: a case not yet rehearsed has no diff to show.
    let (code, out) = run(&["case", "diff", "1", "--json"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-176"), "{out}");
    assert!(out.contains("fa case rehearse"), "{out}");
    ok(&[
        "case",
        "rehearse",
        "1",
        "--certificate",
        &rehearsal,
        "--json",
    ]);
    // `fa case diff` replays the certificate the rehearsal retained: the
    // same diff the approvers review, under that certificate.
    let scenario_diff = |out: &str| -> Json {
        let line = out
            .lines()
            .find(|l| l.contains("\"event\":\"scenario_diff\""))
            .unwrap_or_default();
        json::parse(line).unwrap_or(Json::Null)
    };
    let replayed = scenario_diff(&ok(&["case", "diff", "1", "--json"]));
    let original = scenario_diff(&reviewed);
    let data = |line: &Json| line.get("data").cloned().unwrap_or(Json::Null);
    assert_eq!(data(&replayed), data(&original), "{replayed:?}");
    assert_eq!(arr(&data(&replayed), "rows").len(), 2, "{replayed:?}");
    let case = doc(&ok(&["case", "show", "1", "--json"]));
    let retained = text(
        case.get("case")
            .and_then(|c| c.get("rehearsal"))
            .unwrap_or(&Json::Null),
        "certificate",
    )
    .to_string();
    assert_eq!(
        replayed.get("certificate").and_then(Json::as_str),
        Some(retained.as_str()),
        "{replayed:?}"
    );
    // The diff is the retained one: naming another certificate is refused,
    // never ignored.
    let (code, out) = run(&["case", "diff", "1", "--certificate", &rehearsal, "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("--certificate is not a flag of `fa case diff`"),
        "{out}"
    );
    // fa-g8em: triage counts the rehearsed case among pending approvals and
    // points at it.
    let triage = ok(&["triage", "--json"]);
    assert_eq!(
        int(&doc(&triage), "cases_awaiting_approval"),
        Some(1),
        "{triage}"
    );
    assert!(
        int(&doc(&triage), "pending_approvals").is_some_and(|n| n >= 1),
        "{triage}"
    );
    assert!(triage.contains("fa case show 1 --json"), "{triage}");
    let digest = text(
        &doc(&ok(&["case", "approve", "1", "--dry-run", "--json"])),
        "digest",
    )
    .to_string();
    let approve = |who: &str| {
        text(
            &doc(&ok(&[
                "approve",
                "--proposal",
                &digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(&book, who),
                "--json",
            ])),
            "approval_vid",
        )
        .to_string()
    };
    let (controller, auditor) = (approve("controller"), approve("auditor"));
    ok(&[
        "case",
        "approve",
        "1",
        "--approval",
        &controller,
        "--approval",
        &auditor,
        "--json",
    ]);
    // Approved, the case no longer awaits approval.
    let triage = ok(&["triage", "--json"]);
    assert_eq!(
        int(&doc(&triage), "cases_awaiting_approval"),
        Some(0),
        "{triage}"
    );
    // Until its Post, a case changed no statement (FA-REF-176).
    let (code, out) = run(&["case", "diff", "1", "--statements", "--json"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-176"), "{out}");
    let out = ok(&["case", "post", "1", "--json"]);
    let case = doc(&out).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&case, "state"), "Posted", "{out}");
    let entry = text(&arr(&case, "posted")[0], "entry").to_string();
    let explained = ok(&["explain", "entry", &entry, "--json"]);
    assert!(explained.contains("Revision"), "{explained}");
    let lineage = ok(&["explain", "lineage", &target, "--json"]);
    assert!(lineage.contains(&entry), "{lineage}");
    assert!(lineage.contains("Revises"), "{lineage}");
    let tb = ok(&["tb", "--period", "FY2026-P03", "--json"]);
    assert!(
        tb.contains(if issued_before_post {
            "1027.00 USD"
        } else {
            "1020.00 USD"
        }),
        "the closed March moves by the delta: {tb}"
    );
    // The restatement diff (plan §8.3): March's balance sheet and income
    // statement, then the opening position before the earliest comparative
    // (IAS 1.40A). Issued March starts at its original reporting closure; an
    // unreported period explicitly identifies its correction-only fallback.
    let statement_diffs = |out: &str| -> Vec<Json> {
        out.lines()
            .filter(|l| l.contains("\"event\":\"statement_diff\""))
            .map(|l| json::parse(l).unwrap_or(Json::Null))
            .collect()
    };
    let compared = ok(&["case", "diff", "1", "--statements", "--json"]);
    let bases: Vec<_> = compared
        .lines()
        .filter(|line| line.contains("\"event\":\"case_statement_basis\""))
        .map(doc)
        .collect();
    assert_eq!(bases.len(), 3, "{compared}");
    assert!(
        bases
            .iter()
            .all(|basis| basis.get("functional") == Some(&Json::Bool(functional))),
        "the first issuance fixes the comparison's valuation basis: {compared}"
    );
    assert_eq!(
        text(&bases[0], "basis"),
        if issued_before_post {
            "first-issuance"
        } else if locked_before_post {
            "first-lock"
        } else {
            "before-post-unreported"
        }
    );
    assert_eq!(text(&bases[2], "basis"), text(&bases[0], "basis"));
    assert_eq!(text(&bases[2], "basis_period"), "FY2026-P03");
    if issued_before_post {
        assert!(
            bases
                .iter()
                .all(|basis| int(basis, "issuance_ordinal") == Some(1)),
            "a later pre-Post layout cannot replace the first reporting event: {compared}"
        );
    }
    let diffs = statement_diffs(&compared);
    let names: Vec<String> = diffs
        .iter()
        .map(|d| text(&data(d), "name").to_string())
        .collect();
    assert_eq!(
        names,
        ["balance-sheet", "income-statement", "balance-sheet"],
        "{diffs:?}"
    );
    let periods = |d: &Json| -> Vec<String> {
        arr(&data(d), "columns")
            .iter()
            .flat_map(|column| arr(column, "periods").iter())
            .filter_map(Json::as_str)
            .map(str::to_string)
            .collect()
    };
    assert_eq!(periods(&diffs[0]), ["FY2026-P03"]);
    assert_eq!(
        periods(&diffs[1]),
        if issued_before_post {
            vec!["FY2026-P03", "FY2026-P02"]
        } else {
            vec!["FY2026-P03"]
        },
        "the issued comparative column is preserved"
    );
    assert_eq!(
        periods(&diffs[2]),
        [if issued_before_post {
            "FY2026-P01"
        } else {
            "FY2026-P02"
        }],
        "opening position precedes the earliest issued comparative"
    );
    let after = int(&data(&diffs[0]), "after_known_at");
    for d in &diffs {
        assert_eq!(
            data(d).get("functional"),
            Some(&Json::Bool(functional)),
            "{d:?}"
        );
        assert_eq!(
            text(&data(d), "valuation_basis"),
            if functional {
                "retained-base-amounts"
            } else {
                "native-amounts"
            },
            "{d:?}"
        );
        if functional {
            assert_eq!(text(&data(d), "base_unit"), "USD", "{d:?}");
        }
        assert_eq!(int(&data(d), "after_known_at"), after, "{d:?}");
        if let Some(originally_reported) = originally_reported {
            assert_eq!(
                int(&data(d), "before_known_at"),
                Some(originally_reported),
                "{d:?}"
            );
            assert!(
                Some(originally_reported + 1) < after,
                "first issuance precedes other publications: {d:?}"
            );
        } else {
            assert_eq!(
                int(&data(d), "before_known_at").map(|seq| seq + 1),
                after,
                "explicit correction-only fallback: {d:?}"
            );
        }
    }
    // The correction's own effect: March's expense line moves by 20.00 and
    // both March statements change; the opening position does not.
    let expense = arr(&data(&diffs[1]), "lines")
        .iter()
        .find(|line| {
            arr(line, "after").iter().any(|a| {
                a.as_str()
                    == Some(if functional {
                        "1147.00 USD"
                    } else if issued_before_post {
                        "1027.00 USD"
                    } else {
                        "1020.00 USD"
                    })
            })
        })
        .cloned()
        .unwrap_or(Json::Null);
    if functional {
        assert!(
            arr(&expense, "before")
                .iter()
                .any(|amount| amount.as_str() == Some("1120.00 USD")),
            "original USD1000 plus EUR100 at its retained 6/5 quote: {diffs:?}"
        );
    }
    assert!(
        arr(&expense, "delta").iter().any(|d| d.as_str()
            == Some(if issued_before_post {
                "27.00 USD"
            } else {
                "20.00 USD"
            })),
        "{diffs:?}"
    );
    for (d, changed) in diffs.iter().zip([true, true, false]) {
        assert_eq!(
            data(d).get("amounts_changed"),
            Some(&Json::Bool(changed)),
            "{d:?}"
        );
    }
    // Certified, each is a retained statement-diff certificate that replays.
    let certified = ok(&["case", "diff", "1", "--statements", "--certify", "--json"]);
    let certified = statement_diffs(&certified);
    assert_eq!(certified.len(), 3, "{certified:?}");
    for (d, plain) in certified.iter().zip(&diffs) {
        assert_eq!(data(d), data(plain), "{d:?}");
        let oid = d
            .get("certificate")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();
        assert_eq!(oid.len(), 64, "{d:?}");
        let replayed = statement_diffs(&ok(&["replay", &format!("C:{oid}"), "--json"]));
        assert_eq!(replayed.len(), 1);
        assert_eq!(data(&replayed[0]), data(d), "C:{oid} replays");
    }
    // The first or a subsequent issuance after Post must not replace either
    // source of an already posted case, even after reopening the CLI book.
    issue_statement("later-statements");
    // Later versions of period metadata must not remove the original opening
    // period from the historical comparison's statement set.
    ok(&[
        "period",
        "open",
        if issued_before_post {
            "FY2026-P01"
        } else {
            "FY2026-P02"
        },
        "--json",
    ]);
    let later = statement_diffs(&ok(&["case", "diff", "1", "--statements", "--json"]));
    assert_eq!(
        later.iter().map(data).collect::<Vec<_>>(),
        diffs.iter().map(data).collect::<Vec<_>>()
    );
    // Planted: --certify certifies only the statements, and an unknown case
    // has none.
    let (code, out) = run(&["case", "diff", "1", "--certify", "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("--statements"), "{out}");
    let (code, out) = run(&["case", "diff", "9", "--statements", "--json"]);
    assert_eq!(code, 3, "{out}");
    // Outside its case a Revision is refused, even confirmed and with restate.
    let (code, out) = run(&[
        "post", "--intent", &revision, "--grant", "restate", "--yes", "--json",
    ]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-178"), "{out}");
    Ok(())
}

/// fa-651f slice 1: a Restatement case restates a Closed period from the CLI.
/// - The analyst plans the Restatement in the case's scenario: `restates`
///   names the posting and the legs are the delta; `revises` on a
///   Restatement is a usage error.
/// - An issued token cannot approve on the CLI (the Preparer ceiling,
///   FA-REF-011), so lineage over issued capabilities is the library's to
///   exercise (fa restatement_case). One approval is refused (FA-REF-012)
///   and the case stays Rehearsed.
/// - Two Humans approve; `fa case post` posts the Restatement into the
///   closed March, whose trial balance moves by the delta, and lineage names
///   Restates. Outside its case the intent is FA-REF-178.
#[test]
fn a_restatement_case_restates_a_closed_period_from_the_cli() -> std::io::Result<()> {
    let dir = tmp("restatement")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "Restatement Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Office expense","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let expense = write(
        &dir,
        "expense.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"exp","legs":[{"side":"debit","account":"6100","amount":"1000.00 USD"},{"side":"credit","account":"1000","amount":"1000.00 USD"}]}"#,
    );
    let out = ok(&[
        "post",
        "--intent",
        &expense,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let target = field(&out, "vid").unwrap_or_default().to_string();
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    ok(&[
        "case",
        "open",
        "--kind",
        "Restatement",
        "--periods",
        "FY2026-P03",
        "--determined-on",
        "2026-04-02",
        "--authority",
        &evidence,
        "--json",
    ]);
    ok(&["scenario", "fork", "restated", "--as", "analyst", "--json"]);
    let restatement = write(
        &dir,
        "restatement.json",
        &format!(
            r#"{{"class":"Restatement","restates":"{target}","reason":"WrongAmount","idempotency_key":"rst","legs":[{{"side":"debit","account":"6100","amount":"200.00 USD"}},{{"side":"credit","account":"1000","amount":"200.00 USD"}}]}}"#
        ),
    );
    // `revises` belongs to a Revision only.
    let misnamed = write(
        &dir,
        "misnamed.json",
        &format!(
            r#"{{"class":"Restatement","revises":"{target}","reason":"WrongAmount","idempotency_key":"rst-x","legs":[{{"side":"debit","account":"6100","amount":"200.00 USD"}},{{"side":"credit","account":"1000","amount":"200.00 USD"}}]}}"#
        ),
    );
    let (code, out) = run(&[
        "scenario", "run", "restated", "--intent", &misnamed, "--as", "analyst", "--grant",
        "restate", "--json",
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("`revises` names the target of a Revision only"),
        "{out}"
    );
    ok(&[
        "scenario",
        "run",
        "restated",
        "--intent",
        &restatement,
        "--as",
        "analyst",
        "--grant",
        "restate",
        "--json",
    ]);
    let rehearsal = dir.join("rehearsal.cert").display().to_string();
    ok(&[
        "scenario",
        "diff",
        "restated",
        "--period",
        "FY2026-P03",
        "--certificate-out",
        &rehearsal,
        "--json",
    ]);
    ok(&[
        "case",
        "rehearse",
        "1",
        "--certificate",
        &rehearsal,
        "--json",
    ]);
    let digest = text(
        &doc(&ok(&["case", "approve", "1", "--dry-run", "--json"])),
        "digest",
    )
    .to_string();
    let approval = |who: &str, argv: &[&str]| {
        let key = signing_key(&book, who);
        let mut args = argv.to_vec();
        args.extend(["approve", "--proposal", digest.as_str()]);
        args.extend(["--sign-key", key.as_str(), "--json"]);
        text(&doc(&ok(&args)), "approval_vid").to_string()
    };
    // An issued Human token holding `approve` approves on the CLI under its
    // own journaled capability (ead3caec5). The controller issued it, so it
    // shares a session lineage with the controller: the case refuses that
    // pair as its dual control (FA-REF-008) and stays Rehearsed.
    let token = dir.join("delegate.token").display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "delegate",
        "--profile",
        "human",
        "--op",
        "approve",
        "--out",
        &token,
        "--as",
        "controller",
        "--grant",
        "issue_capability",
        "--grant",
        "approve",
        "--json",
    ]);
    let delegate = approval("delegate", &["--token", &token]);
    let controller = approval("controller", &["--as", "controller"]);
    let auditor = approval("auditor", &["--as", "auditor"]);
    let (code, out) = run(&[
        "case",
        "approve",
        "1",
        "--approval",
        &controller,
        "--approval",
        &delegate,
        "--json",
    ]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-008"), "{out}");
    assert!(out.contains("session lineage"), "{out}");
    let case = doc(&ok(&["case", "show", "1", "--json"]));
    let state = case.get("case").map(|c| text(c, "state").to_string());
    assert_eq!(state.as_deref(), Some("Rehearsed"));
    // One approval is not dual control; the case stays Rehearsed.
    let (code, out) = run(&["case", "approve", "1", "--approval", &controller, "--json"]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-012"), "{out}");
    let case = doc(&ok(&["case", "show", "1", "--json"]));
    let state = case.get("case").map(|c| text(c, "state").to_string());
    assert_eq!(state.as_deref(), Some("Rehearsed"));
    ok(&[
        "case",
        "approve",
        "1",
        "--approval",
        &controller,
        "--approval",
        &auditor,
        "--json",
    ]);
    let out = ok(&["case", "post", "1", "--json"]);
    let case = doc(&out).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&case, "state"), "Posted", "{out}");
    let entry = text(&arr(&case, "posted")[0], "entry").to_string();
    let explained = ok(&["explain", "entry", &entry, "--json"]);
    assert!(explained.contains("Restatement"), "{explained}");
    let lineage = ok(&["explain", "lineage", &target, "--json"]);
    assert!(lineage.contains(&entry), "{lineage}");
    assert!(lineage.contains("Restates"), "{lineage}");
    let tb = ok(&["tb", "--period", "FY2026-P03", "--json"]);
    assert!(
        tb.contains("1200.00 USD"),
        "the closed March moves by the delta: {tb}"
    );
    // A Restatement cannot call the pre-Post frontier "originally reported"
    // when no statement was issued and the period was only Closed.
    let (code, out) = run(&["case", "diff", "1", "--statements", "--json"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-161"), "{out}");
    // Outside its case a Restatement is refused, even confirmed and with restate.
    let (code, out) = run(&[
        "post",
        "--intent",
        &restatement,
        "--grant",
        "restate",
        "--yes",
        "--json",
    ]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-178"), "{out}");
    Ok(())
}

/// fa-yugf.93 (H13; plan §8.3): a PolicyChangeRetrospective case restates a
/// Closed period from the CLI through the full case lifecycle, certifies and
/// replays its statement diffs, discloses under a reviewed Disclosure document,
/// and closes.
#[test]
fn a_policy_change_retrospective_case_restates_a_closed_period_from_the_cli() -> std::io::Result<()>
{
    let dir = tmp("pcr-case")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "Policy Recast Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2300","name":"Deferred revenue","type":"Liability","unit":"USD"},{"code":"4000","name":"Subscription revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let initial = write(
        &dir,
        "initial.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"sub-1","legs":[{"side":"debit","account":"1000","amount":"1000.00 USD"},{"side":"credit","account":"4000","amount":"1000.00 USD"}]}"#,
    );
    let out = ok(&[
        "post",
        "--intent",
        &initial,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let target = field(&out, "vid").unwrap_or_default().to_string();
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    let original_certificate = dir.join("original-income.cert").display().to_string();
    let original = ok(&[
        "statement",
        "income-statement",
        "--for",
        "FY2026-P03",
        "--certificate-out",
        &original_certificate,
        "--json",
    ]);
    let certificate = format!("C:{}", field(&original, "oid").unwrap());
    let planned = doc(&ok(&[
        "statement",
        "issue",
        "--certificate",
        &certificate,
        "--issued-to",
        "auditor",
        "--dry-run",
        "--json",
    ]));
    let plan = write(&dir, "policy-original.plan", text(&planned, "bytes"));
    let approved = ok(&[
        "approve",
        "--proposal",
        text(&planned, "proposal_digest"),
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&book, "controller"),
        "--json",
    ]);
    ok(&[
        "statement",
        "issue",
        "--plan",
        &plan,
        "--approval",
        field(&approved, "approval_vid").unwrap(),
        "--json",
    ]);
    let original_status = || {
        doc(&ok(&[
            "certificate",
            "status",
            &original_certificate,
            "--json",
        ]))
    };
    let opened = ok(&[
        "case",
        "open",
        "--kind",
        "PolicyChangeRetrospective",
        "--periods",
        "FY2026-P03",
        "--determined-on",
        "2026-04-02",
        "--authority",
        &evidence,
        "--json",
    ]);
    let opened_case = doc(&opened).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&opened_case, "kind"), "PolicyChangeRetrospective");
    assert_eq!(text(&opened_case, "state"), "Determined");
    let status = original_status();
    assert_eq!(text(&status, "status"), "Current", "{status:?}");
    assert!(
        arr(&status, "cases").is_empty(),
        "an opened case has not corrected the statement: {status:?}"
    );

    ok(&["scenario", "fork", "pcr", "--as", "analyst", "--json"]);
    let recast = write(
        &dir,
        "recast.json",
        &format!(
            r#"{{"class":"Restatement","restates":"{target}","reason":"PolicyChange","idempotency_key":"pcr-rst","legs":[{{"side":"debit","account":"4000","amount":"250.00 USD"}},{{"side":"credit","account":"2300","amount":"250.00 USD"}}]}}"#
        ),
    );
    ok(&[
        "scenario", "run", "pcr", "--intent", &recast, "--as", "analyst", "--grant", "restate",
        "--json",
    ]);
    let rehearsal = dir.join("pcr-rehearsal.cert").display().to_string();
    ok(&[
        "scenario",
        "diff",
        "pcr",
        "--period",
        "FY2026-P03",
        "--certificate-out",
        &rehearsal,
        "--json",
    ]);
    ok(&[
        "case",
        "rehearse",
        "1",
        "--certificate",
        &rehearsal,
        "--json",
    ]);
    let digest = text(
        &doc(&ok(&["case", "approve", "1", "--dry-run", "--json"])),
        "digest",
    )
    .to_string();
    let approval = |who: &str| {
        text(
            &doc(&ok(&[
                "approve",
                "--proposal",
                &digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(&book, who),
                "--json",
            ])),
            "approval_vid",
        )
        .to_string()
    };
    let controller = approval("controller");
    let auditor = approval("auditor");
    ok(&[
        "case",
        "approve",
        "1",
        "--approval",
        &controller,
        "--approval",
        &auditor,
        "--json",
    ]);
    let out = ok(&["case", "post", "1", "--json"]);
    let case = doc(&out).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&case, "state"), "Posted", "{out}");
    assert_eq!(text(&case, "kind"), "PolicyChangeRetrospective", "{out}");
    let entry = text(&arr(&case, "posted")[0], "entry").to_string();
    let status = original_status();
    assert_eq!(text(&status, "status"), "SupersededBy", "{status:?}");
    assert!(
        arr(&status, "later_entries")
            .iter()
            .any(|item| item.as_str() == Some(entry.as_str()))
    );
    let superseding = arr(&status, "cases");
    assert_eq!(superseding.len(), 1, "{status:?}");
    assert_eq!(int(&superseding[0], "ordinal"), Some(1));
    assert_eq!(text(&superseding[0], "kind"), "PolicyChangeRetrospective");
    assert_eq!(superseding[0].get("disclosure_document"), Some(&Json::Null));
    assert_eq!(superseding[0].get("disclosure_digest"), Some(&Json::Null));
    let explained = ok(&["explain", "entry", &entry, "--json"]);
    assert!(explained.contains("Restatement"), "{explained}");
    let lineage = ok(&["explain", "lineage", &target, "--json"]);
    assert!(lineage.contains(&entry), "{lineage}");
    assert!(lineage.contains("Restates"), "{lineage}");
    let tb = ok(&["tb", "--period", "FY2026-P03", "--json"]);
    assert!(
        tb.contains("250.00 USD"),
        "the closed March moves by the policy-change delta: {tb}"
    );

    // Statement diffs certify and replay.
    let statement_diffs = |out: &str| -> Vec<Json> {
        out.lines()
            .filter(|l| l.contains("\"event\":\"statement_diff\""))
            .map(|l| json::parse(l).unwrap_or(Json::Null))
            .collect()
    };
    let data = |line: &Json| line.get("data").cloned().unwrap_or(Json::Null);
    let certified = statement_diffs(&ok(&[
        "case",
        "diff",
        "1",
        "--statements",
        "--certify",
        "--json",
    ]));
    assert_eq!(certified.len(), 3, "{certified:?}");
    for d in &certified {
        let oid = d
            .get("certificate")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();
        assert_eq!(oid.len(), 64, "{d:?}");
        let replayed = statement_diffs(&ok(&["replay", &format!("C:{oid}"), "--json"]));
        assert_eq!(replayed.len(), 1);
        assert_eq!(data(&replayed[0]), data(d), "C:{oid} replays");
    }

    // Disclose with a reviewed Disclosure document and close the case.
    let note_file = write(
        &dir,
        "note2.txt",
        "Note 2: Retrospective adoption of ASC 606 across FY2026-P03.",
    );
    let added = doc(&ok(&[
        "document",
        "add",
        &note_file,
        "--kind",
        "Disclosure",
        "--grade",
        "HumanUpload",
        "--json",
    ]));
    let note_oid = text(&added, "oid").to_string();
    ok(&[
        "document", "attest", "review", &note_oid, "--as", "reviewer", "--json",
    ]);
    let comparison_digests: Vec<_> = certified
        .iter()
        .map(|event| {
            event
                .get("certificate")
                .and_then(Json::as_str)
                .unwrap()
                .to_string()
        })
        .collect();
    let mut disclose_args = vec!["case", "disclose", "1", "--document", &note_oid, "--json"];
    let (code, out) = run(&disclose_args);
    assert_eq!(code, 3, "missing comparisons: {out}");
    assert!(out.contains("FA-REF-203"), "{out}");
    for digest in &comparison_digests {
        disclose_args.extend(["--certificate", digest]);
    }
    let mut tampered = comparison_digests[0].clone().into_bytes();
    tampered[0] = if tampered[0] == b'0' { b'1' } else { b'0' };
    let tampered = String::from_utf8(tampered).unwrap();
    let mut bad_args = disclose_args.clone();
    bad_args[7] = &tampered;
    let (code, out) = run(&bad_args);
    assert_eq!(code, 3, "tampered comparison: {out}");
    assert!(out.contains("FA-REF-203"), "{out}");
    let disclosed = doc(&ok(&disclose_args));
    assert_eq!(
        disclosed.get("case").map(|c| text(c, "state")),
        Some("Disclosed"),
        "{disclosed:?}"
    );
    let binding = disclosed.get("case").unwrap().get("disclosure").unwrap();
    let mut expected = comparison_digests.clone();
    expected.sort();
    let bound: Vec<_> = arr(binding, "comparisons")
        .iter()
        .map(|value| value.as_str().unwrap().to_string())
        .collect();
    assert_eq!(bound, expected);
    assert_eq!(text(binding, "post").len(), 32);
    assert!(int(binding, "posted_at").is_some());
    assert_eq!(
        doc(&ok(&disclose_args)).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    let status = original_status();
    let superseding = arr(&status, "cases");
    assert_eq!(superseding.len(), 1, "{status:?}");
    assert_eq!(text(&superseding[0], "disclosure_document"), note_oid);
    let disclose_entry = doc(&ok(&[
        "entry",
        "show",
        text(&disclosed, "control_entry"),
        "--json",
    ]));
    assert_eq!(text(&superseding[0], "disclosure_digest").len(), 64);
    assert_eq!(
        text(&superseding[0], "disclosure_digest"),
        text(&disclose_entry, "entry_digest")
    );
    ok(&["replay", &original_certificate, "--json"]);
    let closed = doc(&ok(&["case", "close", "1", "--json"]));
    assert_eq!(
        closed.get("case").map(|c| text(c, "state")),
        Some("Closed"),
        "{closed:?}"
    );
    Ok(())
}

/// fa-yugf.93 negative 1: a PolicyChangeRetrospective case approved with one
/// approval is refused FA-REF-012 and remains Rehearsed.
#[test]
fn pcr_case_with_one_approval_is_refused_fa_ref_012() -> std::io::Result<()> {
    let dir = tmp("pcr-one-approval")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "PCR One Approval Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let expense = write(
        &dir,
        "expense.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"exp","legs":[{"side":"debit","account":"6100","amount":"100.00 USD"},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
    );
    let out = ok(&[
        "post",
        "--intent",
        &expense,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let target = field(&out, "vid").unwrap_or_default().to_string();
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    ok(&[
        "case",
        "open",
        "--kind",
        "PolicyChangeRetrospective",
        "--periods",
        "FY2026-P03",
        "--determined-on",
        "2026-04-02",
        "--authority",
        &evidence,
        "--json",
    ]);
    ok(&["scenario", "fork", "pcr", "--as", "analyst", "--json"]);
    let recast = write(
        &dir,
        "recast.json",
        &format!(
            r#"{{"class":"Restatement","restates":"{target}","reason":"PolicyChange","idempotency_key":"pcr-rst","legs":[{{"side":"debit","account":"6100","amount":"25.00 USD"}},{{"side":"credit","account":"1000","amount":"25.00 USD"}}]}}"#
        ),
    );
    ok(&[
        "scenario", "run", "pcr", "--intent", &recast, "--as", "analyst", "--grant", "restate",
        "--json",
    ]);
    let rehearsal = dir.join("rehearsal.cert").display().to_string();
    ok(&[
        "scenario",
        "diff",
        "pcr",
        "--period",
        "FY2026-P03",
        "--certificate-out",
        &rehearsal,
        "--json",
    ]);
    ok(&[
        "case",
        "rehearse",
        "1",
        "--certificate",
        &rehearsal,
        "--json",
    ]);
    let digest = text(
        &doc(&ok(&["case", "approve", "1", "--dry-run", "--json"])),
        "digest",
    )
    .to_string();
    let controller = text(
        &doc(&ok(&[
            "approve",
            "--proposal",
            &digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ])),
        "approval_vid",
    )
    .to_string();
    let (code, out) = run(&["case", "approve", "1", "--approval", &controller, "--json"]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-012"), "{out}");
    let shown = doc(&ok(&["case", "show", "1", "--json"]));
    assert_eq!(
        shown.get("case").map(|c| text(c, "state")),
        Some("Rehearsed"),
        "{shown:?}"
    );
    Ok(())
}

/// fa-yugf.93 negative 2: a PolicyChangeRetrospective scenario intent naming
/// `revises` instead of `restates` on its Restatement entry is refused (exit 2).
#[test]
fn pcr_intent_with_revises_instead_of_restates_is_refused() -> std::io::Result<()> {
    let dir = tmp("pcr-revises")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "PCR Revises Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let expense = write(
        &dir,
        "expense.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"exp","legs":[{"side":"debit","account":"6100","amount":"100.00 USD"},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
    );
    let out = ok(&[
        "post",
        "--intent",
        &expense,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let target = field(&out, "vid").unwrap_or_default().to_string();
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    ok(&[
        "case",
        "open",
        "--kind",
        "PolicyChangeRetrospective",
        "--periods",
        "FY2026-P03",
        "--determined-on",
        "2026-04-02",
        "--authority",
        &evidence,
        "--json",
    ]);
    ok(&["scenario", "fork", "pcr", "--as", "analyst", "--json"]);
    let misnamed = write(
        &dir,
        "misnamed.json",
        &format!(
            r#"{{"class":"Restatement","revises":"{target}","reason":"PolicyChange","idempotency_key":"pcr-bad","legs":[{{"side":"debit","account":"6100","amount":"25.00 USD"}},{{"side":"credit","account":"1000","amount":"25.00 USD"}}]}}"#
        ),
    );
    let (code, out) = run(&[
        "scenario", "run", "pcr", "--intent", &misnamed, "--as", "analyst", "--grant", "restate",
        "--json",
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("`revises` names the target of a Revision only"),
        "{out}"
    );
    Ok(())
}

/// fa-yugf.93 negative 3: posting a PolicyChangeRetrospective Restatement
/// intent outside its case is refused FA-REF-178.
#[test]
fn pcr_restatement_outside_its_case_is_refused_fa_ref_178() -> std::io::Result<()> {
    let dir = tmp("pcr-outside")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "PCR Outside Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let expense = write(
        &dir,
        "expense.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"exp","legs":[{"side":"debit","account":"6100","amount":"100.00 USD"},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
    );
    let out = ok(&[
        "post",
        "--intent",
        &expense,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let target = field(&out, "vid").unwrap_or_default().to_string();
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    let recast = write(
        &dir,
        "recast.json",
        &format!(
            r#"{{"class":"Restatement","restates":"{target}","reason":"PolicyChange","idempotency_key":"pcr-rst","legs":[{{"side":"debit","account":"6100","amount":"25.00 USD"}},{{"side":"credit","account":"1000","amount":"25.00 USD"}}]}}"#
        ),
    );
    let (code, out) = run(&[
        "post", "--intent", &recast, "--grant", "restate", "--yes", "--json",
    ]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-178"), "{out}");
    Ok(())
}

/// fa-xvba: `fa reclass` moves part of an entry's leg to another account
/// with the leg's side; the trial balance moves exactly, lineage names the
/// reclassification, a move beyond what remains is FA-REF-185, and a Closed
/// period needs post_closed (exit 7 without it).
#[test]
fn reclass_closed_period_requires_post_closed() -> std::io::Result<()> {
    let dir = tmp("reclass")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "Reclass Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Office expense","type":"Expense","unit":"USD"},{"code":"6200","name":"Travel expense","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let expense = write(
        &dir,
        "expense.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"exp","legs":[{"side":"debit","account":"6100","amount":"1000.00 USD"},{"side":"credit","account":"1000","amount":"1000.00 USD"}]}"#,
    );
    let out = ok(&[
        "post",
        "--intent",
        &expense,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let target = field(&out, "vid").unwrap_or_default().to_string();
    // The dry run previews the net effect: the target plus this delta.
    let plan = doc(&ok(&[
        "reclass",
        &target,
        "--from",
        "6100",
        "--to",
        "6200",
        "--amount",
        "300.00 USD",
        "--reason",
        "WrongAccount",
        "--dry-run",
        "--json",
    ]));
    let net: Vec<(&str, &str)> = arr(&plan, "net_effect")
        .iter()
        .map(|cell| (text(cell, "account"), text(cell, "net")))
        .collect();
    assert_eq!(
        net,
        [
            ("1000", "-1000.00 USD"),
            ("6100", "700.00 USD"),
            ("6200", "300.00 USD")
        ]
    );
    let out = ok(&[
        "reclass",
        &target,
        "--from",
        "6100",
        "--to",
        "6200",
        "--amount",
        "300.00 USD",
        "--reason",
        "WrongAccount",
        "--json",
    ]);
    assert_eq!(field(&out, "class"), Some("Reclassification"), "{out}");
    let reclass = field(&out, "vid").unwrap_or_default().to_string();
    let tb = ok(&["tb", "--period", "FY2026-P03", "--json"]);
    assert!(
        tb.contains("700.00 USD") && tb.contains("300.00 USD"),
        "{tb}"
    );
    let lineage = ok(&["explain", "lineage", &target, "--json"]);
    assert!(lineage.contains(&reclass), "{lineage}");
    assert!(lineage.contains("Reclassifies"), "{lineage}");
    // The same command records once.
    let out = ok(&[
        "reclass",
        &target,
        "--from",
        "6100",
        "--to",
        "6200",
        "--amount",
        "300.00 USD",
        "--reason",
        "WrongAccount",
        "--json",
    ]);
    assert!(out.contains("\"event\":\"recorded\""), "{out}");
    // 800 more exceeds the 700 left.
    let (code, out) = run(&[
        "reclass",
        &target,
        "--from",
        "6100",
        "--to",
        "6200",
        "--amount",
        "800.00 USD",
        "--reason",
        "WrongAccount",
        "--json",
    ]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-185"), "{out}");
    // No reason, an unregistered one: FA-REF-054.
    let (code, out) = run(&[
        "reclass", &target, "--from", "6100", "--to", "6200", "--amount", "1.00 USD", "--reason",
        "Whim", "--json",
    ]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-054"), "{out}");
    // Closed: a reclassification dated in the period needs post_closed.
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    let (code, out) = run(&[
        "reclass",
        &target,
        "--from",
        "6100",
        "--to",
        "6200",
        "--amount",
        "100.00 USD",
        "--reason",
        "WrongAccount",
        "--json",
    ]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("post_closed"), "{out}");

    // With the right, an approval is missing too; the refusal says that a
    // review names the proposal to approve, and the command makes one.
    let mut correction = vec![
        "reclass",
        &target,
        "--from",
        "6100",
        "--to",
        "6200",
        "--amount",
        "100.00 USD",
        "--reason",
        "WrongAccount",
        "--grant",
        "post_closed",
        "--json",
    ];
    correction.push("--yes");
    let (code, out) = run(&correction);
    assert_eq!(code, 7, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-012"), "{out}");
    assert!(
        out.contains("--review-out") && out.contains("--sign-key"),
        "{out}"
    );
    correction.pop();
    let review = dir.join("moved.review").display().to_string();
    correction.extend(["--review-out", &review]);
    // A review is neither a rehearsal nor an entry of a draft.
    for other in [&["--dry-run"][..], &["--draft", "later"][..]] {
        let mut both = correction.clone();
        both.extend_from_slice(other);
        let (code, out) = run(&both);
        assert_eq!(code, 2, "{other:?}\n{out}");
        assert!(!Path::new(&review).exists(), "{other:?}");
    }
    let sealed = ok(&correction);
    assert_eq!(field(&sealed, "event"), Some("post_reviewed"), "{sealed}");
    assert_eq!(field(&sealed, "class"), Some("Reclassification"));

    // Its two printed commands, once the blanks are filled in, finish it.
    let key = signing_key(&book, "controller");
    let printed = |command: &str| -> String {
        let rest = command.strip_prefix("fa ").expect("a command of fa");
        // ubs:ignore[rust.security.shell-command] — the shell's reading of this program's own printed command is what is tested
        let done = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("\"$FA\" {rest}"))
            .env("FA", env!("CARGO_BIN_EXE_fa"))
            .env("FA_BOOK", &book)
            .output()
            .expect("run the shell");
        let out = String::from_utf8_lossy(&done.stdout).into_owned();
        assert_eq!(done.status.code(), Some(0), "{command}\n{out}");
        out
    };
    let line = robot_line(&sealed);
    let steps: Vec<&str> = arr(&line, "next_actions")
        .iter()
        .map(|step| text(step, "command"))
        .collect();
    assert_eq!(steps.len(), 2, "{sealed}");
    let approved = printed(
        &steps[1]
            .replace("<approver>", "controller")
            .replace("<key-file>", &format!("'{key}'")),
    );
    let approval = field(&approved, "approval_vid").expect("an approval");
    let posted = printed(&format!("{} --approval {approval}", steps[0]));
    assert_eq!(field(&posted, "event"), Some("posted"), "{posted}");
    let tb = ok(&["tb", "--period", "FY2026-P03", "--json"]);
    assert!(
        tb.contains("600.00 USD") && tb.contains("400.00 USD"),
        "{tb}"
    );
    let periods = ok(&["period", "list", "--json"]);
    assert!(
        periods
            .lines()
            .any(|line| line.contains("FY2026-P03") && line.contains("Closed")),
        "the correction reopened nothing: {periods}"
    );
    Ok(())
}

/// fa-6f3g (case-studies A0): an entry whose period cell needs an approval,
/// an Adjusting entry in a Closed period (`with:post_closed,1`), posts from
/// the CLI. `fa post --review-out` seals the proposal once; an independent
/// approver approves its proposal_digest; `fa post --review --digest
/// --approval` restores the unchanged bytes and plans it for `fa commit
/// --plan` (or posts). Without the approval the cell refuses FA-REF-012, a
/// self-approval is FA-REF-008, and a review that is not the one its digest
/// names is a usage error.
#[test]
fn an_approved_adjustment_posts_into_a_closed_period_from_a_sealed_review() -> std::io::Result<()> {
    let dir = tmp("post-review")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "Review Co", "--json"]);
    let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
    let head =
        || book_head(&fa::Book::open_dir(&book, keys.clone(), fa::Entropy::production()).unwrap());
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    let adjustment = write(
        &dir,
        "adjustment.json",
        r#"{"class":"Adjusting","effective_date":"2026-03-12","idempotency_key":"closed-adjustment","legs":[{"side":"debit","account":"1000","amount":"1.00 USD"},{"side":"credit","account":"4000","amount":"1.00 USD"}]}"#,
    );
    // Without an approval the Closed cell refuses it (the post is confirmed:
    // --grant post_closed is dangerous).
    let (code, out) = run(&[
        "post",
        "--intent",
        &adjustment,
        "--evidence",
        &evidence,
        "--grant",
        "post_closed",
        "--yes",
        "--json",
    ]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-012"), "{out}");
    // Seal the proposal once; nothing is published.
    let review = dir.join("adjustment.review");
    let review = review.to_str().unwrap();
    let before = head();
    let reviewed = doc(&ok(&[
        "post",
        "--intent",
        &adjustment,
        "--evidence",
        &evidence,
        "--review-out",
        review,
        "--json",
    ]));
    assert_eq!(head(), before, "a review publishes nothing");
    assert_eq!(text(&reviewed, "class"), "Adjusting");
    assert!(std::path::Path::new(review).exists());
    let review_digest = text(&reviewed, "review_digest").to_string();
    let proposal_digest = text(&reviewed, "proposal_digest").to_string();
    // The preparer approving its own proposal is refused at posting.
    let own = doc(&ok(&[
        "approve",
        "--proposal",
        &proposal_digest,
        "--sign-key",
        &signing_key(&book, "operator"),
        "--json",
    ]));
    let own = text(&own, "approval_vid").to_string();
    let (code, out) = run(&[
        "post",
        "--review",
        review,
        "--digest",
        &review_digest,
        "--approval",
        &own,
        "--grant",
        "post_closed",
        "--yes",
        "--json",
    ]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-008"), "{out}");
    // A review its digest does not name is a usage error.
    let (code, out) = run(&[
        "post",
        "--review",
        review,
        "--digest",
        &"00".repeat(32),
        "--grant",
        "post_closed",
        "--yes",
        "--json",
    ]);
    assert_eq!(code, 2, "{out}");
    // An independent approver, then a plan the reviewer can read and commit.
    let approval = doc(&ok(&[
        "approve",
        "--proposal",
        &proposal_digest,
        "--as",
        "independent-reviewer",
        "--sign-key",
        &signing_key(&book, "independent-reviewer"),
        "--json",
    ]));
    let approval = text(&approval, "approval_vid").to_string();
    let plan = dir.join("adjustment.plan");
    let plan = plan.to_str().unwrap();
    let planned = ok(&[
        "post",
        "--review",
        review,
        "--digest",
        &review_digest,
        "--approval",
        &approval,
        "--grant",
        "post_closed",
        "--dry-run",
        "--plan-out",
        plan,
        "--json",
    ]);
    assert!(planned.contains("\"event\":\"plan\""), "{planned}");
    let committed = ok(&["commit", "--plan", plan, "--grant", "post_closed", "--json"]);
    assert_eq!(
        field(&committed, "event"),
        Some("plan_committed"),
        "{committed}"
    );
    let vid = field(&committed, "vid").unwrap_or_default().to_string();
    let shown = ok(&["entry", "show", &vid, "--json"]);
    assert!(shown.contains("\"Adjusting\""), "{shown}");
    let tb = ok(&["tb", "--period", "FY2026-P03", "--json"]);
    assert!(tb.contains("1.00 USD"), "{tb}");
    Ok(())
}

/// `fa document attest manual --review <file> --digest <review_digest>`
/// (fa-kokk): a ManualAssertion over the retained sealed proposal, the
/// proposal_digest an approval binds, so one Adjusting entry in a Closed
/// period carries both its second-principal approval and the assertion that
/// meets its evidence minimum (registries/evidence_policy.toml: Adjusting
/// admits a manual assertion). An assertion over another proposal of the same
/// intent covers nothing.
#[test]
fn a_manual_assertion_over_a_sealed_review_meets_the_evidence_minimum_of_the_approved_post()
-> std::io::Result<()> {
    let dir = tmp("attest-review")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "Assertion Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Bank fees","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    // A bank charge shown only on the statement: no document exists to cite.
    let adjustment = write(
        &dir,
        "fee.json",
        r#"{"class":"Adjusting","effective_date":"2026-03-12","idempotency_key":"uninvoiced-fee","description":"Uninvoiced bank charge","legs":[{"side":"debit","account":"6000","amount":"4.00 USD"},{"side":"credit","account":"1000","amount":"4.00 USD"}]}"#,
    );
    let seal = |name: &str| -> (String, String, String) {
        let path = dir.join(name).display().to_string();
        let reviewed = doc(&ok(&[
            "post",
            "--intent",
            &adjustment,
            "--review-out",
            &path,
            "--json",
        ]));
        (
            path,
            text(&reviewed, "review_digest").to_string(),
            text(&reviewed, "proposal_digest").to_string(),
        )
    };
    let (review, review_digest, proposal_digest) = seal("fee.review");
    // Sealing the same intent again gives another proposal (its description
    // is sealed afresh), so another digest.
    let (other, other_digest, other_proposal) = seal("fee-other.review");
    assert_ne!(other_proposal, proposal_digest);

    let approval = doc(&ok(&[
        "approve",
        "--proposal",
        &proposal_digest,
        "--as",
        "independent-reviewer",
        "--sign-key",
        &signing_key(&book, "independent-reviewer"),
        "--json",
    ]));
    let approval = text(&approval, "approval_vid").to_string();
    let post_review = || {
        run(&[
            "post",
            "--review",
            &review,
            "--digest",
            &review_digest,
            "--approval",
            &approval,
            "--grant",
            "post_closed",
            "--yes",
            "--json",
        ])
    };
    let attest = |path: &str, digest: &str| {
        run(&[
            "document",
            "attest",
            "manual",
            "--review",
            path,
            "--digest",
            digest,
            "--reason",
            "NoDocumentIssued",
            "--statement",
            "bank fee shown only on statement; no separate invoice issued",
            "--json",
        ])
    };

    // Approved but with no evidence: the evidence minimum refuses it.
    let (code, out) = post_review();
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-080"), "{out}");

    // Planted: an assertion over the other proposal of the same intent does
    // not cover this one.
    // Its missing approval, met once the command states the right, belongs
    // to the post and stops no assertion.
    let (code, out) = run(&[
        "document",
        "attest",
        "manual",
        "--review",
        &other,
        "--digest",
        &other_digest,
        "--reason",
        "NoDocumentIssued",
        "--statement",
        "bank fee shown only on statement; no separate invoice issued",
        "--grant",
        "post_closed",
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        field(&out, "subject"),
        Some(other_proposal.as_str()),
        "{out}"
    );
    let (code, out) = post_review();
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-080"), "{out}");

    // Usage errors: a review its digest does not name, a review beside an
    // intent, and a digest with no review.
    let (code, out) = attest(&review, &"00".repeat(32));
    assert_eq!(code, 2, "{out}");
    let (code, out) = run(&[
        "document",
        "attest",
        "manual",
        "--review",
        &review,
        "--digest",
        &review_digest,
        "--intent",
        &adjustment,
        "--reason",
        "NoDocumentIssued",
        "--statement",
        "x",
        "--json",
    ]);
    assert_eq!(code, 2, "{out}");
    let (code, out) = run(&[
        "document",
        "attest",
        "manual",
        "--intent",
        &adjustment,
        "--digest",
        &review_digest,
        "--reason",
        "NoDocumentIssued",
        "--statement",
        "x",
        "--json",
    ]);
    assert_eq!(code, 2, "{out}");

    // The assertion over this review's proposal: the same digest the
    // approval binds.
    let (code, out) = attest(&review, &review_digest);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("attestation_recorded"), "{out}");
    assert_eq!(field(&out, "claim"), Some("ManualAssertion"), "{out}");
    assert_eq!(
        field(&out, "subject"),
        Some(proposal_digest.as_str()),
        "{out}"
    );

    // One entry now carries both.
    let (code, posted) = post_review();
    assert_eq!(code, 0, "{posted}");
    // Asked again, the same assertion is the recorded one.
    let (code, again) = attest(&review, &review_digest);
    assert_eq!(code, 0, "{again}");
    assert_eq!(
        doc(&again).get("already_recorded"),
        Some(&Json::Bool(true)),
        "{again}"
    );
    let vid = field(&posted, "vid").unwrap_or_default().to_string();
    let shown = ok(&["entry", "show", &vid, "--json"]);
    assert!(shown.contains("\"Adjusting\""), "{shown}");
    let tb = ok(&["tb", "--period", "FY2026-P03", "--json"]);
    assert!(tb.contains("4.00 USD"), "{tb}");
    Ok(())
}

/// `fa law list|show` and `fa unit list` (plan §6.2–§6.4, Appendix D): the
/// registered laws and unit versions, without a book.
#[test]
fn law_and_unit_listings_name_every_registered_law_and_unit() {
    let (code, out, _) = fa(None, &["law", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    let laws = doc(&out);
    let rows = arr(&laws, "laws");
    for (family, name) in [
        ("rounding", "HalfEven"),
        ("allocation", "LargestRemainder"),
        ("proportional-post", "BalancedLargestRemainder"),
        ("fx", "SpotClose"),
        ("commodity", "CommodityLotMark"),
    ] {
        assert!(
            rows.iter()
                .any(|r| text(r, "family") == family && text(r, "name") == name),
            "{family} {name}: {out}"
        );
    }
    let families: BTreeSet<&str> = rows.iter().map(|r| text(r, "family")).collect();
    assert_eq!(
        families,
        [
            "allocation",
            "commodity",
            "conversion",
            "fx",
            "lot",
            "proportional-post",
            "rounding",
            "tracing"
        ]
        .into_iter()
        .collect()
    );
    let (code, out, _) = fa(None, &["law", "list", "--family", "rounding", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        arr(&doc(&out), "laws")
            .iter()
            .all(|r| text(r, "family") == "rounding"),
        "{out}"
    );
    let (code, out, _) = fa(None, &["law", "show", "HalfEven", "--json"]);
    assert_eq!(code, 0, "{out}");
    let law = doc(&out).get("law").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&law, "family"), "rounding");
    assert!(
        arr(&law, "attributes")
            .iter()
            .any(|a| text(a, "key") == "definition"),
        "{out}"
    );
    // A law named under the wrong --family is not a missing law: the
    // refusal names the family that holds it and the command that works.
    let (code, out, _) = fa(
        None,
        &[
            "law",
            "show",
            "HalfEven",
            "--family",
            "allocation",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert!(
        text(&doc(&out), "message").contains("`HalfEven` is a rounding law"),
        "{out}"
    );
    assert_eq!(
        text(&doc(&out), "fix"),
        "fa law show HalfEven --family rounding",
        "{out}"
    );
    let (code, out, _) = fa(
        None,
        &["law", "show", "NoSuchLaw", "--family", "rounding", "--json"],
    );
    assert_eq!(code, 2, "{out}");
    assert!(
        text(&doc(&out), "fix").starts_with("fa law list --family rounding --json; registered: "),
        "{out}"
    );
    assert!(
        !text(&doc(&out), "fix").contains("LargestRemainder"),
        "{out}"
    );
    for bad in [
        vec!["law", "show", "NoSuchLaw", "--json"],
        vec!["law", "list", "--family", "tax", "--json"],
        vec!["law", "--json"],
        vec!["unit", "show", "USD", "--json"],
    ] {
        let (code, out, err) = fa(None, &bad);
        assert_eq!(code, 2, "{bad:?}\n{out}\n{err}");
    }
    let (code, out, _) = fa(None, &["unit", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    let units = doc(&out);
    let usd = arr(&units, "units")
        .iter()
        .find(|u| text(u, "code") == "USD")
        .cloned()
        .unwrap_or(Json::Null);
    assert_eq!(int(&usd, "scale"), Some(2), "{out}");
    assert_eq!(int(&usd, "iso4217"), Some(840), "{out}");
    assert_eq!(text(&usd, "rounding_default"), "HalfEven", "{out}");
}

/// fa-75j4 (plan §8.3): `fa case` journals a restatement case through the
/// real binary: numbered, Proposed, then Determined with its day and
/// authority document; the same command opens it once; every refusal names
/// its code and writes nothing.
#[test]
fn case_open_and_determine_journal_a_restatement_case() -> std::io::Result<()> {
    let dir = tmp("restatement-case")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Case Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2025"]).0,
        0
    );
    let memo = source_doc(&dir, &book);
    let open = [
        "case",
        "open",
        "--kind",
        "Restatement",
        "--periods",
        "FY2025-P12,FY2025-P11",
        "--narrative",
        &memo,
        "--json",
    ];
    let (code, out, _) = fa(Some(&book), &open);
    assert_eq!(code, 0, "{out}");
    let case = doc(&out).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(int(&case, "case"), Some(1), "{out}");
    assert_eq!(text(&case, "state"), "Proposed");
    assert_eq!(
        arr(&case, "periods")
            .iter()
            .filter_map(Json::as_str)
            .collect::<Vec<_>>(),
        ["FY2025-P11", "FY2025-P12"]
    );
    let (code, out, _) = fa(Some(&book), &open);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("true"), "{out}");

    // Refusals, each naming its code: no such case, the wrong state, an
    // unknown period, an unknown kind.
    let determine = |n: &str| {
        vec![
            "case".to_string(),
            "determine".into(),
            n.into(),
            "--on".into(),
            "2026-01-28".into(),
            "--authority".into(),
            memo.clone(),
            "--json".into(),
        ]
    };
    let run = |args: &[String]| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        fa(Some(&book), &args)
    };
    let (code, out, _) = run(&determine("2"));
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-175"), "{out}");
    let (code, out, _) = run(&determine("1"));
    assert_eq!(code, 0, "{out}");
    let case = doc(&out).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&case, "state"), "Determined", "{out}");
    let determination = case.get("determination").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&determination, "day"), "2026-01-28");
    assert_eq!(text(&determination, "authority"), memo);
    let (code, out, _) = run(&[
        "case".into(),
        "determine".into(),
        "1".into(),
        "--on".into(),
        "2026-02-03".into(),
        "--authority".into(),
        memo.clone(),
        "--json".into(),
    ]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-176"), "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &[
            "case",
            "open",
            "--kind",
            "Restatement",
            "--periods",
            "FY2099-P01",
            "--json",
        ],
    );
    assert_ne!(code, 0, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-021"), "{out}");
    for bad in [
        vec![
            "case",
            "open",
            "--kind",
            "Restated",
            "--periods",
            "FY2025-P12",
            "--json",
        ],
        vec!["case", "open", "--kind", "Restatement", "--json"],
        vec![
            "case",
            "open",
            "--kind",
            "Restatement",
            "--periods",
            "FY2025-P12",
            "--determined-on",
            "2026-01-28",
            "--json",
        ],
        vec!["case", "determine", "one", "--on", "2026-01-28", "--json"],
        vec!["case", "show", "--json"],
    ] {
        let (code, out, err) = fa(Some(&book), &bad);
        assert_eq!(code, 2, "{bad:?}\n{out}\n{err}");
    }

    let (code, out, _) = fa(Some(&book), &["case", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    let cases = doc(&out);
    let listed = arr(&cases, "cases");
    assert_eq!(listed.len(), 1, "{out}");
    assert_eq!(
        arr(&listed[0], "transitions")
            .iter()
            .map(|t| text(t, "to"))
            .collect::<Vec<_>>(),
        ["Proposed", "Determined"]
    );
    let (code, out, _) = fa(Some(&book), &["case", "show", "1", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("case"), "{out}");
    let (code, out, _) = fa(Some(&book), &["case", "show", "9", "--json"]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-175"), "{out}");
    Ok(())
}

/// `fa sample uniform|mus` (fa-kaf7, fa-vpk): a sample of one account's
/// normal-side open items, reproducible from the declared seed at a recorded
/// sequence; opposite-side open items are excluded and listed, never dropped.
#[test]
fn audit_samples_are_reproducible_from_the_seed_at_a_recorded_sequence() -> std::io::Result<()> {
    let dir = tmp("sample")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Sample Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"1300","name":"Deposits","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    let post = |key: &str, debit: &str, credit: &str, amount: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","description":"{key}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        );
        let (code, out, err) = fa(
            Some(&book),
            &["post", "--intent", &intent, "--evidence", &ev, "--json"],
        );
        assert_eq!(code, 0, "{out}\n{err}");
    };
    for (key, amount) in [
        ("inv-1", "100.00"),
        ("inv-2", "250.00"),
        ("inv-3", "50.00"),
        ("inv-4", "700.00"),
    ] {
        post(key, "1200", "4000", amount);
    }
    // An unapplied customer receipt: a credit open item in a debit-normal
    // account, outside the positive-value population.
    post("receipt-1", "1000", "1200", "30.00");
    let draw = |args: &[&str]| {
        let mut argv = vec!["sample"];
        argv.extend_from_slice(args);
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    // fa-waow (plan §15.6 `--population ar-open`): the population is the
    // open items of the account holding the receivable role, so a book
    // with no such role refuses with the assignment that fixes it.
    let by_role = [
        "uniform",
        "--population",
        "ar-open",
        "--seed",
        "7",
        "--size",
        "2",
    ];
    let (code, out, err) = fa(
        Some(&book),
        &[&["sample"][..], &by_role[..], &["--json"][..]].concat(),
    );
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(out.contains("receivable role"), "{out}");
    assert!(out.contains("fa chart role <account> receivable"), "{out}");
    let (code, out, err) = fa(
        Some(&book),
        &["chart", "role", "1200", "receivable", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let uniform = ["uniform", "--account", "1200", "--seed", "7", "--size", "2"];
    let out = draw(&uniform);
    // The role names 1200: the same sample, its replay command included.
    assert_eq!(draw(&by_role), out);
    for args in [
        vec![
            "sample",
            "uniform",
            "--population",
            "ar-open",
            "--account",
            "1200",
            "--seed",
            "7",
            "--size",
            "2",
            "--json",
        ],
        vec![
            "sample",
            "uniform",
            "--population",
            "ar",
            "--seed",
            "7",
            "--size",
            "2",
            "--json",
        ],
        // Nothing holds the payable role.
        vec![
            "sample",
            "uniform",
            "--population",
            "ap-open",
            "--seed",
            "7",
            "--size",
            "2",
            "--json",
        ],
    ] {
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, 2, "{args:?}\n{out}\n{err}");
    }
    let data = doc(&out);
    assert_eq!(text(&data, "method"), "uniform");
    assert_eq!(text(&data, "unit"), "USD");
    assert_eq!(data.get("population_count"), Some(&Json::Int(4)), "{out}");
    assert_eq!(text(&data, "population_total"), "1100.00 USD");
    assert_eq!(data.get("selected_count"), Some(&Json::Int(2)), "{out}");
    assert_eq!(arr(&data, "selected").len(), 2, "{out}");
    let excluded = arr(&data, "excluded");
    assert_eq!(excluded.len(), 1, "{out}");
    assert_eq!(text(&excluded[0], "side"), "credit");
    assert_eq!(text(&excluded[0], "open"), "30.00 USD");
    // The data's known_at is the envelope coordinate's.
    let first = field(&out, "known_at").unwrap_or_default().to_string();
    assert_eq!(
        data.get("known_at"),
        Some(&Json::Int(first.parse::<i128>().unwrap_or(-1))),
        "{out}"
    );
    // The same seed at the same sequence is the same sample, byte for byte;
    // so is its replay command.
    assert_eq!(draw(&uniform), out);
    let replay = text(&data, "replay_command").to_string();
    let replay: Vec<&str> = replay.split_whitespace().skip(2).collect();
    assert_eq!(draw(&replay), out);
    // Another seed is another sample over the same population.
    let other = doc(&draw(&[
        "uniform",
        "--account",
        "1200",
        "--seed",
        "8",
        "--size",
        "2",
    ]));
    assert_eq!(
        text(&other, "population_digest"),
        text(&data, "population_digest")
    );
    assert_ne!(text(&other, "sample_digest"), text(&data, "sample_digest"));
    // A later invoice joins the population at HEAD, not at the recorded one.
    post("inv-5", "1200", "4000", "400.00");
    let head = doc(&draw(&uniform));
    assert_eq!(head.get("population_count"), Some(&Json::Int(5)));
    let mut pinned = uniform.to_vec();
    pinned.extend(["--as-known-at", first.as_str()]);
    assert_eq!(draw(&pinned), out);

    // MUS: an item at or above the interval is examined in the top stratum.
    let mus = doc(&draw(&[
        "mus",
        "--account",
        "1200",
        "--seed",
        "7",
        "--interval",
        "300.00 USD",
        "--as-known-at",
        first.as_str(),
    ]));
    assert_eq!(text(&mus, "interval"), "300.00 USD");
    assert_eq!(mus.get("top_stratum_count"), Some(&Json::Int(1)));
    let top: Vec<&Json> = arr(&mus, "selected")
        .iter()
        .filter(|row| text(row, "basis") == "top_stratum")
        .collect();
    assert_eq!(top.len(), 1, "{mus:?}");
    assert_eq!(text(top[0], "book_value"), "700.00 USD");
    assert!(
        arr(&mus, "selected")
            .iter()
            .filter(|row| text(row, "basis") == "systematic")
            .all(|row| !text(row, "hit").is_empty()),
        "{mus:?}"
    );

    // Planned from the auditor's inputs (plan §11.12): (1,500.00 - 100.00 x
    // 1.6) / 3.00 = 446.666..., rounded down to 446.66 at 95%. The draw is
    // the stated interval's, reports its inputs, and its replay command
    // restates them.
    let planned = doc(&draw(&[
        "mus",
        "--account",
        "1200",
        "--seed",
        "7",
        "--tolerable",
        "1500.00 USD",
        "--expected",
        "100.00 USD",
        "--confidence",
        "95",
        "--as-known-at",
        first.as_str(),
    ]));
    let stated = doc(&draw(&[
        "mus",
        "--account",
        "1200",
        "--seed",
        "7",
        "--interval",
        "446.66 USD",
        "--as-known-at",
        first.as_str(),
    ]));
    assert_eq!(text(&planned, "interval"), "446.66 USD");
    for key in [
        "population_digest",
        "sample_digest",
        "selected",
        "parameters",
    ] {
        assert_eq!(planned.get(key), stated.get(key), "{key}");
    }
    assert_eq!(text(&planned, "tolerable"), "1500.00 USD");
    assert_eq!(text(&planned, "expected"), "100.00 USD");
    assert_eq!(planned.get("confidence_percent"), Some(&Json::Int(95)));
    assert_eq!(stated.get("tolerable"), Some(&Json::Null));
    let replay = text(&planned, "replay_command");
    assert!(
        replay.contains(r#"--tolerable "1500.00 USD" --expected "100.00 USD" --confidence 95"#),
        "{replay}"
    );
    // Evaluating the planned sample plans the same interval: every item at
    // its book value leaves the basic precision, 446.66 x 3.00.
    let clean: Vec<String> = arr(&planned, "selected")
        .iter()
        .map(|row| {
            format!(
                r#"{{"item_id":"{}","audited":"{}"}}"#,
                text(row, "item_id"),
                text(row, "book_value")
            )
        })
        .collect();
    let clean = write(
        &dir,
        "planned-audited.json",
        &format!(r#"{{"items":[{}]}}"#, clean.join(",")),
    );
    let evaluated = doc(&draw(&[
        "evaluate",
        "--account",
        "1200",
        "--seed",
        "7",
        "--tolerable",
        "1500.00 USD",
        "--expected",
        "100.00 USD",
        "--confidence",
        "95",
        "--as-known-at",
        first.as_str(),
        "--audited",
        clean.as_str(),
    ]));
    assert_eq!(
        text(&evaluated, "sample_digest"),
        text(&planned, "sample_digest")
    );
    assert_eq!(text(&evaluated, "tolerable"), "1500.00 USD");
    assert_eq!(text(&evaluated, "upper_misstatement_limit"), "1339.98 USD");
    // Planning refusals (exit 2): no explicit --expected, no --confidence,
    // both forms at once, a confidence on a stated draw, an expected
    // misstatement that leaves nothing to plan for (1,000.00 x 1.6 =
    // 1,600.00 exceeds 1,500.00), and a confidence on a uniform draw.
    for args in [
        vec!["mus", "--tolerable", "1500.00 USD", "--confidence", "95"],
        vec![
            "mus",
            "--tolerable",
            "1500.00 USD",
            "--expected",
            "1.00 USD",
        ],
        vec![
            "mus",
            "--interval",
            "300.00 USD",
            "--tolerable",
            "1500.00 USD",
            "--expected",
            "0.00 USD",
            "--confidence",
            "95",
        ],
        vec!["mus", "--interval", "300.00 USD", "--confidence", "95"],
        vec![
            "mus",
            "--tolerable",
            "1500.00 USD",
            "--expected",
            "1000.00 USD",
            "--confidence",
            "95",
        ],
        vec!["uniform", "--size", "2", "--confidence", "95"],
    ] {
        let mut argv = vec!["sample", args[0], "--account", "1200", "--seed", "7"];
        argv.extend(&args[1..]);
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 2, "{argv:?}\n{out}\n{err}");
    }

    // Evaluation re-draws that sample. The 700.00 top-stratum item is 10.00
    // overstated and the first systematic item 10% overstated; at 95%
    // (R0 = 3.00, R1 = 4.75) and a 300.00 interval: basic precision 900.00,
    // most likely error 10.00 + 300.00 x 1/10 = 40.00, incremental allowance
    // (4.75 - 3.00 - 1) x 30.00 = 22.50, upper limit 962.50, whichever
    // systematic item the seed hit.
    let mut tainted = false;
    let rows: Vec<String> = arr(&mus, "selected")
        .iter()
        .map(|row| {
            let book_value = text(row, "book_value");
            let audited = match (text(row, "basis"), book_value) {
                ("top_stratum", _) => "690.00 USD",
                ("systematic", "100.00 USD") if !tainted => "90.00 USD",
                ("systematic", "250.00 USD") if !tainted => "225.00 USD",
                ("systematic", "50.00 USD") if !tainted => "45.00 USD",
                _ => book_value,
            };
            tainted |= text(row, "basis") == "systematic";
            format!(
                r#"{{"item_id":"{}","audited":"{audited}"}}"#,
                text(row, "item_id")
            )
        })
        .collect();
    let audited = write(
        &dir,
        "audited.json",
        &format!(r#"{{"items":[{}]}}"#, rows.join(",")),
    );
    let evaluate = |audited: &str| {
        vec![
            "evaluate".to_string(),
            "--account".into(),
            "1200".into(),
            "--seed".into(),
            "7".into(),
            "--interval".into(),
            "300.00 USD".into(),
            "--as-known-at".into(),
            first.clone(),
            "--audited".into(),
            audited.to_string(),
            "--confidence".into(),
            "95".into(),
        ]
    };
    let argv = evaluate(&audited);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let evaluated = doc(&draw(&argv));
    assert_eq!(text(&evaluated, "basic_precision"), "900.00 USD");
    assert_eq!(text(&evaluated, "top_stratum_misstatement"), "10.00 USD");
    assert_eq!(text(&evaluated, "most_likely_error"), "40.00 USD");
    assert_eq!(text(&evaluated, "incremental_allowance"), "22.50 USD");
    assert_eq!(text(&evaluated, "upper_misstatement_limit"), "962.50 USD");
    assert_eq!(
        text(&evaluated, "upper_misstatement_limit_exact"),
        "96250/1"
    );
    assert_eq!(evaluated.get("misstatement_count"), Some(&Json::Int(2)));
    assert_eq!(evaluated.get("understatement_count"), Some(&Json::Int(0)));
    assert_eq!(
        text(&evaluated, "sample_digest"),
        text(&mus, "sample_digest")
    );
    let taints: Vec<&str> = arr(&evaluated, "misstatements")
        .iter()
        .map(|row| text(row, "tainting"))
        .collect();
    assert!(taints.contains(&"1/10"), "{evaluated:?}");
    assert!(
        arr(&evaluated, "understatements").is_empty(),
        "{evaluated:?}"
    );
    // An item audited above its book value is listed with what it is
    // understated by, and counted. It leaves the limit where the
    // overstatements alone put it: with none, the basic precision, 900.00.
    let understated: Vec<String> = arr(&mus, "selected")
        .iter()
        .map(|row| {
            let audited = match text(row, "basis") {
                "top_stratum" => "705.00 USD",
                _ => text(row, "book_value"),
            };
            format!(
                r#"{{"item_id":"{}","audited":"{audited}"}}"#,
                text(row, "item_id")
            )
        })
        .collect();
    let understated = write(
        &dir,
        "understated.json",
        &format!(r#"{{"items":[{}]}}"#, understated.join(",")),
    );
    let argv = evaluate(&understated);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let under = doc(&draw(&argv));
    assert_eq!(under.get("misstatement_count"), Some(&Json::Int(0)));
    assert_eq!(under.get("understatement_count"), Some(&Json::Int(1)));
    let listed = arr(&under, "understatements");
    assert_eq!(listed.len(), 1, "{under:?}");
    assert_eq!(text(&listed[0], "item_id"), text(top[0], "item_id"));
    assert_eq!(text(&listed[0], "understatement"), "5.00 USD");
    assert_eq!(text(&under, "upper_misstatement_limit"), "900.00 USD");
    // An audited set that leaves out a selected item answers another sample
    // (exit 8), and evaluation needs the sample's recorded sequence (exit 2).
    let partial = write(
        &dir,
        "partial.json",
        &format!(r#"{{"items":[{}]}}"#, rows[1..].join(",")),
    );
    let argv = evaluate(&partial);
    let mut argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    argv.insert(0, "sample");
    argv.push("--json");
    let (code, out, err) = fa(Some(&book), &argv);
    assert_eq!(code, 8, "{out}\n{err}");
    assert!(out.contains("missing"), "{out}");
    // An audited value in another unit is refused for its unit (exit 2).
    let item = text(&arr(&mus, "selected")[0], "item_id").to_string();
    let mut other_unit = rows.clone();
    other_unit[0] = format!(r#"{{"item_id":"{item}","audited":"90.00 EUR"}}"#);
    let other_unit = write(
        &dir,
        "other-unit.json",
        &format!(r#"{{"items":[{}]}}"#, other_unit.join(",")),
    );
    let argv = evaluate(&other_unit);
    let mut argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    argv.insert(0, "sample");
    argv.push("--json");
    let (code, out, err) = fa(Some(&book), &argv);
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(out.contains("not in the sample's unit USD"), "{out}");
    let mut argv = evaluate(&audited);
    assert_eq!(argv[7], "--as-known-at");
    argv.drain(7..9);
    let mut argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    argv.insert(0, "sample");
    argv.push("--json");
    let (code, out, err) = fa(Some(&book), &argv);
    assert_eq!(code, 2, "{out}\n{err}");

    // Usage errors (exit 2), nothing drawn.
    for args in [
        vec!["sample", "uniform", "--account", "1200", "--size", "2"],
        vec![
            "sample",
            "uniform",
            "--account",
            "1200",
            "--seed",
            "-1",
            "--size",
            "2",
        ],
        vec![
            "sample",
            "uniform",
            "--account",
            "1200",
            "--seed",
            "7",
            "--size",
            "0",
        ],
        vec![
            "sample",
            "uniform",
            "--account",
            "1200",
            "--seed",
            "7",
            "--size",
            "99",
        ],
        vec![
            "sample",
            "uniform",
            "--account",
            "1200",
            "--seed",
            "7",
            "--interval",
            "300.00 USD",
        ],
        vec![
            "sample",
            "mus",
            "--account",
            "1200",
            "--seed",
            "7",
            "--size",
            "2",
        ],
        // No normal-side open item to sample.
        vec![
            "sample",
            "uniform",
            "--account",
            "1300",
            "--seed",
            "7",
            "--size",
            "1",
        ],
        vec!["sample", "stratified", "--account", "1200", "--seed", "7"],
    ] {
        let mut argv = args.clone();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 2, "{argv:?}\n{out}\n{err}");
    }

    // The sample discloses the account's open items, so a token is judged
    // as `fa open-items` judges it, before the query (doctrine 8, fa-0x0):
    // confined to March, bounded to effective dates through March 31, or
    // pinned at the first sequence, the whole-book read is refused
    // (FA-REF-011, exit 7), and an evaluation is refused before its audited
    // values are read. Inside its caveats a token draws the owner's sample.
    let token = |holder: &str, scope: &[&str]| -> String {
        let path = dir.join(format!("{holder}.token")).display().to_string();
        let mut argv = vec![
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            "human",
            "--op",
            "read",
            "--out",
            path.as_str(),
            "--grant",
            "issue_capability",
            "--json",
        ];
        argv.extend_from_slice(scope);
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{out}\n{err}");
        path
    };
    let march = token("auditor-march", &["--period", "FY2026-P03"]);
    let through = token("auditor-q1", &["--effective-through", "2026-03-31"]);
    let pinned = token("auditor-pinned", &["--known-at-most", &first]);
    let scoped = |token: &str, args: &[&str]| {
        let mut argv = vec!["--token", token, "sample"];
        argv.extend_from_slice(args);
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    for (token, as_of, caveat) in [
        (march.as_str(), false, "`periods`"),
        (march.as_str(), true, "`periods`"),
        (through.as_str(), false, "`effective`"),
        (pinned.as_str(), false, "`known_at`"),
    ] {
        let mut args = uniform.to_vec();
        if as_of {
            args.extend(["--as-of", "2026-03-20"]);
        }
        let (code, out, err) = scoped(token, &args);
        assert_eq!(code, 7, "{args:?}\n{out}\n{err}");
        assert!(out.contains("FA-REF-011") && out.contains(caveat), "{out}");
    }
    // Audited values from stdin, which the test never supplies: the scope
    // refusal must come before the input is consumed.
    let argv = evaluate("-");
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (code, out, err) = scoped(&march, &argv);
    assert_eq!(code, 7, "{out}\n{err}");
    assert!(
        out.contains("FA-REF-011") && out.contains("`periods`"),
        "{out}"
    );
    for (token, extra) in [
        (through.as_str(), ["--as-of", "2026-03-20"]),
        (pinned.as_str(), ["--as-known-at", first.as_str()]),
    ] {
        let mut args = uniform.to_vec();
        args.extend(extra);
        let (code, theirs, err) = scoped(token, &args);
        assert_eq!(code, 0, "{args:?}\n{theirs}\n{err}");
        let (theirs, ours) = (doc(&theirs), doc(&draw(&args)));
        for key in [
            "known_at",
            "population_count",
            "population_digest",
            "sample_digest",
            "selected",
        ] {
            assert_eq!(theirs.get(key), ours.get(key), "{key}");
        }
    }
    Ok(())
}

/// fa-k1ts: a stratified sample over book-value bands the auditor declares.
/// Every declared stratum is listed (an empty one included), allocation is
/// the decision card's pinned fallback (proportional) with its reason, the
/// population digest binds the bands, the parameters bind the allocation
/// and every stratum's counts, and the draw is reproducible from its replay
/// command. Malformed bands are usage errors.
#[test]
fn a_stratified_sample_draws_over_declared_bands_with_its_allocation_bound() -> std::io::Result<()>
{
    let dir = tmp("stratified")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Strata Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    for (key, amount) in [
        ("inv-1", "100.00"),
        ("inv-2", "250.00"),
        ("inv-3", "50.00"),
        ("inv-4", "700.00"),
    ] {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","description":"{key}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1200","amount":"{amount} USD"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
            ),
        );
        let (code, out, err) = fa(
            Some(&book),
            &["post", "--intent", &intent, "--evidence", &ev, "--json"],
        );
        assert_eq!(code, 0, "{out}\n{err}");
    }
    let run = |args: &[&str]| {
        let mut argv = vec!["sample"];
        argv.extend_from_slice(args);
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    // b01: at most 100.00 (100.00 and 50.00); b02: above 100.00, at most
    // 500.00 (250.00); b03: above 500.00 (700.00).
    let stratified = [
        "stratified",
        "--account",
        "1200",
        "--seed",
        "11",
        "--size",
        "4",
        "--band",
        "100.00 USD",
        "--band",
        "500.00 USD",
    ];
    let (code, out, err) = run(&stratified);
    assert_eq!(code, 0, "{out}\n{err}");
    let data = doc(&out);
    assert_eq!(text(&data, "method"), "stratified");
    assert_eq!(text(&data, "allocation"), "proportional");
    assert_eq!(text(&data, "decision_reason"), "policy_absent");
    assert_eq!(data.get("population_count"), Some(&Json::Int(4)), "{out}");
    let strata: Vec<(String, Json, Json, Json, Json)> = arr(&data, "strata")
        .iter()
        .map(|row| {
            (
                text(row, "stratum").to_string(),
                row.get("above").cloned().unwrap_or(Json::Null),
                row.get("at_most").cloned().unwrap_or(Json::Null),
                row.get("population_count").cloned().unwrap_or(Json::Null),
                row.get("allocated").cloned().unwrap_or(Json::Null),
            )
        })
        .collect();
    let usd = |amount: &str| Json::Str(format!("{amount} USD"));
    assert_eq!(
        strata,
        [
            (
                "b01".to_string(),
                Json::Null,
                usd("100.00"),
                Json::Int(2),
                Json::Int(2)
            ),
            (
                "b02".to_string(),
                usd("100.00"),
                usd("500.00"),
                Json::Int(1),
                Json::Int(1)
            ),
            (
                "b03".to_string(),
                usd("500.00"),
                Json::Null,
                Json::Int(1),
                Json::Int(1)
            ),
        ],
        "{out}"
    );
    // Each selected item carries its stratum, and each stratum's count is
    // its allocation.
    let selected = arr(&data, "selected");
    assert_eq!(selected.len(), 4, "{out}");
    let mut per: std::collections::BTreeMap<String, i128> = std::collections::BTreeMap::new();
    for item in selected {
        *per.entry(text(item, "stratum").to_string()).or_default() += 1;
    }
    assert_eq!(
        per.into_iter().collect::<Vec<_>>(),
        [
            ("b01".to_string(), 2),
            ("b02".to_string(), 1),
            ("b03".to_string(), 1)
        ]
    );
    assert_eq!(
        text(&data, "parameters"),
        "total_sample_size=4;basis=book_value_bands:100.00 USD,500.00 USD;allocation=proportional;policy_epoch=none;stratum=b01:2:2;stratum=b02:1:1;stratum=b03:1:1"
    );
    assert_eq!(text(&data, "decision_card_digest").len(), 64);
    // Reproducible, and replayed by its own command at its sequence.
    assert_eq!(run(&stratified).1, out);
    let known_at = data.get("known_at").cloned().unwrap_or(Json::Null);
    let Json::Int(known_at) = known_at else {
        panic!("{out}");
    };
    assert_eq!(
        text(&data, "replay_command"),
        format!(
            "fa sample stratified --account 1200 --seed 11 --size 4 --band \"100.00 USD\" --band \"500.00 USD\" --as-known-at {known_at}"
        )
    );
    let known_at = known_at.to_string();
    let mut replay = stratified.to_vec();
    replay.extend(["--as-known-at", known_at.as_str()]);
    assert_eq!(run(&replay).1, out);
    // The population digest binds the bands: the uniform population over
    // the same items digests differently.
    let (_, uniform, _) = run(&[
        "uniform",
        "--account",
        "1200",
        "--seed",
        "11",
        "--size",
        "4",
    ]);
    assert_ne!(
        text(&doc(&uniform), "population_digest"),
        text(&data, "population_digest")
    );
    // An empty declared stratum is listed with nothing to allocate.
    let (code, out, err) = run(&[
        "stratified",
        "--account",
        "1200",
        "--seed",
        "11",
        "--size",
        "3",
        "--band",
        "100.00 USD",
        "--band",
        "500.00 USD",
        "--band",
        "600.00 USD",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    let data = doc(&out);
    let empty = &arr(&data, "strata")[2];
    assert_eq!(text(empty, "stratum"), "b03");
    assert_eq!(empty.get("population_count"), Some(&Json::Int(0)), "{out}");
    assert_eq!(empty.get("allocated"), Some(&Json::Int(0)), "{out}");
    assert_eq!(empty.get("std_dev"), Some(&Json::Null), "{out}");
    // Usage errors: no band, bands not ascending, a band in another unit, a
    // band on a uniform sample, and fewer items than non-empty strata.
    for args in [
        vec![
            "stratified",
            "--account",
            "1200",
            "--seed",
            "1",
            "--size",
            "3",
        ],
        vec![
            "stratified",
            "--account",
            "1200",
            "--seed",
            "1",
            "--size",
            "3",
            "--band",
            "500.00 USD",
            "--band",
            "100.00 USD",
        ],
        vec![
            "stratified",
            "--account",
            "1200",
            "--seed",
            "1",
            "--size",
            "3",
            "--band",
            "100.00 EUR",
        ],
        vec![
            "uniform",
            "--account",
            "1200",
            "--seed",
            "1",
            "--size",
            "3",
            "--band",
            "100.00 USD",
        ],
        vec![
            "stratified",
            "--account",
            "1200",
            "--seed",
            "1",
            "--size",
            "2",
            "--band",
            "100.00 USD",
            "--band",
            "500.00 USD",
        ],
    ] {
        let (code, out, err) = run(&args);
        assert_eq!(code, 2, "{args:?}\n{out}\n{err}");
        assert_eq!(text(&doc(&out), "class"), "usage", "{args:?}: {out}");
    }
    Ok(())
}

#[test]
fn reversals_by_target_and_idempotency_conflicts_follow_the_contract() -> std::io::Result<()> {
    let dir = tmp("reversal")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Rev Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    let intent = write(
        &dir,
        "entry.json",
        r#"{"effective_date":"2026-03-15","description":"rent","idempotency_key":"inv-1","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &intent, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let vid = field(&out, "vid").unwrap().to_string();

    // An explanation is required before a correction can enter the journal.
    // Every refusal leaves both the balances and the recorded frontier alone.
    let before = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    for (reason, expected) in [
        (None, "registered reason"),
        (Some("WrongAccout"), "did you mean `WrongAccount`"),
        (Some("0"), "not registered"),
        (Some("65535"), "not registered"),
        (Some("Other"), "requires a description"),
    ] {
        let mut args = vec!["reverse", vid.as_str(), "--json"];
        if let Some(reason) = reason {
            args.extend(["--reason", reason]);
        }
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, 3, "{args:?}\n{out}\n{err}");
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-054"), "{out}");
        assert!(out.contains(expected), "{expected}: {out}");
    }
    let missing_reason = write(
        &dir,
        "missing-reason.json",
        &format!(
            r#"{{"class":"Reversal","reverses":"{vid}","effective_date":"2026-03-16","idempotency_key":"missing-reason"}}"#
        ),
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &missing_reason, "--json"],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-054"), "{out}");
    assert!(
        out.contains("WrongAccount") && out.contains("Duplicate"),
        "{out}"
    );
    assert_eq!(
        report(&book, &["tb", "--period", "FY2026-P03", "--json"]),
        before,
        "refused reasons must not publish anything"
    );

    // Reverse by target: the CLI derives the side-swapped legs.
    let rev = write(
        &dir,
        "rev.json",
        &format!(
            r#"{{"class":"Reversal","reverses":"{vid}","reason":"DataEntryError","effective_date":"2026-03-16","description":"undo","idempotency_key":"rev-1"}}"#
        ),
    );
    let (code, out, err) = fa(Some(&book), &["post", "--intent", &rev, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("\"event\":\"posted\""), "{out}");
    let reversal_vid = field(&out, "vid").unwrap().to_string();
    let (code, shown, err) = fa(Some(&book), &["entry", "show", &reversal_vid, "--json"]);
    assert_eq!(code, 0, "{shown}\n{err}");
    let shown = doc(&shown);
    let lineage = arr(&shown, "supersedes");
    assert_eq!(lineage.len(), 1);
    assert_eq!(text(&lineage[0], "entry"), vid);
    assert_eq!(int(&lineage[0], "reason_code"), Some(1));
    assert_eq!(text(&lineage[0], "reason"), "DataEntryError");
    let (code, out, _) = fa(Some(&book), &["post", "--intent", &rev, "--json"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"event\":\"recorded\""), "{out}");
    // A second, different reversal of the same target is a conflict (exit 6).
    let rev2 = write(
        &dir,
        "rev2.json",
        &format!(
            r#"{{"class":"Reversal","reverses":"{vid}","reason":"WrongAmount","effective_date":"2026-03-17","idempotency_key":"rev-2"}}"#
        ),
    );
    let (code, out, _) = fa(Some(&book), &["post", "--intent", &rev2, "--json"]);
    assert_eq!(code, 6, "{out}");
    assert!(out.contains("\"refusal_id\":\"FA-REF-052\""), "{out}");
    // Same idempotency key, different content: conflict (exit 6), nothing invented.
    let changed = write(
        &dir,
        "changed.json",
        r#"{"effective_date":"2026-03-15","description":"rent","idempotency_key":"inv-1","legs":[{"side":"debit","account":"6000","amount":"11.00 USD"},{"side":"credit","account":"1000","amount":"11.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &changed, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 6, "{out}");
    assert!(out.contains("\"refusal_id\":\"FA-REF-032\""), "{out}");
    // A Replacement posts only paired with its Reversal in one batch
    // (FA-INV-08.replacement-paired); alone it is refused (exit 3).
    let repl = write(
        &dir,
        "repl.json",
        r#"{"class":"Replacement","effective_date":"2026-03-15","idempotency_key":"rp-1","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &repl, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("\"refusal_id\":\"FA-REF-160\"") && out.contains("paired Reversal"),
        "{out}"
    );
    // The pair nets to zero.
    let (code, out, _) = fa(Some(&book), &["tb", "--period", "FY2026-P03", "--json"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("\"balanced\":true") && out.contains("\"net\":\"0.00 USD\""),
        "{out}"
    );

    // The typed verb accepts the displayed E: handle, derives all legs,
    // preserves the target's date by default, and retains its reason across
    // a directory-book reopen and exact retry. Reversing a reversal is explicit.
    let target = format!("E:{reversal_vid}");
    let args = [
        "reverse",
        target.as_str(),
        "--reason",
        "WrongAccount",
        "--json",
    ];
    let (code, out, err) = fa(Some(&book), &args);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("reversed"));
    assert_eq!(field(&out, "target"), Some(reversal_vid.as_str()));
    assert_eq!(field(&out, "reason"), Some("WrongAccount"));
    assert_eq!(field(&out, "reason_code"), Some("2"));
    let typed_vid = field(&out, "vid").unwrap().to_string();
    let digest = field(&out, "entry_digest").unwrap().to_string();
    let (code, out, err) = fa(Some(&book), &args);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("recorded"));
    assert_eq!(field(&out, "entry_digest"), Some(digest.as_str()));
    let (code, shown, err) = fa(Some(&book), &["entry", "show", &typed_vid, "--json"]);
    assert_eq!(code, 0, "{shown}\n{err}");
    let shown = doc(&shown);
    assert_eq!(text(&shown, "effective_date"), "2026-03-16");
    let lineage = arr(&shown, "supersedes");
    assert_eq!(text(&lineage[0], "reason"), "WrongAccount");
    assert_eq!(int(&lineage[0], "reason_code"), Some(2));
    let (code, human, err) = fa(Some(&book), &["entry", "show", &typed_vid]);
    assert_eq!(code, 0, "{human}\n{err}");
    assert!(
        human.contains("WrongAccount") && human.contains(&reversal_vid),
        "{human}"
    );
    let (code, out, err) = fa(
        Some(&book),
        &["reverse", &reversal_vid, "--reason", "Duplicate", "--json"],
    );
    assert_eq!(
        code, 6,
        "a changed reason is not the same retry: {out}\n{err}"
    );
    let (code, out, err) = fa(
        Some(&book),
        &[
            "reverse",
            &typed_vid,
            "--reason",
            "Other",
            "--description",
            "Undo the correction after reviewing the source invoice",
            "--effective",
            "2026-03-20",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "reason"), Some("Other"));
    Ok(())
}

#[test]
fn raw_reversal_retries_preserve_legacy_zero_reasons_without_admitting_new_ones()
-> std::io::Result<()> {
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::types::Budget;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::BookSpec;
    use fa_journal::rows::{edge_id, leg_vid, mantissa_scalar, reversal_vid};
    use fa_model::symbols::{label, property, relation};
    use fa_model::{
        EntryClass, EntryOrigin, EntryPayload, Id128, Oid, Supersession, SupersessionKind,
    };
    use fa_money::Side;
    use fa_time::DateDay;
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;
    use fgdb_types::{CanonicalScalar, VId};

    let dir = tmp("legacy-reversal")?;
    let book = dir.join("book");
    let keys = BookKeys::for_development(0x75);
    let handle = Book::create_dir(
        &book,
        keys.clone(),
        BookSpec {
            book_id: Id128([0x75; 16]),
            name: "Legacy reversal retries".into(),
            base_unit: fa_money::UnitRegistry::embedded()
                .unwrap()
                .lookup("USD")
                .unwrap(),
            calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(0x75),
    )
    .unwrap();
    keys.save(&book.join("book.keys")).unwrap();
    drop(handle);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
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
    let mut targets = Vec::new();
    for key in ["legacy-target", "fresh-target"] {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"10.00 USD"}},{{"side":"credit","account":"1000","amount":"10.00 USD"}}]}}"#
            ),
        );
        let posted = ok(&[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &evidence,
            "--json",
        ]);
        targets.push(field(&posted, "vid").unwrap().to_string());
    }

    // Retain the canonical form emitted by the previous CLI: reason_code 0.
    // Append it once through the substrate, including its mirrors, edges and
    // the outcome claim every covered posting carries (fa-nl7); no existing
    // journal object is rewritten and the new law is not relaxed.
    let handle = Book::open_dir(&book, keys.clone(), Entropy::deterministic(0x76)).unwrap();
    let context = handle.context().clone();
    let target_vid = VId(u128::from_str_radix(&targets[0], 16).unwrap());
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let target = handle
        .read_entry(&read_cap, target_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    let mut proposal = target.proposal.clone();
    proposal.class = EntryClass::REVERSAL;
    proposal.effective_date = DateDay::parse("2026-03-16").unwrap();
    proposal.description = handle.seal_text("undo legacy entry").unwrap();
    proposal.idempotency_key = b"legacy-rev".to_vec();
    proposal.origin = EntryOrigin::Intent {
        intent_oid: Oid(fa_model::domain_digest(
            b"fa:intent:v1",
            &[
                &context.book_id.0,
                &proposal.principal_ref.0.to_le_bytes(),
                b"legacy-rev",
            ],
        )),
        intent_kind: 1,
    };
    proposal.evidence.clear();
    proposal.supersession = vec![Supersession {
        target: target.entry_ref(target_vid),
        kind: SupersessionKind::Reverses,
        reason_code: 0,
    }];
    for leg in &mut proposal.legs {
        leg.side = if leg.side == Side::Debit {
            Side::Credit
        } else {
            Side::Debit
        };
        leg.settles.clear();
    }
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    let legacy = proposal.seal(Vec::new(), None).unwrap();
    drop(handle);
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let purposes = PurposeContexts::narrow_runtime_root(&root);
    let mut db = runtime
        .block_on(Database::open(
            &purposes.commit(),
            &book.join("store"),
            DatabaseKeys::new(
                [0x75; 32],
                DatabaseSecurityNamespaceId([0x76; 32]),
                [0x77; 32],
            ),
        ))
        .unwrap();
    let vid = reversal_vid(target_vid);
    let mut has_leg = WriteBatch::new(relation::HAS_LEG);
    let mut posts_to = WriteBatch::new(relation::POSTS_TO);
    has_leg.create_vertex(
        vid,
        vec![label::ENTRY],
        fa_model::entry_mirrors(&legacy).unwrap(),
    );
    assert!(
        fa_journal::outcome::stage_entry(&mut has_leg, &legacy, vid)
            .unwrap()
            .is_some(),
        "a Reversal is a covered class"
    );
    for (i, leg) in legacy.proposal.legs.iter().enumerate() {
        let ordinal = u16::try_from(i).unwrap();
        let lvid = leg_vid(vid, ordinal);
        let mut mirrors =
            fa_model::leg_mirrors(leg, ordinal, legacy.proposal.effective_date, &context.units)
                .unwrap();
        mirrors.push((property::APPLIED, mantissa_scalar("applied", 0).unwrap()));
        has_leg.create_vertex(lvid, vec![label::LEG], mirrors);
        has_leg.add_edge(
            edge_id(relation::HAS_LEG, vid, lvid),
            vid,
            lvid,
            vec![(property::ORDINAL, CanonicalScalar::Int(i64::from(ordinal)))],
        );
        posts_to.add_edge(
            edge_id(relation::POSTS_TO, lvid, leg.account_ref),
            lvid,
            leg.account_ref,
            vec![],
        );
    }
    let mut in_period = WriteBatch::new(relation::IN_PERIOD);
    let period = fa_model::period_vid(&context.calendar.id, "FY2026-P03");
    in_period.add_edge(
        edge_id(relation::IN_PERIOD, vid, period),
        vid,
        period,
        vec![],
    );
    let mut supersedes = WriteBatch::new(relation::SUPERSEDES);
    supersedes.add_edge(
        edge_id(relation::SUPERSEDES, vid, target_vid),
        vid,
        target_vid,
        vec![],
    );
    let txn_cx = purposes.txn();
    let mut transaction = db.begin(&txn_cx).unwrap();
    transaction
        .write_ordered(&mut db, vec![has_leg, posts_to, in_period, supersedes])
        .unwrap();
    let recorded_at = runtime
        .block_on(transaction.commit(&mut db, &purposes.commit()))
        .unwrap();
    drop(db);

    let raw = |name: &str, target: &str, key: &str, description: &str, reason: Option<&str>| {
        let reason = reason
            .map(|r| format!(",\"reason\":{r}"))
            .unwrap_or_default();
        write(
            &dir,
            name,
            &format!(
                r#"{{"class":"Reversal","reverses":"{target}","effective_date":"2026-03-16","description":"{description}","idempotency_key":"{key}"{reason}}}"#
            ),
        )
    };
    let before = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    let expected_vid = format!("{:032x}", vid.0);
    let expected_digest: String = legacy
        .entry_digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for (i, reason) in [None, Some("\"0\""), Some("0")].into_iter().enumerate() {
        let retry = raw(
            &format!("retry-{i}.json"),
            &targets[0],
            "legacy-rev",
            "undo legacy entry",
            reason,
        );
        let outcome = ok(&["post", "--intent", &retry, "--json"]);
        assert_eq!(field(&outcome, "event"), Some("recorded"));
        assert_eq!(field(&outcome, "vid"), Some(expected_vid.as_str()));
        assert_eq!(
            field(&outcome, "entry_digest"),
            Some(expected_digest.as_str())
        );
        assert_eq!(
            int(&doc(&outcome), "recorded_at"),
            Some(i128::from(recorded_at.0))
        );

        let fresh = raw(
            &format!("fresh-{i}.json"),
            &targets[1],
            "fresh-rev",
            "undo legacy entry",
            reason,
        );
        let (code, out, _) = fa(Some(&book), &["post", "--intent", &fresh, "--json"]);
        assert_eq!(code, 3, "{out}");
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-054"), "{out}");
    }
    for (i, reason) in ["null", "\"WrongAcount\"", "\"65535\""]
        .into_iter()
        .enumerate()
    {
        let invalid = raw(
            &format!("invalid-{i}.json"),
            &targets[0],
            "legacy-rev",
            "undo legacy entry",
            Some(reason),
        );
        let (code, out, _) = fa(Some(&book), &["post", "--intent", &invalid, "--json"]);
        assert_eq!(code, 3, "{out}");
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-054"), "{out}");
    }
    for (key, description) in [
        ("legacy-rev", "changed explanation"),
        ("changed-key", "undo legacy entry"),
    ] {
        let changed = raw(
            &format!("{key}-changed.json"),
            &targets[0],
            key,
            description,
            None,
        );
        let (code, out, _) = fa(Some(&book), &["post", "--intent", &changed, "--json"]);
        assert_eq!(code, 6, "{out}");
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-052"), "{out}");
    }
    let retry = raw(
        "other-principal.json",
        &targets[0],
        "legacy-rev",
        "undo legacy entry",
        None,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &retry, "--as", "other", "--json"],
    );
    assert_eq!(code, 6, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-052"), "{out}");
    for reason in [None, Some("0")] {
        let mut args = vec!["reverse", targets[0].as_str(), "--json"];
        if let Some(reason) = reason {
            args.extend(["--reason", reason]);
        }
        let (code, out, _) = fa(Some(&book), &args);
        assert_eq!(code, 3, "{out}");
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-054"), "{out}");
    }
    let shown = doc(&ok(&["entry", "show", &expected_vid, "--json"]));
    assert_eq!(int(&arr(&shown, "supersedes")[0], "reason_code"), Some(0));
    assert_eq!(
        arr(&shown, "supersedes")[0].get("reason"),
        Some(&Json::Null)
    );
    assert_eq!(
        report(&book, &["tb", "--period", "FY2026-P03", "--json"]),
        before
    );
    let reopened = Book::open_dir(&book, keys, Entropy::deterministic(0x77)).unwrap();
    assert_eq!(
        book_head(&reopened),
        recorded_at,
        "every retry/refusal is read-only"
    );
    assert_eq!(
        reopened
            .read_entry(&read_cap, vid)
            .unwrap()
            .unwrap()
            .unwrap()
            .0,
        legacy
    );
    Ok(())
}

#[test]
fn book_time_zone_rejects_unsupported_or_inapplicable_options_before_creation()
-> std::io::Result<()> {
    let dir = tmp("book-time-zone")?;
    for (index, args) in [
        vec![
            "book",
            "create",
            "--name",
            "Zone Co",
            "--time-zone",
            "America/New_York",
            "--json",
        ],
        vec![
            "book",
            "create",
            "--name",
            "Zone Co",
            "--time-zone",
            "utc",
            "--json",
        ],
        vec![
            "book",
            "create",
            "--name",
            "Zone Co",
            "--time-zone",
            "UTC",
            "--time-zone",
            "UTC",
            "--json",
        ],
        vec!["book", "info", "--time-zone", "UTC", "--json"],
    ]
    .iter()
    .enumerate()
    {
        let book = dir.join(format!("refused-{index}"));
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 2, "args={args:?}\n{out}\n{err}");
        assert!(
            !book.exists(),
            "invalid book policy must not create a directory or keys"
        );
    }
    for (index, zone) in ["UTC+24:00", "UTC+01:60", "UTC-00:00", "UTC+5:30"]
        .into_iter()
        .enumerate()
    {
        let book = dir.join(format!("invalid-offset-{index}"));
        let args = [
            "book",
            "create",
            "--name",
            "Zone Co",
            "--time-zone",
            zone,
            "--json",
        ];
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, 2, "zone={zone}\n{out}\n{err}");
        assert!(!book.exists(), "invalid offset created the book: {zone}");
    }
    Ok(())
}

#[test]
fn book_time_zone_persists_fixed_offsets_across_reopen() -> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::TimeZonePolicy;

    let dir = tmp("book-fixed-offset")?;
    for (index, (zone, minutes)) in [("UTC-05:00", -300), ("UTC+05:30", 330), ("UTC+00:00", 0)]
        .into_iter()
        .enumerate()
    {
        let book = dir.join(format!("offset-{index}"));
        let args = [
            "book",
            "create",
            "--name",
            "Zone Co",
            "--time-zone",
            zone,
            "--json",
        ];
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, 0, "zone={zone}\n{out}\n{err}");
        assert!(out.contains("book_created"), "{out}");
        let keys = BookKeys::load(&book.join("book.keys")).unwrap();
        let reopened = Book::open_dir(&book, keys, Entropy::production()).unwrap();
        assert_eq!(
            reopened
                .spec(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
                .unwrap()
                .unwrap()
                .time_zone_policy,
            TimeZonePolicy::fixed_offset_minutes(minutes),
            "{zone}"
        );
    }
    Ok(())
}

/// Only genesis declares a time zone. A book made without one says at once
/// what it will refuse, and the refusal months later gives a way that works
/// in that book.
#[test]
fn a_book_without_a_time_zone_says_at_once_what_it_will_refuse() -> std::io::Result<()> {
    let dir = tmp("book-no-time-zone")?;
    let made = |book: &std::path::Path, zone: &[&str]| {
        let mut args = vec!["book", "create", "--name", "Zone Co", "--json"];
        args.extend(zone);
        let (code, out, err) = fa(Some(book), &args);
        assert_eq!(code, 0, "{out}\n{err}");
        arr(&robot_line(&out), "warnings")
            .iter()
            .filter_map(|said| said.as_str().map(str::to_string))
            .collect::<Vec<String>>()
    };
    let silent = made(&dir.join("zoned"), &["--time-zone", "UTC"]);
    assert!(silent.is_empty(), "{silent:?}");
    let book = dir.join("zoneless");
    let warned = made(&book, &[]);
    assert_eq!(warned.len(), 1, "{warned:?}");
    for named in ["--time-zone UTC", "--reverse-on", "recurring", "budget"] {
        assert!(warned[0].contains(named), "{named} in {warned:?}");
    }

    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        doc(&out)
    };
    ok(&["chart", "import", "--template", "us-gaap-smb", "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    for month in ["FY2026-P01", "FY2026-P02"] {
        ok(&["period", "open", month, "--json"]);
    }
    let evidence = source_doc(&dir, &book);
    let mut accrual = vec![
        "accrue",
        "--date",
        "2026-01-31",
        "--debit",
        "6200",
        "--credit",
        "2200",
        "--amount",
        "85.00 USD",
        "--evidence",
        &evidence,
        "--json",
    ];
    let mut timed = accrual.clone();
    timed.extend(["--reverse-on", "2026-02-01"]);
    let (code, out, err) = fa(Some(&book), &timed);
    let refused = doc(&out);
    assert_eq!(
        (code, text(&refused, "refusal_id")),
        (3, "FA-REF-102"),
        "{out}\n{err}"
    );
    let fix = text(&refused, "fix");
    assert!(
        fix.contains("fa reverse <vid> --reason EstimateChange --effective <YYYY-MM-DD>"),
        "{fix}"
    );

    // The way it names, taken.
    accrual.extend(["--description", "Power used in January"]);
    let accrued = ok(&accrual);
    let taken_back = ok(&[
        "reverse",
        text(&accrued, "vid"),
        "--reason",
        "EstimateChange",
        "--effective",
        "2026-02-01",
        "--json",
    ]);
    assert_eq!(text(&taken_back, "period"), "FY2026-P02");

    // A recurring entry waits for a day as well.
    let rent = write(
        &dir,
        "rent.json",
        &format!(
            r#"{{"effective_date":"2026-01-31","description":"Monthly rent","idempotency_key":"rent","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"6000","amount":"50.00 USD"}},{{"side":"credit","account":"1010","amount":"50.00 USD"}}]}}"#
        ),
    );
    let (code, out, err) = fa(
        Some(&book),
        &[
            "schedule",
            "recurring",
            "create",
            "rent",
            "--template",
            &rent,
            "--every-months",
            "1",
            "--month-end",
            "ClampToMonthEnd",
            "--dry-run",
            "--json",
        ],
    );
    let refused = doc(&out);
    assert_eq!(
        (code, text(&refused, "refusal_id")),
        (2, "FA-REF-100"),
        "{out}\n{err}"
    );
    assert!(
        text(&refused, "message").contains("without a time zone"),
        "{out}"
    );
    assert!(
        text(&refused, "fix").contains("fa post --intent <entry.json>"),
        "{out}"
    );

    // A daily limit is refused at its issue, not at its holder's first entry.
    let token = dir.join("daily.token");
    let token_path = token.to_str().expect("UTF-8 path");
    let issue = vec![
        "capability",
        "issue",
        "--holder",
        "clerk",
        "--profile",
        "human",
        "--op",
        "post",
        "--ceiling",
        "1000.00 USD",
        "--out",
        token_path,
        "--grant",
        "issue_capability",
        "--grant",
        "post",
        "--json",
    ];
    let mut daily = issue.clone();
    daily.extend(["--daily-total", "1000.00 USD"]);
    let (code, out, err) = fa(Some(&book), &daily);
    assert_eq!(code, 2, "{out}\n{err}");
    let refused = doc(&out);
    assert!(
        text(&refused, "message").contains("a book with a time zone"),
        "{out}"
    );
    assert!(
        text(&refused, "fix").contains("without --daily-total"),
        "{out}"
    );
    assert!(!token.exists(), "a refused issue wrote a token");
    ok(&issue);
    assert!(token.exists());
    Ok(())
}

#[test]
fn timed_cli_intents_preserve_their_requests_and_execute_under_recorded_ticks()
-> std::io::Result<()> {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::{Capability, ReversalStatus};
    use fa_model::{Disposition, EntryClass};
    use fa_money::Side;
    use fa_policy::{Op, Profile};
    use fa_time::DateDay;
    use fgdb_types::VId;

    // Declared observations, independent of process wall time: March 15
    // noon and April 1 midnight UTC. Only the host fixture records ticks.
    const ANCHOR_NS: u64 = 1_773_576_000_000_000_000;
    const APRIL_NS: u64 = 1_775_001_600_000_000_000;
    let dir = tmp("timed-intents")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "{err}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Timed Co",
        "--time-zone",
        "UTC",
        "--json",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    ok(&["period", "open", "FY2026-P04", "--json"]);
    let evidence = source_doc(&dir, &book);
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let open = || Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
    let head = || book_head(&open());
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let witness = Capability::embedded(VId(7), &["witness"]).unwrap();
    let tick = |ns| {
        let mut handle = open();
        runtime
            .block_on(handle.record_tick(&root, ns, true, &witness))
            .unwrap()
            .unwrap()
    };
    let system = fa_journal::rows::system_principal(open().context().book_id);
    let sweeper = Capability::new(system, Profile::System, &[Op::Post], system).unwrap();
    let anchor = tick(ANCHOR_NS);
    let intent = |key: &str, class: &str, extra: &str| {
        write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"class":"{class}","effective_date":"2026-03-15","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"1.00 USD"}},{{"side":"credit","account":"1000","amount":"1.00 USD"}}]{extra}}}"#
            ),
        )
    };
    // Typos, inapplicable fields, duplicate sources, and wrong types never
    // become permanent or unscheduled entries. Valid but inadmissible data
    // still reaches the kernel's registered refusal unchanged.
    /// `(class, extra intent fields, extra argv, exit, refusal id)`.
    type BadIntent = (
        &'static str,
        &'static str,
        &'static [&'static str],
        i32,
        Option<&'static str>,
    );
    let bad_intents: &[BadIntent] = &[
        ("Pending", r#","timeout_ns":-1"#, &[], 2, None),
        (
            "Pending",
            r#","timeout_ns":18446744073709551616"#,
            &[],
            2,
            None,
        ),
        ("Pending", r#","timeout_ns":"5""#, &[], 2, None),
        ("Pending", r#","timeout_ns":null"#, &[], 2, None),
        ("Pending", r#","timeout_ns":1.5"#, &[], 2, None),
        ("Pending", r#","timeout":5"#, &[], 2, None),
        ("Pending", r#","timeout_nss":5"#, &[], 2, None),
        ("Pending", r#","expires_at":"2026-04-01""#, &[], 2, None),
        ("Original", r#","timeout_ns":5"#, &[], 2, None),
        ("Resolution", r#","timeout_ns":5"#, &[], 2, None),
        ("Pending", r#","reverse_on":"2026-04-01""#, &[], 2, None),
        ("Original", r#","reverse_on":"2026-04-01""#, &[], 2, None),
        ("Adjusting", r#","reverse_on":5"#, &[], 2, None),
        ("Adjusting", r#","reverse_on":null"#, &[], 2, None),
        ("Adjusting", r#","reverse_on":"2026-02-30""#, &[], 2, None),
        (
            "Adjusting",
            r#","auto_reverse_on":"2026-04-01""#,
            &[],
            2,
            None,
        ),
        ("Pending", "", &["--timeout-ns", "-1"], 2, None),
        ("Pending", "", &["--timeout-ns", "+5"], 2, None),
        (
            "Pending",
            "",
            &["--timeout-ns", "18446744073709551616"],
            2,
            None,
        ),
        ("Original", "", &["--timeout-ns", "5"], 2, None),
        ("Original", "", &["--reverse-on", "2026-04-01"], 2, None),
        ("Adjusting", "", &["--reverse-on", "2026-04-31"], 2, None),
        (
            "Pending",
            "",
            &["--timeout-ns", "5", "--timeout-ns", "5"],
            2,
            None,
        ),
        (
            "Pending",
            r#","timeout_ns":5"#,
            &["--timeout-ns", "5"],
            2,
            None,
        ),
        (
            "Adjusting",
            r#","reverse_on":"2026-04-01""#,
            &["--reverse-on", "2026-04-01"],
            2,
            None,
        ),
        (
            "Adjusting",
            "",
            &["--reverse-on", "2026-04-01", "--reverse-on", "2026-04-01"],
            2,
            None,
        ),
        (
            "Pending",
            r#","timeout_ns":18446744073709551615"#,
            &[],
            3,
            Some("FA-REF-096"),
        ),
        (
            "Adjusting",
            r#","reverse_on":"2026-03-15""#,
            &[],
            2,
            Some("FA-REF-100"),
        ),
    ];
    let before_invalid = head();
    for (index, (class, extra, flags, expected_exit, refusal)) in bad_intents.iter().enumerate() {
        let path = intent(&format!("invalid-{index}"), class, extra);
        let mut args = vec!["post", "--intent", &path, "--evidence", &evidence, "--json"];
        args.extend_from_slice(flags);
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, *expected_exit, "case {index}: {args:?}\n{out}\n{err}");
        if let Some(refusal) = refusal {
            assert_eq!(field(&out, "refusal_id"), Some(*refusal), "{out}");
        }
        assert_eq!(head(), before_invalid, "case {index} must publish nothing");
    }
    let vid = |out: &str| VId(u128::from_str_radix(text(&doc(out), "vid"), 16).unwrap());
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let mut holds = Vec::new();
    for (key, verb, extra, flag, timeout) in [
        ("hold-json", "reserve", r#","timeout_ns":5"#, None, 5),
        ("hold-flag", "reserve", "", Some("7"), 7),
        ("post-hold", "post", "", Some("9"), 9),
    ] {
        let path = intent(key, "Pending", extra);
        // These deadlines count from the recorded ANCHOR_NS tick, not from
        // this host's clock (fa-o9b7).
        let mut args = vec![
            verb,
            "--intent",
            &path,
            "--evidence",
            &evidence,
            "--no-tick",
            "--json",
        ];
        if let Some(value) = flag {
            args.extend(["--timeout-ns", value]);
        }
        let before = head();
        let mut plan_args = args.clone();
        plan_args.push("--dry-run");
        assert_eq!(field(&ok(&plan_args), "event"), Some("plan"));
        assert_eq!(head(), before, "planning must not acquire a reservation");
        let out = ok(&args);
        let (entry, seq) = open()
            .read_entry(&read_cap, vid(&out))
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(seq > anchor.recorded_at);
        assert_eq!(entry.proposal.class, EntryClass::PENDING);
        assert_eq!(
            entry.proposal.pending.as_ref().unwrap().timeout_ns,
            Some(timeout)
        );
        holds.push(entry.entry_ref(vid(&out)));
        let before = head();
        assert_eq!(field(&ok(&args), "event"), Some("recorded"));
        assert_eq!(head(), before, "an exact timed retry cannot reserve twice");
    }
    let reverse_day = DateDay::parse("2026-04-01").unwrap();
    let mut adjustments = Vec::new();
    for (key, extra, flag) in [
        ("adjust-json", r#","reverse_on":"2026-04-01""#, None),
        ("adjust-flag", "", Some("2026-04-01")),
    ] {
        let path = intent(key, "Adjusting", extra);
        let mut args = vec!["post", "--intent", &path, "--evidence", &evidence, "--json"];
        if let Some(value) = flag {
            args.extend(["--reverse-on", value]);
        }
        let out = ok(&args);
        let (entry, _) = open()
            .read_entry(&read_cap, vid(&out))
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            fa_journal::schedule::auto_reverse(&entry.proposal).unwrap(),
            Some((reverse_day, fa_journal::schedule::RULE_EXACT_NEGATION))
        );
        adjustments.push(entry.entry_ref(vid(&out)));
    }
    assert!(open().due_holds(&read_cap).unwrap().unwrap().is_empty());
    assert!(open().due_reversals(&read_cap).unwrap().unwrap().is_empty());

    // Being due does not itself release the money. Until the sweep commits,
    // the pending columns retain all three reservations.
    let reached = tick(ANCHOR_NS + 10);
    let due = open().due_holds(&read_cap).unwrap().unwrap();
    assert_eq!(due.iter().map(|h| h.hold).collect::<Vec<_>>(), holds);
    assert_eq!(
        due.iter().map(|h| h.deadline_ns).collect::<Vec<_>>(),
        vec![ANCHOR_NS + 5, ANCHOR_NS + 7, ANCHOR_NS + 9]
    );
    let tb = doc(&report(&book, &["tb", "--period", "FY2026-P03", "--json"]));
    let cash = arr(&tb, "rows")
        .iter()
        .find(|row| text(row, "code") == "1000")
        .unwrap();
    assert_eq!(text(cash, "credits_pending"), "3.00 USD");
    let resolution = write(
        &dir,
        "too-late.json",
        &format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"too-late","resolves":"{:032x}","disposition":"posts","legs":[{{"side":"debit","account":"6000","amount":"1.00 USD"}},{{"side":"credit","account":"1000","amount":"1.00 USD"}}]}}"#,
            holds[0].vid.0
        ),
    );
    let before = head();
    let (code, out, _) = fa(Some(&book), &["resolve", "--intent", &resolution, "--json"]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-097"), "{out}");
    assert_eq!(
        head(),
        before,
        "a due hold cannot be posted by a manual resolution"
    );
    {
        let mut handle = open();
        for (expected, remaining) in [(&holds[..2], 1), (&holds[2..], 0)] {
            let batch = runtime
                .block_on(handle.sweep_expiry(&root, &sweeper, 2))
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(batch.tick, reached.tick);
            assert_eq!(batch.remaining_due, remaining);
            assert_eq!(
                batch
                    .expired
                    .iter()
                    .map(|(hold, _)| *hold)
                    .collect::<Vec<_>>(),
                expected
            );
            for (_, expiry) in batch.expired {
                let (entry, _) = handle
                    .read_entry(&read_cap, expiry.vid)
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    entry.proposal.pending.as_ref().unwrap().disposition,
                    Some(Disposition::Expires {
                        at_tick: ANCHOR_NS + 10
                    })
                );
            }
        }
        assert!(handle.due_holds(&read_cap).unwrap().unwrap().is_empty());
        let before = book_head(&handle);
        assert!(
            runtime
                .block_on(handle.sweep_expiry(&root, &sweeper, 2))
                .unwrap()
                .unwrap()
                .is_none()
        );
        assert_eq!(book_head(&handle), before);
    }
    assert_cash_credits(
        &report(&book, &["tb", "--period", "FY2026-P03", "--json"]),
        "2.00 USD",
    );

    // The civil-date policy declared through book create enables real
    // schedule execution. Only this System host fixture invokes the sweeps.
    let april = tick(APRIL_NS);
    let mut handle = open();
    let due = handle.due_reversals(&read_cap).unwrap().unwrap();
    assert_eq!(
        due.iter().map(|r| r.schedule.target).collect::<Vec<_>>(),
        adjustments
    );
    assert!(due.iter().all(|r| r.status == ReversalStatus::Due));
    let batch = runtime
        .block_on(handle.sweep_reversals(&root, &sweeper, 2))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(batch.tick, april.tick);
    assert!(batch.blocked.is_empty());
    assert_eq!(batch.minted.len(), 2);
    for (target, reversal) in batch.minted {
        let (original, _) = handle
            .read_entry(&read_cap, target.vid)
            .unwrap()
            .unwrap()
            .unwrap();
        let (reversed, _) = handle
            .read_entry(&read_cap, reversal.vid)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(reversed.proposal.class, EntryClass::REVERSAL);
        assert_eq!(reversed.proposal.effective_date, reverse_day);
        for (source, actual) in original.proposal.legs.iter().zip(&reversed.proposal.legs) {
            let mut expected = source.clone();
            expected.side = if source.side == Side::Debit {
                Side::Credit
            } else {
                Side::Debit
            };
            assert_eq!(
                *actual, expected,
                "the schedule retains the exact requested effects"
            );
        }
    }
    assert!(handle.due_reversals(&read_cap).unwrap().unwrap().is_empty());
    let before = book_head(&handle);
    assert!(
        runtime
            .block_on(handle.sweep_reversals(&root, &sweeper, 2))
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book_head(&handle),
        before,
        "a schedule executes at most once"
    );
    Ok(())
}

/// fa-gpd4 (plan §5.4, §7.6, FA-CFG-02): `fa sweep now` (and `fa schedule
/// sweep`) drains due timed holds and due scheduled reversals in bounded
/// batches under the book's intrinsic System principal, reports the source
/// frontier folded by the paged index, and keeps `fa verify schedules` green.
/// Non-System callers are refused with FA-REF-011.
#[test]
fn sweep_now_expires_due_holds() -> std::io::Result<()> {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::Capability;
    use fgdb_types::VId;

    const ANCHOR_NS: u64 = 1_773_576_000_000_000_000;
    const APRIL_NS: u64 = 1_775_001_600_000_000_000;
    let dir = tmp("sweep-now")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "{err}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Sweep Now Co",
        "--time-zone",
        "UTC",
        "--json",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    ok(&["period", "open", "FY2026-P04", "--json"]);
    let evidence = source_doc(&dir, &book);
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let open = || Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
    let reader = Capability::embedded(VId(7), &["read"]).unwrap();
    let index_source = || {
        let index = open().verify_sweep_index(&reader).unwrap().unwrap();
        assert!(index.is_green(), "{index:?}");
        index.through
    };
    let without_tick = book_head(&open());
    let unswept = doc(&ok(&["sweep", "now", "--no-tick", "--json"]));
    assert_eq!(int(&unswept, "index_through"), Some(0));
    assert_eq!(index_source(), None);
    assert_eq!(book_head(&open()), without_tick);

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let witness = Capability::embedded(VId(7), &["witness"]).unwrap();
    let tick = |ns| {
        let mut handle = open();
        runtime
            .block_on(handle.record_tick(&root, ns, true, &witness))
            .unwrap()
            .unwrap()
    };
    tick(ANCHOR_NS);
    for (key, timeout) in [("hold-a", "5"), ("hold-b", "7")] {
        let path = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"class":"Pending","effective_date":"2026-03-15","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"1.00 USD"}},{{"side":"credit","account":"1000","amount":"1.00 USD"}}]}}"#
            ),
        );
        ok(&[
            "reserve",
            "--intent",
            &path,
            "--evidence",
            &evidence,
            "--timeout-ns",
            timeout,
            // Counted from the recorded ANCHOR_NS tick (fa-o9b7).
            "--no-tick",
            "--json",
        ]);
    }
    let adj_path = write(
        &dir,
        "adjust.json",
        r#"{"class":"Adjusting","effective_date":"2026-03-15","idempotency_key":"adjust-1","reverse_on":"2026-04-01","legs":[{"side":"debit","account":"6000","amount":"2.00 USD"},{"side":"credit","account":"1000","amount":"2.00 USD"}]}"#,
    );
    ok(&[
        "post",
        "--intent",
        &adj_path,
        "--evidence",
        &evidence,
        "--json",
    ]);

    tick(ANCHOR_NS + 10);
    let triage_before = doc(&ok(&["triage", "--json"]));
    assert_eq!(int(&triage_before, "due_holds"), Some(2));
    assert_eq!(int(&triage_before, "due_reversals"), Some(0));

    // Planted negative: a non-System principal is refused with FA-REF-011
    // (exit 7) and expires nothing.
    let head_before = book_head(&open());
    let (code, refused, _) = fa(Some(&book), &["sweep", "now", "--as", "alice", "--json"]);
    assert_eq!(code, 7, "{refused}");
    assert_eq!(
        field(&refused, "refusal_id"),
        Some("FA-REF-011"),
        "{refused}"
    );
    assert_eq!(book_head(&open()), head_before);

    // The index publication follows the source frontier it folded.
    let swept = doc(&ok(&["sweep", "now", "--no-tick", "--json"]));
    assert_eq!(int(&swept, "expired"), Some(2));
    assert_eq!(int(&swept, "expiry_batches"), Some(1));
    assert_eq!(int(&swept, "reversals_minted"), Some(0));
    assert_eq!(int(&swept, "due_holds_remaining"), Some(0));
    let indexed = index_source().unwrap();
    let published = book_head(&open());
    assert!(indexed < published);
    assert_eq!(int(&swept, "index_through"), Some(i128::from(indexed.0)));
    let idle = doc(&ok(&["sweep", "now", "--no-tick", "--json"]));
    assert_eq!(int(&idle, "expiry_batches"), Some(0));
    assert_eq!(int(&idle, "index_through"), Some(i128::from(indexed.0)));
    assert_eq!(book_head(&open()), published);
    assert_eq!(index_source(), Some(indexed));
    let triage_after = doc(&ok(&["triage", "--json"]));
    assert_eq!(int(&triage_after, "due_holds"), Some(0));
    let verified = doc(&ok(&["verify", "schedules", "--json"]));
    assert!(arr(&verified, "drift").is_empty(), "{verified:?}");

    // Advance time to April 1 UTC and sweep the due scheduled reversal via
    // `fa schedule sweep`.
    tick(APRIL_NS);
    let swept_rev = doc(&ok(&["schedule", "sweep", "--no-tick", "--json"]));
    assert_eq!(int(&swept_rev, "expired"), Some(0));
    assert_eq!(int(&swept_rev, "reversals_minted"), Some(1));
    assert_eq!(int(&swept_rev, "reversal_batches"), Some(1));
    assert_eq!(int(&swept_rev, "due_reversals_remaining"), Some(0));
    let indexed = index_source().unwrap();
    assert!(indexed < book_head(&open()));
    assert_eq!(
        int(&swept_rev, "index_through"),
        Some(i128::from(indexed.0))
    );
    let verified_after = doc(&ok(&["verify", "schedules", "--json"]));
    assert_eq!(int(&verified_after, "executed"), Some(1));
    assert!(
        arr(&verified_after, "drift").is_empty(),
        "{verified_after:?}"
    );
    Ok(())
}

/// fa-7uhr (plan §7.6): `fa period open --dry-run` lists the scheduled
/// reversals the open would mint, exactly those the open then mints, dated
/// by the latest tick. Planted: while the latest tick is uncorroborated an
/// open mints nothing, and the dry run lists nothing and names no tick.
#[test]
fn period_open_dry_run_lists_the_scheduled_reversals_the_open_mints() -> std::io::Result<()> {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::Capability;
    use fgdb_types::VId;

    // March 15 noon and April 1 midnight UTC, declared observations.
    const ANCHOR_NS: u64 = 1_773_576_000_000_000_000;
    const APRIL_NS: u64 = 1_775_001_600_000_000_000;
    let dir = tmp("open-mints")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Open Co",
        "--time-zone",
        "UTC",
        "--json",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let open = || Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let witness = Capability::embedded(VId(7), &["witness"]).unwrap();
    let tick = |ns, corroborated| {
        let mut handle = open();
        runtime
            .block_on(handle.record_tick(&root, ns, corroborated, &witness))
            .unwrap()
            .unwrap()
    };
    tick(ANCHOR_NS, true);
    let accrual = write(
        &dir,
        "accrual.json",
        r#"{"class":"Adjusting","effective_date":"2026-03-15","idempotency_key":"march-accrual","reverse_on":"2026-04-01","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let posted = ok(&[
        "post",
        "--intent",
        &accrual,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let target = field(&posted, "vid").unwrap().to_string();
    let dry_run = |code: &str| doc(&ok(&["period", "open", code, "--dry-run", "--json"]));

    // Planted: April has been reached, but the latest tick is not
    // corroborated, so an open mints nothing and the dry run says so.
    tick(APRIL_NS, false);
    let before_preview = book_head(&open());
    let planned = dry_run("FY2026-P04");
    assert_eq!(book_head(&open()), before_preview);
    assert_eq!(text(&planned, "scope"), "period-opening-effects");
    assert!(
        arr(&planned, "scheduled_reversals").is_empty(),
        "{planned:?}"
    );
    assert_eq!(planned.get("reversal_tick"), Some(&Json::Null));
    assert!(arr(&planned, "blocked_reversals").is_empty());
    let empty_plan = write(&dir, "uncorroborated.plan", text(&planned, "bytes"));

    // Corroborated: the dry run lists the schedule, dated by that tick.
    let dated = tick(APRIL_NS + 1, true);
    let after_tick = book_head(&open());
    let (code, out, err) = fa(
        Some(&book),
        &[
            "period",
            "open",
            "FY2026-P04",
            "--plan",
            &empty_plan,
            "--json",
        ],
    );
    assert_eq!(
        code, 6,
        "a newly executable reversal invalidates the reviewed empty plan: {out}\n{err}"
    );
    assert!(out.contains("FA-REF-034"), "{out}\n{err}");
    assert_eq!(book_head(&open()), after_tick);
    let planned = dry_run("FY2026-P04");
    assert_eq!(book_head(&open()), after_tick);
    let scheduled = arr(&planned, "scheduled_reversals");
    assert_eq!(scheduled.len(), 1, "{planned:?}");
    assert_eq!(text(&scheduled[0], "target"), target);
    assert_eq!(text(&scheduled[0], "reverse_on"), "2026-04-01");
    assert_eq!(text(&scheduled[0], "target_digest").len(), 64);
    assert_eq!(text(&scheduled[0], "reversal_digest").len(), 64);
    assert!(arr(&planned, "blocked_reversals").is_empty());
    let reviewed = write(&dir, "reviewed-opening.plan", text(&planned, "bytes"));
    assert_eq!(
        text(&planned, "reversal_tick"),
        format!("{:032x}", dated.tick.entry.0)
    );
    // Other transitions list none.
    let soft = doc(&ok(&[
        "period",
        "soft-close",
        "FY2026-P03",
        "--dry-run",
        "--json",
    ]));
    assert!(arr(&soft, "scheduled_reversals").is_empty());

    // The open mints exactly the listed reversal.
    let target_vid = VId(u128::from_str_radix(&target, 16).unwrap());
    let reversal = fa_journal::rows::reversal_vid(target_vid);
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    assert!(
        open()
            .read_entry(&read_cap, reversal)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        text(&scheduled[0], "reversal"),
        format!("{:032x}", reversal.0)
    );
    let opened = doc(&ok(&[
        "period",
        "open",
        "FY2026-P04",
        "--plan",
        &reviewed,
        "--json",
    ]));
    let (minted, _) = open()
        .read_entry(&read_cap, reversal)
        .unwrap()
        .unwrap()
        .expect("minted at the open");
    assert_eq!(minted.proposal.effective_date.render(), "2026-04-01");
    assert_eq!(
        minted
            .entry_digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        text(&scheduled[0], "reversal_digest"),
    );
    assert!(open().due_reversals(&read_cap).unwrap().unwrap().is_empty());
    // A new clock observation after publication cannot rewrite the exact
    // retained opening outcome or cause the same reversal to post twice.
    tick(APRIL_NS + 2, true);
    let retry_head = book_head(&open());
    let retried = doc(&ok(&[
        "period",
        "open",
        "FY2026-P04",
        "--plan",
        &reviewed,
        "--json",
    ]));
    assert_eq!(text(&retried, "vid"), text(&opened, "control_entry"));
    assert_eq!(int(&retried, "recorded_at"), int(&opened, "recorded_at"));
    assert_eq!(book_head(&open()), retry_head);
    Ok(())
}

#[test]
fn two_phase_reserve_and_resolve_follow_the_contract() -> std::io::Result<()> {
    let dir = tmp("two-phase")?;
    let book = dir.join("book");
    let (code, out, err) = fa(
        Some(&book),
        &["book", "create", "--name", "Hold Co", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    let (code, out, err) = fa(Some(&book), &["chart", "import", &chart, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, _, _) = fa(
        Some(&book),
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    assert_eq!(code, 0);
    let (code, _, _) = fa(Some(&book), &["period", "open", "FY2026-P03", "--json"]);
    assert_eq!(code, 0);
    let ev = source_doc(&dir, &book);
    let scheduled = write(
        &dir,
        "without-zone.json",
        r#"{"class":"Adjusting","effective_date":"2026-03-10","reverse_on":"2026-04-01","idempotency_key":"without-zone","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &scheduled, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-102"), "{out}");
    let row = |out: &str, code: &str| -> String {
        let found = out
            .split('{')
            .find(|r| field(r, "code") == Some(code))
            .map(str::to_string);
        assert!(found.is_some(), "row {code} in {out}");
        found.unwrap_or_default()
    };

    // Reserve 80.00: the hold is a Pending; the trial balance shows it in the
    // pending columns and nothing posted.
    let hold = write(
        &dir,
        "hold.json",
        r#"{"effective_date":"2026-03-10","description":"PO 77 hold","idempotency_key":"hold-77","legs":[{"side":"debit","account":"6000","amount":"80.00 USD"},{"side":"credit","account":"1000","amount":"80.00 USD"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["reserve", "--intent", &hold, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("posted"), "{out}");
    assert_eq!(field(&out, "class"), Some("Pending"), "{out}");
    let hold_vid = field(&out, "vid").unwrap().to_string();
    let tb = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    let rent = row(&tb, "6000");
    assert_eq!(field(&rent, "debits"), Some("0.00 USD"), "{tb}");
    assert_eq!(field(&rent, "debits_pending"), Some("80.00 USD"), "{tb}");
    // `--date` is a period-transition flag, never a balance selector: tb
    // refuses it instead of silently reporting the period-end stock.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--date",
            "2026-03-09",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("--as-of"), "{out}");

    // A requested timeout needs committed clock evidence, never a silently
    // permanent hold: counted from the book's latest record (--no-tick), a
    // book with none refuses; without --no-tick the command would record
    // this host's clock first (fa-o9b7). `source_ordinal` outside a
    // Resolution(Posts) is refused.
    let timed = write(
        &dir,
        "timed.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"hold-t","timeout_ns":5,"legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &[
            "reserve",
            "--intent",
            &timed,
            "--evidence",
            &ev,
            "--no-tick",
            "--json",
        ],
    );
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-095"), "{out}");
    assert!(out.contains("TimeEvidence"), "{out}");
    let stray = write(
        &dir,
        "stray.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"stray","legs":[{"side":"debit","account":"6000","amount":"1.00 USD","source_ordinal":0},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &stray, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("source_ordinal"), "{out}");
    // `fa reserve` refuses an intent that says it is something else.
    let not_a_hold = write(
        &dir,
        "orig.json",
        r#"{"class":"Original","effective_date":"2026-03-10","idempotency_key":"o-1","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let (code, _, _) = fa(
        Some(&book),
        &[
            "reserve",
            "--intent",
            &not_a_hold,
            "--evidence",
            &ev,
            "--json",
        ],
    );
    assert_eq!(code, 2);

    // Post 60.00 of the hold (ordinals inferred from account + side): the
    // posted columns show 60.00 and the whole 80.00 reservation is released.
    let res = write(
        &dir,
        "res.json",
        &format!(
            r#"{{"resolves":"{hold_vid}","effective_date":"2026-03-20","description":"invoice 77","idempotency_key":"res-77","legs":[{{"side":"credit","account":"1000","amount":"60.00 USD"}},{{"side":"debit","account":"6000","amount":"60.00 USD"}}]}}"#
        ),
    );
    let (code, out, err) = fa(Some(&book), &["resolve", "--intent", &res, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "class"), Some("Resolution"), "{out}");
    let res_vid = field(&out, "vid").unwrap().to_string();
    let tb = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    let rent = row(&tb, "6000");
    assert_eq!(field(&rent, "debits"), Some("60.00 USD"), "{tb}");
    assert_eq!(field(&rent, "debits_pending"), Some("0.00 USD"), "{tb}");
    assert_eq!(field(&tb, "balanced"), Some("true"), "{tb}");

    // One resolution per hold: a void after the post is a conflict (exit 6);
    // resolving something that is not a hold is a refusal (exit 3).
    let void = write(
        &dir,
        "void.json",
        &format!(
            r#"{{"resolves":"{hold_vid}","disposition":"voids","effective_date":"2026-03-21","idempotency_key":"void-77"}}"#
        ),
    );
    let (code, out, _) = fa(
        Some(&book),
        &["resolve", "--intent", &void, "--yes", "--json"],
    );
    assert_eq!(code, 6, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-062"), "{out}");
    let not_a_hold = write(
        &dir,
        "res2.json",
        &format!(
            r#"{{"resolves":"{res_vid}","disposition":"voids","effective_date":"2026-03-21","idempotency_key":"void-78"}}"#
        ),
    );
    let (code, out, _) = fa(
        Some(&book),
        &["resolve", "--intent", &not_a_hold, "--yes", "--json"],
    );
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-060"), "{out}");

    // A second hold, voided: reservation released, nothing posted.
    let hold_2 = write(
        &dir,
        "hold2.json",
        r#"{"class":"Pending","effective_date":"2026-03-12","idempotency_key":"hold-78","legs":[{"side":"debit","account":"6000","amount":"20.00 USD"},{"side":"credit","account":"1000","amount":"20.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &hold_2, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let hold_2_vid = field(&out, "vid").unwrap().to_string();
    let tb = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    assert_eq!(
        field(&row(&tb, "6000"), "debits_pending"),
        Some("20.00 USD"),
        "{tb}"
    );
    // Materializing a period with holds reports the pending cells honestly.
    let (code, out, err) = fa(
        Some(&book),
        &[
            "registers",
            "materialize",
            "--period",
            "FY2026-P03",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "pending_cells"), Some("2"), "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &["verify", "registers", "--period", "FY2026-P03", "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let void_2 = write(
        &dir,
        "void2.json",
        &format!(
            r#"{{"resolves":"{hold_2_vid}","disposition":"voids","effective_date":"2026-03-22","idempotency_key":"void-79"}}"#
        ),
    );
    let (code, out, err) = fa(
        Some(&book),
        &["resolve", "--intent", &void_2, "--yes", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let tb = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    let rent = row(&tb, "6000");
    assert_eq!(field(&rent, "debits"), Some("60.00 USD"), "{tb}");
    assert_eq!(field(&rent, "debits_pending"), Some("0.00 USD"), "{tb}");
    Ok(())
}

#[test]
fn applications_settle_open_items_and_reversals_reopen_them() -> std::io::Result<()> {
    let dir = tmp("open-items")?;
    let book = dir.join("book");
    let (code, out, err) = fa(
        Some(&book),
        &["book", "create", "--name", "AR Co", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"1200","name":"Receivable","type":"Asset","leaf":true,"unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","leaf":true,"unit":"USD"}]}"#,
    );
    let (code, out, err) = fa(Some(&book), &["chart", "import", &chart, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, _, _) = fa(
        Some(&book),
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    assert_eq!(code, 0);
    let (code, _, _) = fa(Some(&book), &["period", "open", "FY2026-P03", "--json"]);
    assert_eq!(code, 0);
    let ev = source_doc(&dir, &book);

    let invoice = write(
        &dir,
        "invoice.json",
        r#"{"effective_date":"2026-03-05","idempotency_key":"inv-9","legs":[{"side":"debit","account":"1200","amount":"500.00 USD"},{"side":"credit","account":"4000","amount":"500.00 USD"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &invoice, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let inv_vid = field(&out, "vid").unwrap().to_string();
    let (code, out, _) = fa(Some(&book), &["open-items", "--account", "1200", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("open_items"), "{out}");
    assert_eq!(field(&out, "count"), Some("1"), "{out}");
    assert!(out.contains("\"open\":\"500.00 USD\""), "{out}");

    // A receipt for 300.00 applied to the invoice's debit leg.
    let receipt = write(
        &dir,
        "receipt.json",
        &format!(
            r#"{{"effective_date":"2026-03-20","idempotency_key":"rcpt-9","legs":[{{"side":"debit","account":"1000","amount":"300.00 USD"}},{{"side":"credit","account":"1200","amount":"300.00 USD","settles":[{{"entry":"{inv_vid}","ordinal":0,"amount":"300.00 USD"}}]}}]}}"#
        ),
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &receipt, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let rcpt_vid = field(&out, "vid").unwrap().to_string();
    let (code, out, _) = fa(Some(&book), &["open-items", "--account", "1200", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("\"applied\":\"300.00 USD\"") && out.contains("\"open\":\"200.00 USD\""),
        "{out}"
    );
    assert!(out.contains("\"live\":true"), "{out}");

    // The same report as text CSV: the exact item, and its one application.
    let items_csv = dir.join("open-items.csv");
    let applications_csv = dir.join("applications.csv");
    let (code, out, err) = fa(
        Some(&book),
        &[
            "open-items",
            "--account",
            "1200",
            "--csv-out",
            items_csv.to_str().unwrap(),
            "--applications-csv-out",
            applications_csv.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let items = std::fs::read_to_string(&items_csv)?;
    let rows: Vec<&str> = items.lines().collect();
    assert!(
        rows[0].starts_with("known_at,account_vid,account_code,account_name,"),
        "{items}"
    );
    // Both legs on the receivable, zero-open items included: the invoice
    // (original 500.00, applied 300.00, open 200.00) and the receipt's
    // credit (300.00 applied out to the invoice, open 0).
    assert_eq!(rows.len(), 3, "{items}");
    let row = |vid: &str| {
        rows.iter()
            .find(|row| row.contains(vid))
            .copied()
            .unwrap_or_else(|| panic!("no row for {vid}: {items}"))
    };
    assert!(row(&inv_vid).contains(",1200,Receivable,"), "{items}");
    assert!(row(&inv_vid).ends_with(",50000,30000,0,20000"), "{items}");
    assert!(row(&rcpt_vid).ends_with(",30000,0,30000,0"), "{items}");
    let applications = std::fs::read_to_string(&applications_csv)?;
    let rows: Vec<&str> = applications.lines().collect();
    assert_eq!(rows.len(), 2, "{applications}");
    assert!(
        rows[1].contains(&inv_vid) && rows[1].contains(&rcpt_vid),
        "{applications}"
    );
    assert!(rows[1].ends_with(",30000,true"), "{applications}");
    // An existing path is never overwritten.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "open-items",
            "--account",
            "1200",
            "--csv-out",
            items_csv.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert_eq!(std::fs::read_to_string(&items_csv)?, items);

    // Over-application is refused with the open amount; reversing the
    // invoice is refused while the receipt is applied.
    let over = write(
        &dir,
        "over.json",
        &format!(
            r#"{{"effective_date":"2026-03-21","idempotency_key":"rcpt-10","legs":[{{"side":"debit","account":"1000","amount":"250.00 USD"}},{{"side":"credit","account":"1200","amount":"250.00 USD","settles":[{{"entry":"{inv_vid}","ordinal":0,"amount":"250.00 USD"}}]}}]}}"#
        ),
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &over, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-072"), "{out}");
    assert!(out.contains("but only 200.00 USD is open"), "{out}");
    let rev_inv = write(
        &dir,
        "rev-inv.json",
        &format!(
            r#"{{"class":"Reversal","reverses":"{inv_vid}","reason":"WrongAmount","effective_date":"2026-03-22","idempotency_key":"rev-inv"}}"#
        ),
    );
    let (code, out, _) = fa(Some(&book), &["post", "--intent", &rev_inv, "--json"]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-073"), "{out}");

    // Reversing the receipt reopens the invoice; the mirrors verify.
    let rev_rcpt = write(
        &dir,
        "rev-rcpt.json",
        &format!(
            r#"{{"class":"Reversal","reverses":"{rcpt_vid}","reason":"WrongAmount","effective_date":"2026-03-22","idempotency_key":"rev-rcpt"}}"#
        ),
    );
    let (code, out, err) = fa(Some(&book), &["post", "--intent", &rev_rcpt, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, out, _) = fa(Some(&book), &["open-items", "--account", "1200", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("\"applied\":\"0.00 USD\"") && out.contains("\"open\":\"500.00 USD\""),
        "{out}"
    );
    assert!(out.contains("\"live\":false"), "{out}");
    let (code, out, err) = fa(Some(&book), &["verify", "open-items", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("open_items_verified"), "{out}");
    let (code, out, _) = fa(Some(&book), &["open-items", "--as-known-at", "1", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "count"), Some("0"), "{out}");
    Ok(())
}

/// Dimensions (plan §4.1, fa-ficc): a cost-center value with a parent and a
/// valid time is a journaled schema control; a leg tags it in its intent's
/// `dimensions`, and the kernel refuses a value the book does not hold or
/// one outside its window, writing nothing.
#[test]
fn a_leg_tags_dimension_values_the_book_holds_inside_their_valid_time() -> std::io::Result<()> {
    let dir = tmp("dimension")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert!(
            code == 0 || !out.is_empty(),
            "{argv:?} wrote no robot line\n{err}"
        );
        (code, out)
    };
    assert_eq!(run(&["book", "create", "--name", "Dimension Co"]).0, 0);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivable","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},{"code":"6100","name":"Office expense","type":"Expense","unit":"USD"},{"code":"6200","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(run(&["chart", "import", &chart]).0, 0);
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);

    let (code, out) = run(&[
        "dimension",
        "add",
        "cost_center",
        "CC",
        "--name",
        "All operations",
    ]);
    assert_eq!(code, 0, "{out}");
    let top = doc(&out);
    let value = top.get("value").unwrap();
    assert_eq!(text(value, "dimension"), "cost_center");
    assert_eq!(int(value, "dimension_id"), Some(2));
    assert_eq!(top.get("already_recorded"), Some(&Json::Bool(false)));
    // An exact retry of the default key writes nothing.
    let head = |run: &dyn Fn(&[&str]) -> (i32, String)| {
        let (_, out) = run(&["book", "info"]);
        out.lines()
            .last()
            .and_then(|line| json::parse(line).ok())
            .and_then(|line| line.get("coordinate").and_then(|c| int(c, "known_at")))
    };
    let before = head(&run);
    let (code, out) = run(&[
        "dimension",
        "add",
        "cost_center",
        "CC",
        "--name",
        "All operations",
    ]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(head(&run), before);
    let (code, out) = run(&[
        "dimension",
        "add",
        "cost_center",
        "CC10",
        "--name",
        "Warehouse",
        "--parent",
        "CC",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-20",
    ]);
    assert_eq!(code, 0, "{out}");
    let warehouse = doc(&out).get("value").unwrap().clone();
    assert_eq!(text(&warehouse, "parent"), "CC");
    assert_eq!(text(&warehouse, "valid_from"), "2026-03-01");
    assert_eq!(text(&warehouse, "valid_to"), "2026-03-20");
    // Planted: an unregistered dimension, a missing parent, a code taken in
    // its dimension and an empty window are usage errors.
    for args in [
        vec!["dimension", "add", "cost_centre", "CC30", "--name", "X"],
        vec![
            "dimension",
            "add",
            "cost_center",
            "CC20",
            "--name",
            "X",
            "--parent",
            "NOPE",
        ],
        vec![
            "dimension",
            "add",
            "cost_center",
            "CC10",
            "--name",
            "Other",
            "--key",
            "other",
        ],
        vec![
            "dimension",
            "add",
            "project",
            "P-1",
            "--name",
            "X",
            "--from",
            "2026-03-20",
            "--to",
            "2026-03-20",
        ],
    ] {
        let (code, out) = run(&args);
        assert_eq!(code, 2, "{args:?}: {out}");
    }
    let (code, out) = run(&["dimension", "list", "cost_center"]);
    assert_eq!(code, 0, "{out}");
    let listed = doc(&out);
    let codes: Vec<&str> = arr(&listed, "values")
        .iter()
        .map(|v| text(v, "code"))
        .collect();
    assert_eq!(codes, ["CC", "CC10"]);
    assert!(arr(&doc(&run(&["dimension", "list", "project"]).1), "values").is_empty());

    let intent = |key: &str, date: &str, dimensions: &str| {
        write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6100","amount":"42.00 USD","dimensions":{dimensions}}},{{"side":"credit","account":"1000","amount":"42.00 USD"}}]}}"#
            ),
        )
    };
    let post = |key: &str, date: &str, dimensions: &str| {
        run(&[
            "post",
            "--intent",
            &intent(key, date, dimensions),
            "--evidence",
            &ev,
        ])
    };
    let (code, out) = post("tagged", "2026-03-15", r#"{"cost_center":"CC10"}"#);
    assert_eq!(code, 0, "{out}");
    let vid = text(&doc(&out), "vid").to_string();
    let (code, out) = run(&["entry", "show", &vid]);
    assert_eq!(code, 0, "{out}");
    let shown = doc(&out);
    let legs = arr(&shown, "legs");
    let tags = arr(&legs[0], "dimensions");
    assert_eq!(tags.len(), 1, "{out}");
    assert_eq!(text(&tags[0], "dimension"), "cost_center");
    assert_eq!(text(&tags[0], "value"), text(&warehouse, "vid"));
    assert!(arr(&legs[1], "dimensions").is_empty());

    // Planted, each writing nothing: a value the book does not hold, a value
    // outside its window (FA-REF-195), a dimension with no values, and
    // dimensions the leg names elsewhere or not at all.
    let before = head(&run);
    let (code, out) = post("unknown", "2026-03-15", r#"{"cost_center":"CC99"}"#);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("does not exist"), "{out}");
    let (code, out) = post("late", "2026-03-25", r#"{"cost_center":"CC10"}"#);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-195"), "{out}");
    assert!(out.contains("2026-03-20"), "{out}");
    for (key, dimensions) in [
        ("department", r#"{"department":"D1"}"#),
        ("entity", r#"{"legal_entity":"ACME"}"#),
        ("color", r#"{"color":"red"}"#),
        ("twice", r#"{"cost_center":"CC","cost_center":"CC10"}"#),
    ] {
        let (code, out) = post(key, "2026-03-15", dimensions);
        assert_eq!(code, 2, "{key}: {out}");
    }
    assert_eq!(head(&run), before);
    // The parent is always effective, so it tags a leg the child cannot.
    let (code, out) = post("late-parent", "2026-03-25", r#"{"cost_center":"CC"}"#);
    assert_eq!(code, 0, "{out}");

    // fa tb --dimension folds only the tagged legs, a value's descendants
    // included; the untagged cash legs are left out, so it does not balance.
    let tb = |filter: &str, extra: &[&str]| {
        let mut argv = vec!["tb", "--period", "FY2026-P03", "--dimension", filter];
        argv.extend_from_slice(extra);
        run(&argv)
    };
    let (code, out) = tb("cost_center=CC", &[]);
    assert_eq!(code, 0, "{out}");
    let report = doc(&out);
    let rows = arr(&report, "rows");
    assert_eq!(rows.len(), 1, "{out}");
    assert_eq!(text(&rows[0], "code"), "6100");
    assert_eq!(text(&rows[0], "debits"), "84.00 USD");
    assert_eq!(report.get("balanced"), Some(&Json::Bool(false)), "{out}");
    let filter = report.get("dimension").unwrap();
    assert_eq!(text(filter, "value"), "CC");
    let included: Vec<&str> = arr(filter, "values")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert_eq!(included, ["CC", "CC10"]);
    let (code, out) = tb("cost_center=CC10", &["--activity"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(text(&arr(&doc(&out), "rows")[0], "debits"), "42.00 USD");
    let (code, out) = run(&["tb", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{out}");
    let whole = doc(&out);
    assert_eq!(whole.get("dimension"), Some(&Json::Null));
    assert_eq!(whole.get("balanced"), Some(&Json::Bool(true)));
    // Functional dimension reporting now has its own certified profile.
    // The selected expense legs retain their exact base amounts; the
    // untagged cash legs do not make this partial fold balance.
    let functional_file = dir.join("functional-dimension.cert").display().to_string();
    let (code, certified) = tb(
        "cost_center=CC",
        &[
            "--certify",
            "--functional",
            "--certificate-out",
            &functional_file,
        ],
    );
    assert_eq!(code, 0, "{certified}");
    let lines: Vec<&str> = certified.lines().collect();
    assert_eq!(lines.len(), 2, "{certified}");
    assert_eq!(
        field(lines[0], "event"),
        Some("functional_dimension_trial_balance")
    );
    assert_eq!(field(lines[1], "event"), Some("report_certificate"));
    let certificate = doc(lines[1]);
    let oid = text(&certificate, "oid");
    assert_eq!(field(lines[0], "certificate"), Some(oid));
    assert_eq!(
        text(&certificate, "output_format"),
        "fa:functional-dimension-trial-balance:v1"
    );
    let functional = doc(lines[0]);
    assert_eq!(text(&functional, "base_unit"), "USD");
    assert_eq!(functional.get("balanced"), Some(&Json::Bool(false)));
    let rows = arr(&functional, "rows");
    assert_eq!(rows.len(), 1, "{certified}");
    assert_eq!(text(&rows[0], "account"), "6100");
    assert_eq!(text(&rows[0], "debits"), "84.00 USD");
    assert_eq!(functional.get("dimension"), report.get("dimension"));
    let original = format!("{}\n", lines[0]);
    let retained = format!("C:{oid}");
    for source in [functional_file.as_str(), retained.as_str()] {
        let (code, replayed) = run(&["replay", source]);
        assert_eq!(code, 0, "{replayed}");
        assert_eq!(replayed, original, "{source}: fixed-prefix replay");
    }
    // Planted: an unknown value, an unregistered dimension, no value, and a
    // certificate of a mode a dimension report does not take.
    for (filter, extra) in [
        ("cost_center=NOPE", &[][..]),
        ("nope=CC", &[][..]),
        ("cost_center", &[][..]),
        ("cost_center=CC", &["--certify", "--summary"][..]),
        (
            "cost_center=CC",
            &["--certify", "--functional", "--summary"][..],
        ),
    ] {
        let (code, out) = tb(filter, extra);
        assert_eq!(code, 2, "{filter} {extra:?}: {out}");
    }

    // An untagged leg on 6100 before any requirement.
    let (code, out) = post("untagged-before", "2026-03-25", "{}");
    assert_eq!(code, 0, "{out}");
    let untagged_before = text(&doc(&out), "vid").to_string();
    // fa dimension require: from now on every leg on 6100 names a cost
    // center; requiring it again writes nothing.
    let (code, out) = run(&["dimension", "require", "cost_center", "6100"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(false)));
    let before = head(&run);
    let (code, out) = run(&["dimension", "require", "cost_center", "6100"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(head(&run), before);
    let listed = doc(&run(&["dimension", "list", "cost_center"]).1);
    let requirements = arr(&listed, "requirements");
    assert_eq!(requirements.len(), 1, "{listed:?}");
    let accounts: Vec<&str> = arr(&requirements[0], "accounts")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert_eq!(accounts, ["6100"]);
    // A leg on 6100 naming no cost center is refused (FA-REF-005), naming
    // the command that lists each value's window rather than reading the
    // values inside the posting transaction (92d46bf6), and nothing is
    // written; the untagged cash leg needs none.
    let (code, out) = post("untagged", "2026-03-25", "{}");
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-005"), "{out}");
    assert!(out.contains("fa dimension list cost_center"), "{out}");
    assert_eq!(head(&run), before);
    let (code, out) = post("required-tagged", "2026-03-25", r#"{"cost_center":"CC"}"#);
    assert_eq!(code, 0, "{out}");
    // An exact reversal carries its target's values as dictated: neither the
    // requirement nor CC10's closed window blocks reversing the untagged
    // entry posted before it, or the CC10 entry dated after the window.
    let (code, out) = run(&["reverse", &untagged_before, "--reason", "WrongAmount"]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(&[
        "reverse",
        &vid,
        "--reason",
        "WrongAmount",
        "--effective",
        "2026-03-25",
    ]);
    assert_eq!(code, 0, "{out}");
    // A Reclassification's destination is the preparer's: moving an
    // untagged rent amount onto 6100 is refused like any untagged leg there.
    let rent = write(
        &dir,
        "rent.json",
        r#"{"effective_date":"2026-03-25","idempotency_key":"rent","legs":[{"side":"debit","account":"6200","amount":"30.00 USD"},{"side":"credit","account":"1000","amount":"30.00 USD"}]}"#,
    );
    let (code, out) = run(&["post", "--intent", &rent, "--evidence", &ev]);
    assert_eq!(code, 0, "{out}");
    let rent_vid = text(&doc(&out), "vid").to_string();
    let before = head(&run);
    let (code, out) = run(&[
        "reclass",
        &rent_vid,
        "--from",
        "6200",
        "--to",
        "6100",
        "--amount",
        "10.00 USD",
        "--reason",
        "WrongAccount",
    ]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-005"), "{out}");
    assert_eq!(head(&run), before);
    // Removed, an untagged leg is admitted again.
    let (code, out) = run(&["dimension", "require", "cost_center", "6100", "--remove"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("required"), Some(&Json::Bool(false)));
    let (code, out) = post("untagged-after", "2026-03-25", "{}");
    assert_eq!(code, 0, "{out}");
    // fa dimension close: CC's last tagged leg is effective 2026-03-25, so a
    // close that day is refused (FA-REF-195) naming the next day; a later
    // close ends its window, again writes nothing, and never extends it.
    let close = |on: &str| run(&["dimension", "close", "cost_center", "CC", "--on", on]);
    let (code, out) = close("2026-03-25");
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-195"), "{out}");
    assert!(out.contains("2026-03-26"), "{out}");
    let (code, out) = close("2026-03-28");
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        text(doc(&out).get("value").unwrap(), "valid_to"),
        "2026-03-28"
    );
    let before = head(&run);
    let (code, out) = close("2026-03-28");
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(head(&run), before);
    let (code, out) = close("2026-03-30");
    assert_eq!(code, 2, "{out}");
    let (code, out) = post("after-close", "2026-03-29", r#"{"cost_center":"CC"}"#);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-195"), "{out}");
    // An applying leg carries its open item's values as dictated: a receipt
    // dated after P-7's window still settles the P-7 invoice, carrying P-7.
    let (code, out) = run(&[
        "dimension",
        "add",
        "project",
        "P-7",
        "--name",
        "Warehouse fit-out",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-20",
    ]);
    assert_eq!(code, 0, "{out}");
    let invoice = write(
        &dir,
        "invoice.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"invoice","legs":[{"side":"debit","account":"1200","amount":"100.00 USD","dimensions":{"project":"P-7"}},{"side":"credit","account":"4000","amount":"100.00 USD"}]}"#,
    );
    let (code, out) = run(&["post", "--intent", &invoice, "--evidence", &ev]);
    assert_eq!(code, 0, "{out}");
    let invoice_vid = text(&doc(&out), "vid").to_string();
    let receipt = write(
        &dir,
        "receipt.json",
        &format!(
            r#"{{"effective_date":"2026-03-25","idempotency_key":"receipt","legs":[{{"side":"debit","account":"1000","amount":"100.00 USD"}},{{"side":"credit","account":"1200","amount":"100.00 USD","dimensions":{{"project":"P-7"}},"settles":[{{"entry":"{invoice_vid}","ordinal":0,"amount":"100.00 USD"}}]}}]}}"#
        ),
    );
    let (code, out) = run(&["post", "--intent", &receipt, "--evidence", &ev]);
    assert_eq!(code, 0, "{out}");
    // Planted: an account the chart lacks, and a dimension with no value.
    let (code, out) = run(&["dimension", "require", "cost_center", "9999"]);
    assert_eq!(code, 3, "{out}");
    let (code, out) = run(&["dimension", "require", "department", "6100"]);
    assert_eq!(code, 2, "{out}");
    Ok(())
}

/// fa-ficc: a trial balance by dimension is certified like any trial
/// balance (`fa:report-certificate:v8`), binding that dimension's values.
/// `fa replay` reproduces its robot line byte for byte, and `fa certificate
/// status` names a value created under the selected one and a later leg
/// tagged with a folded value; a leg tagged with another value, or a value
/// created elsewhere, leaves it current.
#[test]
fn a_dimension_trial_balance_certifies_replays_and_names_what_supersedes_it() -> std::io::Result<()>
{
    let dir = tmp("dimension-certificate")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert!(
            code == 0 || !out.is_empty(),
            "{argv:?} wrote no robot line\n{err}"
        );
        (code, out)
    };
    assert_eq!(
        run(&["book", "create", "--name", "Dimension Certificate Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Office expense","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(run(&["chart", "import", &chart]).0, 0);
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    let add = |code: &str, parent: Option<&str>| {
        let mut argv = vec!["dimension", "add", "cost_center", code, "--name", code];
        if let Some(parent) = parent {
            argv.extend(["--parent", parent]);
        }
        let (exit, out) = run(&argv);
        assert_eq!(exit, 0, "{argv:?}: {out}");
        text(&doc(&out), "control_entry").to_string()
    };
    add("CC", None);
    add("CC10", Some("CC"));
    add("OTHER", None);
    let post = |key: &str, value: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6100","amount":"42.00 USD","dimensions":{{"cost_center":"{value}"}}}},{{"side":"credit","account":"1000","amount":"42.00 USD"}}]}}"#
            ),
        );
        let (code, out) = run(&["post", "--intent", &intent, "--evidence", &ev]);
        assert_eq!(code, 0, "{out}");
        text(&doc(&out), "vid").to_string()
    };
    post("warehouse", "CC10");
    post("elsewhere", "OTHER");

    let file = dir.join("cc.cert");
    let file_arg = file.display().to_string();
    let (code, certified) = run(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--dimension",
        "cost_center=CC",
        "--certify",
        "--certificate-out",
        &file_arg,
    ]);
    assert_eq!(code, 0, "{certified}");
    let lines: Vec<&str> = certified.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "the report and its retained certificate: {certified}"
    );
    assert_eq!(field(lines[0], "event"), Some("trial_balance"));
    assert_eq!(field(lines[1], "event"), Some("report_certificate"));
    let certificate = doc(lines[1]);
    let oid = text(&certificate, "oid").to_string();
    assert_eq!(field(lines[0], "certificate"), Some(oid.as_str()));
    assert_eq!(
        text(&certificate, "output_format"),
        "fa:dimension-trial-balance:v1"
    );
    let report = doc(lines[0]);
    let rows = arr(&report, "rows");
    assert_eq!(rows.len(), 1, "{certified}");
    assert_eq!(
        text(&rows[0], "debits"),
        "42.00 USD",
        "the OTHER leg is left out: {certified}"
    );
    let included: Vec<&str> = arr(report.get("dimension").unwrap(), "values")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert_eq!(included, ["CC", "CC10"]);
    let bytes = std::fs::read(&file)?;
    assert!(bytes.starts_with(b"fa:report-certificate:v8"));
    let original = format!("{}\n", lines[0]);
    let cert = format!("C:{oid}");
    for source in [cert.as_str(), file_arg.as_str()] {
        let (code, replayed) = run(&["replay", source]);
        assert_eq!(code, 0, "{replayed}");
        assert_eq!(replayed, original, "{source}: the robot line replays");
    }
    // Planted: one flipped byte of the output digest fails verification
    // (exit 8).
    let mut tampered = bytes.clone();
    let last = tampered.len() - 40;
    tampered[last] ^= 1;
    let tampered_file = dir.join("tampered.cert");
    std::fs::write(&tampered_file, &tampered)?;
    let (code, out) = run(&["replay", &tampered_file.display().to_string()]);
    assert_eq!(code, 8, "{out}");

    let status = || {
        let (code, out) = run(&["certificate", "status", &cert]);
        assert_eq!(code, 0, "{out}");
        let status = doc(&out);
        let later: Vec<String> = arr(&status, "later_entries")
            .iter()
            .filter_map(Json::as_str)
            .map(str::to_string)
            .collect();
        (text(&status, "status").to_string(), later)
    };
    assert_eq!(status(), ("Current".to_string(), Vec::new()));
    // A leg tagged with another value, and a value created elsewhere, are
    // not what this report folds.
    post("elsewhere-later", "OTHER");
    add("OTHER2", Some("OTHER"));
    assert_eq!(status(), ("Current".to_string(), Vec::new()));
    // A value created under CC joins what a rerun folds, and so does a later
    // leg tagged with it.
    let annex = add("CC11", Some("CC10"));
    assert_eq!(status(), ("SupersededBy".to_string(), vec![annex.clone()]));
    let tagged = post("annex", "CC11");
    assert_eq!(status(), ("SupersededBy".to_string(), vec![annex, tagged]));
    // The certificate still replays its own prefix.
    let (code, replayed) = run(&["replay", &cert]);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, original);
    Ok(())
}

/// `fa-m35p` CLI acceptance suite: stratified sampling reproducibility from a
/// declared seed and `jet.weekend_holiday` holiday-table + `Principal.kind`
/// filtering over the real `fa` binary.
mod sample {
    use super::*;

    #[test]
    fn stratified_sample_reproducible_from_seed() -> std::io::Result<()> {
        let dir = tmp("fa-m35p-stratified-seed")?;
        let book = dir.join("book");
        let run = |args: &[&str]| {
            let mut argv = args.to_vec();
            argv.push("--json");
            fa(Some(&book), &argv)
        };
        assert_eq!(run(&["book", "create", "--name", "Sample Seed Co"]).0, 0);
        assert_eq!(run(&["chart", "import", "--template", "us-gaap-smb"]).0, 0);
        assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
        assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);
        let ev = source_doc(&dir, &book);
        for (idx, amt) in [
            "45.00 USD",
            "85.00 USD",
            "150.00 USD",
            "260.00 USD",
            "420.00 USD",
            "780.00 USD",
            "950.00 USD",
            "1200.00 USD",
        ]
        .iter()
        .enumerate()
        {
            let intent = write(
                &dir,
                &format!("inv-{idx}.json"),
                &format!(
                    r#"{{"effective_date":"2026-03-0{}","idempotency_key":"s-{idx}","legs":[{{"side":"debit","account":"1200","amount":"{amt}"}},{{"side":"credit","account":"4000","amount":"{amt}"}}]}}"#,
                    idx + 1
                ),
            );
            let (code, out, err) = run(&["post", "--intent", &intent, "--evidence", &ev]);
            assert_eq!(code, 0, "{out}\n{err}");
        }

        let cmd_seed_42 = [
            "sample",
            "stratified",
            "--account",
            "1200",
            "--seed",
            "42",
            "--size",
            "4",
            "--band",
            "100.00 USD",
            "--band",
            "500.00 USD",
        ];
        let (code1, out1, err1) = run(&cmd_seed_42);
        assert_eq!(code1, 0, "{out1}\n{err1}");
        let (code2, out2, err2) = run(&cmd_seed_42);
        assert_eq!(code2, 0, "{out2}\n{err2}");
        // Same seed on the same book reproduces byte-identical stratified sample output.
        assert_eq!(out1, out2);
        let data1 = doc(&out1);
        assert_eq!(text(&data1, "method"), "stratified");
        assert_eq!(arr(&data1, "strata").len(), 3);
        let selected1: Vec<String> = arr(&data1, "selected")
            .iter()
            .map(|row| text(row, "entry_vid").to_string())
            .collect();
        assert_eq!(selected1.len(), 4);

        // Pinning known_at replays the exact same draw even after later postings land.
        let known_at = fa_cli::json::parse(&out1)
            .unwrap()
            .get("coordinate")
            .and_then(|c| c.get("known_at"))
            .and_then(|v| match v {
                Json::Int(n) => Some(n.to_string()),
                _ => None,
            })
            .expect("known_at integer");
        let later = write(
            &dir,
            "inv-later.json",
            r#"{"effective_date":"2026-03-20","idempotency_key":"s-later","legs":[{"side":"debit","account":"1200","amount":"333.00 USD"},{"side":"credit","account":"4000","amount":"333.00 USD"}]}"#,
        );
        assert_eq!(run(&["post", "--intent", &later, "--evidence", &ev]).0, 0);
        let mut replay = cmd_seed_42.to_vec();
        replay.extend(["--as-known-at", &known_at]);
        let (code3, out3, err3) = run(&replay);
        assert_eq!(code3, 0, "{out3}\n{err3}");
        assert_eq!(out3, out1);

        // Different seed produces a valid distinct draw (different sample digest).
        let (code_diff, out_diff, err_diff) = run(&[
            "sample",
            "stratified",
            "--account",
            "1200",
            "--seed",
            "43",
            "--size",
            "4",
            "--band",
            "100.00 USD",
            "--band",
            "500.00 USD",
            "--as-known-at",
            &known_at,
        ]);
        assert_eq!(code_diff, 0, "{out_diff}\n{err_diff}");
        assert_ne!(
            text(&doc(&out_diff), "sample_digest"),
            text(&data1, "sample_digest")
        );
        Ok(())
    }
}

#[test]
fn jet_weekend_holiday_flags_holidays_and_respects_principal_kind_on_cli() -> std::io::Result<()> {
    let dir = tmp("fa-m35p-weekend-holiday")?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    assert_eq!(run(&["book", "create", "--name", "Holiday Co"]).0, 0);
    assert_eq!(run(&["chart", "import", "--template", "us-gaap-smb"]).0, 0);
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P07"]).0, 0);
    let ev = source_doc(&dir, &book);

    // Register an Agent-kind principal (`bot`) alongside a Human principal (`alice`).
    let (code, out, err) = run(&[
        "principal",
        "register",
        "--name",
        "bot",
        "--kind",
        "agent",
        "--program",
        "fa-bot",
        "--model-family",
        "claude-4",
        "--as",
        "steward",
        "--grant",
        "issue_capability",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, out, err) = run(&[
        "principal",
        "register",
        "--name",
        "alice",
        "--kind",
        "human",
        "--as",
        "steward",
        "--grant",
        "issue_capability",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");

    // Post three entries in July 2026:
    // 1. Human posting on 2026-07-03 (US observed Independence Day, Friday) -> FLAGGED under us_federal.
    // 2. Agent-prepared posting on 2026-07-03 -> SKIPPED under default Human filter, FLAGGED under principal_kind=3.
    // 3. Human posting on 2026-07-08 (normal Wednesday) -> NOT flagged.
    let human_hol = write(
        &dir,
        "h-hol.json",
        r#"{"effective_date":"2026-07-03","idempotency_key":"h-hol","legs":[{"side":"debit","account":"6100","amount":"50.00 USD"},{"side":"credit","account":"1010","amount":"50.00 USD"}]}"#,
    );
    let agent_hol = write(
        &dir,
        "a-hol.json",
        r#"{"effective_date":"2026-07-03","idempotency_key":"a-hol","legs":[{"side":"debit","account":"6100","amount":"60.00 USD"},{"side":"credit","account":"1010","amount":"60.00 USD"}]}"#,
    );
    let human_work = write(
        &dir,
        "h-work.json",
        r#"{"effective_date":"2026-07-08","idempotency_key":"h-work","legs":[{"side":"debit","account":"6100","amount":"70.00 USD"},{"side":"credit","account":"1010","amount":"70.00 USD"}]}"#,
    );
    let (code, out, err) = run(&[
        "post",
        "--intent",
        &human_hol,
        "--evidence",
        &ev,
        "--as",
        "alice",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    let human_hol_vid = text(&doc(&out), "vid").to_string();

    let (code, out, err) = run(&[
        "post",
        "--intent",
        &agent_hol,
        "--evidence",
        &ev,
        "--as",
        "bot",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    let agent_hol_vid = text(&doc(&out), "vid").to_string();

    let (code, out, err) = run(&[
        "post",
        "--intent",
        &human_work,
        "--evidence",
        &ev,
        "--as",
        "alice",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");

    // Default `jet.weekend_holiday` (calendar_id=1 us_federal, principal_kind=1 Human):
    let (code, out, err) = run(&["procedure", "run", "jet.weekend_holiday"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let default_data = doc(&out);
    let findings = arr(&default_data, "findings");
    assert_eq!(findings.len(), 1, "{out}");
    assert_eq!(text(&findings[0], "severity"), "Medium");
    assert!(out.contains(&human_hol_vid), "{out}");
    assert!(!out.contains(&agent_hol_vid), "{out}");

    // Explicit `principal_kind=3` (Agent) flags only the bot's holiday entry:
    let (code, out, err) = run(&[
        "procedure",
        "run",
        "jet.weekend_holiday",
        "--param",
        "principal_kind=3",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    let agent_data = doc(&out);
    let findings = arr(&agent_data, "findings");
    assert_eq!(findings.len(), 1, "{out}");
    assert!(out.contains(&agent_hol_vid), "{out}");

    // `calendar_id=0` (weekends_only) yields zero findings on Friday 2026-07-03:
    let (code, out, err) = run(&[
        "procedure",
        "run",
        "jet.weekend_holiday",
        "--param",
        "calendar_id=0",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(arr(&doc(&out), "findings").is_empty(), "{out}");

    // Invalid `calendar_id=99` refuses with exit 2:
    let (code, out, _) = run(&[
        "procedure",
        "run",
        "jet.weekend_holiday",
        "--param",
        "calendar_id=99",
    ]);
    assert_eq!(code, 2, "{out}");
    Ok(())
}
