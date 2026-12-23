//! Approved layouts over retained functional amounts through separate CLI processes.

use super::*;

fn event<'a>(events: &'a [Json], name: &str) -> &'a Json {
    data(
        events
            .iter()
            .find(|value| text(value, "event") == name)
            .unwrap_or_else(|| panic!("missing {name}: {events:?}")),
    )
}

fn activate_layout(fixture: &Fixture, builtin: &str, name: &str, version: u32, from: &str) {
    let mut definition = fa::CustomStatementDefinition::from_builtin(
        &fa::StatementDefinition::embedded(builtin).unwrap(),
    );
    definition.name = name.into();
    definition.version = version;
    definition.title = format!("Company {name} v{version}");
    let source = fixture.file(
        &format!("{name}-{version}.toml"),
        &definition.to_toml().unwrap(),
    );
    let plan = fixture.dir.join(format!("{name}-{version}.plan"));
    let key = format!("{name}-{version}");
    let review = ok(
        &fixture.book,
        &[
            "statement",
            "define",
            "--file",
            &source,
            "--from",
            from,
            "--key",
            &key,
            "--plan-out",
            plan.to_str().unwrap(),
        ],
    );
    let digest = text(data(&review), "proposal_digest");
    let approve = |who: &str| {
        ok(
            &fixture.book,
            &[
                "approve",
                "--proposal",
                digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(&fixture.book, who),
            ],
        )
    };
    let a = approve("layout-reviewer-a");
    let b = approve("layout-reviewer-b");
    ok(
        &fixture.book,
        &[
            "statement",
            "activate",
            "--plan",
            plan.to_str().unwrap(),
            "--approval",
            text(data(&a), "approval_vid"),
            "--approval",
            text(data(&b), "approval_vid"),
        ],
    );
}

fn native_sale(fixture: &Fixture, key: &str, date: &str, amount: &str) {
    let source = fixture.file(&format!("{key}.json"), &format!(
        r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"4500","amount":"{amount} USD"}}]}}"#
    ));
    ok(
        &fixture.book,
        &["post", "--intent", &source, "--evidence", &fixture.evidence],
    );
}

#[test]
fn company_branch_statements_keep_the_fork_layout_and_exact_functional_comparatives() {
    let fixture = Fixture::new();
    fixture.post("branch-january", "2026-01-05", "100.00", 11);
    fixture.post("branch-february", "2026-02-05", "200.00", 12);
    for (builtin, name) in [
        ("balance-sheet", "branch-balance"),
        ("income-statement", "branch-income"),
    ] {
        activate_layout(&fixture, builtin, name, 1, "2026-01-01");
    }
    let rate = fixture.rate("branch-review", "2026-02-05", 12);
    ok(
        &fixture.book,
        &["draft", "new", "company-review", "--as", "preparer"],
    );
    ok(
        &fixture.book,
        &[
            "scenario",
            "fork",
            "company-case",
            "--date",
            "2026-02-05",
            "--as",
            "preparer",
        ],
    );
    for (flag, branch) in [
        ("--draft", "company-review"),
        ("--scenario", "company-case"),
    ] {
        let intent = fixture.file(
            &format!("{branch}.json"),
            &format!(r#"{{"effective_date":"2026-02-05","idempotency_key":"{branch}","legs":[{{"side":"debit","account":"1200","amount":"50.00 EUR"}},{{"side":"credit","account":"4000","amount":"50.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}}}"#),
        );
        ok(
            &fixture.book,
            &[
                "post",
                "--intent",
                &intent,
                "--evidence",
                &fixture.evidence,
                flag,
                branch,
                "--as",
                "preparer",
            ],
        );
    }
    // Later activity and an approved layout version belong to a draft's
    // current-trunk review, while the scenario preserves its original fork.
    fixture.post("branch-later", "2026-02-05", "10.00", 90);
    // A later version must also start later (statement_definition: "version
    // and effective date must both advance"); February is still in P02.
    for (builtin, name) in [
        ("balance-sheet", "branch-balance"),
        ("income-statement", "branch-income"),
    ] {
        activate_layout(&fixture, builtin, name, 2, "2026-02-01");
    }
    let before = head(&fixture.book);
    for (branch, version, assets, income, native_assets, native_income) in [
        (
            "draft:company-review",
            2,
            "500.00 USD",
            "390.00 USD",
            "360.00 EUR",
            "260.00 EUR",
        ),
        (
            "scenario:company-case",
            1,
            "410.00 USD",
            "300.00 USD",
            "350.00 EUR",
            "250.00 EUR",
        ),
    ] {
        for (name, line, expected, native) in [
            ("branch-balance", "assets", assets, native_assets),
            ("branch-income", "net_income", income, native_income),
        ] {
            let mut args = vec![
                "statement",
                "custom",
                "--definition",
                name,
                "--for",
                "FY2026-P02",
                "--compare",
                "FY2026-P01",
                "--branch",
                branch,
            ];
            let native_report = ok_many(&fixture.book, &args);
            assert_eq!(
                statement_amounts(event(&native_report, "statement"), line, "EUR"),
                &[Json::Str(native.into()), Json::Str("100.00 EUR".into())],
            );
            args.push("--functional");
            let report = ok_many(&fixture.book, &args);
            let exact = event(&report, "statement");
            assert_eq!(text(exact, "valuation_basis"), "retained-base-amounts");
            assert_eq!(integer(exact, "definition_version"), version);
            assert_eq!(
                statement_amounts(exact, line, "USD"),
                &[Json::Str(expected.into()), Json::Str("110.00 USD".into())],
            );
            for row in &report {
                assert_eq!(text(row.get("coordinate").unwrap(), "branch"), branch);
                assert_eq!(row.get("certificate"), Some(&Json::Null));
            }
            assert_eq!(ok_many(&fixture.book, &args), report);
            assert_eq!(head(&fixture.book), before);
        }
        let output = fixture.dir.join("branch-custom-must-not-certify.cert");
        for extra in [
            vec!["--certify"],
            vec!["--certificate-out", output.to_str().unwrap()],
            vec!["--as-known-at", "HEAD"],
            vec!["--known-at", "1"],
            vec!["--as-currently-stated"],
            vec!["--as-originally-reported"],
            vec!["--as-issued-to", "Auditor"],
        ] {
            let mut args = vec![
                "statement",
                "custom",
                "--definition",
                "branch-balance",
                "--functional",
                "--for",
                "FY2026-P02",
                "--branch",
                branch,
            ];
            args.extend(extra);
            let (status, refused) = run(&fixture.book, &args);
            assert_eq!(status, 2, "{args:?}: {}", refused.render());
            assert_eq!(text(&refused, "event"), "error");
            assert!(!output.exists());
            assert_eq!(head(&fixture.book), before);
        }
    }
    let mut args = vec![
        "statement",
        "custom",
        "--definition",
        "branch-balance",
        "--functional",
        "--for",
        "FY2026-P02",
    ];
    let implicit = ok_many(&fixture.book, &args);
    args.extend(["--branch", "trunk"]);
    assert_eq!(ok_many(&fixture.book, &args), implicit);
    assert_eq!(head(&fixture.book), before);
}

#[test]
fn scenario_statements_use_current_issued_authority_without_changing_the_fork() {
    let fixture = Fixture::new();
    fixture.post("reader-january", "2026-01-05", "100.00", 11);
    fixture.post("reader-february", "2026-02-05", "50.00", 12);
    for (builtin, name) in [
        ("balance-sheet", "reader-balance"),
        ("income-statement", "reader-income"),
    ] {
        activate_layout(&fixture, builtin, name, 1, "2026-01-01");
    }
    let rate = fixture.rate("reader-scenario", "2026-02-05", 12);
    ok(
        &fixture.book,
        &["scenario", "fork", "issued-reader", "--date", "2026-02-05"],
    );
    let intent = fixture.file(
        "reader-scenario.json",
        &format!(r#"{{"effective_date":"2026-02-05","idempotency_key":"reader-scenario","legs":[{{"side":"debit","account":"1200","amount":"20.00 EUR"}},{{"side":"credit","account":"4000","amount":"20.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}}}"#),
    );
    ok(
        &fixture.book,
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &fixture.evidence,
            "--scenario",
            "issued-reader",
        ],
    );
    // Trunk advances independently: neither these amounts nor the newer
    // approved layouts belong to the scenario's financial question.
    fixture.post("reader-later", "2026-02-05", "30.00", 90);
    // A later version must also start later (statement_definition: "version
    // and effective date must both advance").
    for (builtin, name) in [
        ("balance-sheet", "reader-balance"),
        ("income-statement", "reader-income"),
    ] {
        activate_layout(&fixture, builtin, name, 2, "2026-02-01");
    }
    let mut questions = Vec::new();
    let mut original_reports = Vec::new();
    for (builtin, company, line, native, functional_amount) in [
        (
            "balance-sheet",
            "reader-balance",
            "assets",
            "170.00 EUR",
            "194.00 USD",
        ),
        (
            "income-statement",
            "reader-income",
            "net_income",
            "70.00 EUR",
            "84.00 USD",
        ),
    ] {
        for custom in [false, true] {
            for functional in [false, true] {
                let mut args = vec!["statement"];
                if custom {
                    args.extend(["custom", "--definition", company]);
                } else {
                    args.push(builtin);
                }
                args.extend([
                    "--for",
                    "FY2026-P02",
                    "--compare",
                    "FY2026-P01",
                    "--branch",
                    "scenario:issued-reader",
                ]);
                if functional {
                    args.push("--functional");
                }
                let reports = ok_many(&fixture.book, &args);
                let exact = event(&reports, "statement");
                let (unit, current, prior) = if functional {
                    ("USD", functional_amount, "110.00 USD")
                } else {
                    ("EUR", native, "100.00 EUR")
                };
                assert_eq!(
                    statement_amounts(exact, line, unit),
                    &[Json::Str(current.into()), Json::Str(prior.into())],
                );
                assert_eq!(integer(exact, "definition_version"), 1);
                questions.push(args);
                original_reports.push(reports);
            }
        }
    }
    // This issuance cannot occur in the already fixed scenario prefix.
    // Keep Produce so a rejected branch certificate cannot be attributed
    // merely to a missing operation on an otherwise valid reader.
    let token = fixture
        .dir
        .join("scenario-reader.token")
        .display()
        .to_string();
    let issued = ok(
        &fixture.book,
        &[
            "capability",
            "issue",
            "--holder",
            "scenario-statement-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--op",
            "produce",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "produce",
            "--book-scope",
            "--out",
            &token,
        ],
    );
    let before = head(&fixture.book);
    for (question, original) in questions.iter().zip(&original_reports) {
        let mut args = vec!["--token", token.as_str()];
        args.extend(question.iter().copied());
        let reports = ok_many(&fixture.book, &args);
        assert_eq!(reports.len(), original.len());
        for (report, original) in reports.iter().zip(original) {
            assert_eq!(data(report), data(original), "{args:?}");
            assert_eq!(report.get("coordinate"), original.get("coordinate"));
            assert_eq!(report.get("certificate"), Some(&Json::Null));
            assert_eq!(
                text(report.get("coordinate").unwrap(), "branch"),
                "scenario:issued-reader",
            );
        }
    }
    assert_eq!(
        head(&fixture.book),
        before + access_events_since(&fixture.book, before),
        "only the source's access log may advance during branch reads",
    );
    let certificate = fixture
        .dir
        .join("scenario-reader.cert")
        .display()
        .to_string();
    for extra in [
        vec!["--certify"],
        vec!["--certificate-out", certificate.as_str()],
    ] {
        let mut args = vec!["--token", token.as_str()];
        args.extend(questions.last().unwrap().iter().copied());
        args.extend(extra);
        let (status, refused) = run(&fixture.book, &args);
        assert_eq!(status, 2, "{args:?}: {}", refused.render());
        assert_eq!(text(&refused, "event"), "error");
        assert!(!Path::new(&certificate).exists());
    }

    let scoped = fixture
        .dir
        .join("scenario-scoped.token")
        .display()
        .to_string();
    ok(
        &fixture.book,
        &[
            "capability",
            "issue",
            "--holder",
            "scenario-scoped-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--account",
            "1200",
            "--out",
            &scoped,
        ],
    );
    for question in &questions {
        let mut args = vec!["--token", scoped.as_str()];
        args.extend(question.iter().copied());
        let (status, refused) = run(&fixture.book, &args);
        assert_eq!(status, 7, "{args:?}: {}", refused.render());
        assert_eq!(refused.get("book"), Some(&Json::Null));
        assert_eq!(refused.get("coordinate"), Some(&Json::Null));
    }
    ok(
        &fixture.book,
        &[
            "capability",
            "revoke",
            "--commitment",
            text(data(&issued), "commitment"),
            "--grant",
            "issue_capability",
            // Revocation is irreversible, so it must be confirmed (FA-REF-007).
            "--yes",
        ],
    );
    // Historical replay never resurrects a reader revoked on current trunk.
    for question in &questions {
        let mut args = vec!["--token", token.as_str()];
        args.extend(question.iter().copied());
        let (status, refused) = run(&fixture.book, &args);
        assert_eq!(status, 7, "{args:?}: {}", refused.render());
        assert_eq!(refused.get("book"), Some(&Json::Null));
        assert_eq!(refused.get("coordinate"), Some(&Json::Null));
    }
}

#[test]
fn functional_company_statements_keep_carrying_values_rounding_and_cold_replay() {
    let seed = 0xb7;
    let fixture = Fixture::create(Some(seed));
    let chart = fixture.file("additional-accounts.json", r#"{"accounts":[{"code":"1000","name":"Dollar cash","type":"Asset","unit":"USD"},{"code":"4500","name":"Dollar sales","type":"Revenue","unit":"USD"},{"code":"5000","name":"Euro cost","type":"Expense","unit":"EUR"}]}"#);
    ok(&fixture.book, &["chart", "import", &chart]);
    fixture.post("company-january", "2026-01-05", "100.00", 11);
    fixture.post("company-february", "2026-02-05", "200.00", 12);
    native_sale(&fixture, "dollar-january", "2026-01-06", "7.00");
    native_sale(&fixture, "dollar-february", "2026-02-06", "3.00");
    // EUR0.42 at USD1.2/EUR retains USD0.50. Rounded whole-dollar
    // operands give243-0, while exact net242.50 rounds to242: residual-1.
    let rate = fixture.rate("cost", "2026-02-07", 12);
    let cost = fixture.file("company-cost.json", &format!(r#"{{"effective_date":"2026-02-07","idempotency_key":"company-cost","legs":[{{"side":"debit","account":"5000","amount":"0.42 EUR"}},{{"side":"credit","account":"1200","amount":"0.42 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}}}"#));
    ok(
        &fixture.book,
        &["post", "--intent", &cost, "--evidence", &fixture.evidence],
    );
    activate_layout(
        &fixture,
        "balance-sheet",
        "company-balance",
        1,
        "2026-01-01",
    );
    activate_layout(
        &fixture,
        "income-statement",
        "company-income",
        1,
        "2026-01-01",
    );
    fixture.compact(seed);
    let before = head(&fixture.book);

    let balance = ok_many(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-balance",
            "--functional",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
        ],
    );
    let exact = event(&balance, "statement");
    assert_eq!(text(exact, "scope"), "single-book-functional-currency");
    assert_eq!(text(exact, "base_unit"), "USD");
    assert_eq!(
        statement_amounts(exact, "assets", "USD"),
        &[
            Json::Str("359.50 USD".into()),
            Json::Str("117.00 USD".into())
        ]
    );
    assert_eq!(
        statement_amounts(exact, "balance_check", "USD"),
        &[Json::Str("0.00 USD".into()), Json::Str("0.00 USD".into())]
    );
    let native = ok_many(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-balance",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
        ],
    );
    assert_eq!(
        statement_amounts(event(&native, "statement"), "assets", "EUR"),
        &[
            Json::Str("299.58 EUR".into()),
            Json::Str("100.00 EUR".into())
        ]
    );
    assert_eq!(
        statement_amounts(event(&native, "statement"), "assets", "USD"),
        &[Json::Str("10.00 USD".into()), Json::Str("7.00 USD".into())]
    );
    assert_eq!(
        head(&fixture.book),
        before,
        "reads never post a new valuation"
    );

    let path = fixture.dir.join("functional-company.cert");
    let original = ok_many(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--functional",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
            "--certificate-out",
            path.to_str().unwrap(),
            "--scale-digits",
            "2",
            "--rounding",
            "HalfEven",
            "--residual-line",
            "rounding",
            "--residual-label",
            "Presentation rounding",
        ],
    );
    let exact = event(&original, "statement");
    assert_eq!(
        statement_amounts(exact, "net_income", "USD"),
        &[
            Json::Str("242.50 USD".into()),
            Json::Str("117.00 USD".into())
        ]
    );
    let presented = event(&original, "functional_custom_statement");
    assert_eq!(presented.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(text(presented, "base_unit"), "USD");
    assert_eq!(text(presented, "valuation_basis"), "retained-base-amounts");
    assert_eq!(integer(presented, "divisor"), 100);
    let residual = rows(presented, "lines")
        .iter()
        .find(|line| text(line, "code") == "net_income_rounding")
        .expect("explicit functional rounding residual");
    assert_eq!(residual.get("residual"), Some(&Json::Bool(true)));
    assert_eq!(rows(residual, "amounts"), &[Json::Int(-1), Json::Int(0)]);
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.starts_with(b"fa:report-certificate:v12"));
    let decoded = fa::ReportCertificate::decode(&bytes).unwrap();
    assert_eq!(decoded.output_format(), "fa:functional-custom-statement:v1");
    assert_eq!(decoded.inputs.len(), 13);
    let fa::ReportSelection::CustomStatement(selected) = &decoded.selection else {
        panic!("custom selector")
    };
    assert!(selected.functional);
    let reference = format!("C:{}", text(event(&original, "report_certificate"), "oid"));
    assert_eq!(
        text(
            data(&ok(&fixture.book, &["certificate", "status", &reference])),
            "status"
        ),
        "Current"
    );

    let issuance = ok(
        &fixture.book,
        &[
            "statement",
            "issue",
            "--certificate",
            &reference,
            "--issued-to",
            "board",
            "--dry-run",
        ],
    );
    let issuance_path = fixture.file(
        "functional-company-issuance.plan",
        text(data(&issuance), "bytes"),
    );
    let approval = ok(
        &fixture.book,
        &[
            "approve",
            "--proposal",
            text(data(&issuance), "proposal_digest"),
            "--as",
            "issuance-controller",
            "--sign-key",
            &signing_key(&fixture.book, "issuance-controller"),
        ],
    );
    ok(
        &fixture.book,
        &[
            "statement",
            "issue",
            "--plan",
            &issuance_path,
            "--approval",
            text(data(&approval), "approval_vid"),
        ],
    );

    fixture.post("company-backdate", "2026-01-20", "10.00", 13);
    let after = ok_many(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--functional",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
            "--certify",
            "--scale-digits",
            "2",
            "--rounding",
            "HalfEven",
            "--residual-line",
            "rounding",
            "--residual-label",
            "Presentation rounding",
        ],
    );
    let after_reference = format!("C:{}", text(event(&after, "report_certificate"), "oid"));
    activate_layout(
        &fixture,
        "income-statement",
        "company-income",
        2,
        "2026-02-01",
    );
    let replay = ok_many(&fixture.book, &["replay", &reference]);
    assert_eq!(event(&replay, "statement"), exact);
    assert_eq!(event(&replay, "functional_custom_statement"), presented);
    // Issued views inherit the saved functional basis, comparative and
    // rounding without requiring the caller to reconstruct the old flags.
    for view in [
        vec!["--as-originally-reported"],
        vec!["--as-issued-to", "board"],
        vec!["--as-reported-in", &reference],
    ] {
        let original = ok_many(
            &fixture.book,
            &[
                &[
                    "statement",
                    "custom",
                    "--definition",
                    "company-income",
                    "--for",
                    "FY2026-P02",
                    "--certify",
                ][..],
                &view,
            ]
            .concat(),
        );
        assert_eq!(event(&original, "statement"), exact);
        assert_eq!(event(&original, "functional_custom_statement"), presented);
        assert_eq!(
            text(event(&original, "report_certificate"), "oid"),
            &reference[2..]
        );
    }
    let compared = ok_many(
        &fixture.book,
        &[
            "statement",
            "diff",
            "--before-certificate",
            &reference,
            "--after-certificate",
            &after_reference,
            "--functional",
            "--certify",
        ],
    );
    let diff = event(&compared, "statement_diff");
    assert_eq!(diff.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(text(diff, "base_unit"), "USD");
    let net = rows(diff, "lines")
        .iter()
        .find(|line| text(line, "code") == "net_income")
        .unwrap();
    assert_eq!(
        rows(net, "delta"),
        &[Json::Str("0.00 USD".into()), Json::Str("13.00 USD".into())]
    );
    let diff_source = event(&compared, "report_certificate");
    let comparison =
        fa::StatementDiffCertificate::decode(&unhex(text(diff_source, "bytes"))).unwrap();
    assert!(comparison.is_custom());
    assert!(comparison.uses_functional_valuations());
    assert_eq!(comparison.sources().0.canonical_bytes().unwrap(), bytes);
    let diff_reference = format!("C:{}", text(diff_source, "oid"));
    assert_eq!(
        event(
            &ok_many(&fixture.book, &["replay", &diff_reference]),
            "statement_diff"
        ),
        diff
    );
    // Saved custom functional sources select their own basis and retain
    // their original rounded layouts after a new version has been activated.
    let traced = ok_many(
        &fixture.book,
        &[
            "statement",
            "trace",
            "--from-diff",
            &diff_reference,
            "--certify",
        ],
    );
    let trace = event(&traced, "statement_trace");
    assert_eq!(trace.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(text(trace, "base_unit"), "USD");
    assert_eq!(trace.get("lines"), diff.get("lines"));
    assert_eq!(trace.get("definition_version"), Some(&Json::Int(1)));
    let trace_source = event(&traced, "report_certificate");
    assert_eq!(
        text(trace_source, "output_format"),
        "fa:functional-custom-statement-trace:v1"
    );
    let attributed =
        fa::StatementTraceCertificate::decode(&unhex(text(trace_source, "bytes"))).unwrap();
    assert!(attributed.is_custom());
    assert!(attributed.uses_functional_valuations());
    assert_eq!(
        attributed.sources().first().unwrap(),
        comparison.sources().0
    );
    assert_eq!(attributed.sources().last().unwrap(), comparison.sources().1);
    assert!(
        attributed
            .sources()
            .iter()
            .all(|source| source.selection == decoded.selection)
    );
    let trace_reference = format!("C:{}", text(trace_source, "oid"));
    let replayed = ok_many(&fixture.book, &["replay", &trace_reference, "--workpaper"]);
    assert_eq!(event(&replayed, "statement_trace"), trace);
    assert!(
        text(event(&replayed, "workpaper_exported"), "text")
            .contains("\"format\":\"fa:functional-custom-statement-trace-jsonl:v1\"")
    );
    let before = comparison.sources().0.known_at.0.to_string();
    let after = comparison.sources().1.known_at.0.to_string();
    let direct_path = fixture.dir.join("functional-company-trace.cert");
    let direct = ok_many(
        &fixture.book,
        &[
            "statement",
            "trace",
            "--definition",
            "company-income",
            "--functional",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
            "--before",
            &before,
            "--after",
            &after,
            "--certificate-out",
            direct_path.to_str().unwrap(),
            "--scale-digits",
            "2",
            "--rounding",
            "HalfEven",
            "--residual-line",
            "rounding",
            "--residual-label",
            "Presentation rounding",
        ],
    );
    assert_eq!(event(&direct, "statement_trace"), trace);
    let direct_certificate =
        fa::StatementTraceCertificate::decode(&std::fs::read(direct_path).unwrap()).unwrap();
    assert_eq!(
        direct_certificate.report_selection().unwrap(),
        decoded.selection
    );
    assert_eq!(
        text(
            data(&ok(&fixture.book, &["certificate", "status", &reference])),
            "status"
        ),
        "SupersededBy"
    );
    let historical = ok_many(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--functional",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
            "--as-known-at",
            &decoded.known_at.0.to_string(),
        ],
    );
    assert_eq!(event(&historical, "statement"), exact);
    let current = ok_many(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--functional",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
        ],
    );
    assert_eq!(
        integer(event(&current, "functional_custom_statement"), "version"),
        2
    );
    assert_eq!(
        statement_amounts(event(&current, "statement"), "net_income", "USD"),
        &[
            Json::Str("242.50 USD".into()),
            Json::Str("130.00 USD".into())
        ]
    );

    // The generic CLI export must carry both custom families through fresh
    // processes, using the old layout and journal coordinate after v2 exists.
    let native_path = fixture.dir.join("native-company.cert");
    let native_original = ok_many(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
            "--as-known-at",
            &decoded.known_at.0.to_string(),
            "--certificate-out",
            native_path.to_str().unwrap(),
        ],
    );
    let native_reference = format!(
        "C:{}",
        text(event(&native_original, "report_certificate"), "oid")
    );
    let native_certificate =
        fa::ReportCertificate::decode(&std::fs::read(&native_path).unwrap()).unwrap();
    let checkpoint = ok(
        &fixture.book,
        &["checkpoint", "create", "--grant", "witness"],
    );
    let key: [u8; 32] = unhex(text(data(&checkpoint), "public_key"))
        .try_into()
        .unwrap();
    for (family, reference, certificate) in [
        ("native", &native_reference, &native_certificate),
        ("functional", &reference, &decoded),
    ] {
        let bundle_path = fixture.dir.join(format!("{family}-company.bundle"));
        let receipt_path = fixture.dir.join(format!("{family}-company.receipt"));
        let result = ok(
            &fixture.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                reference,
                "--state",
                text(data(&checkpoint), "oid"),
                "--out",
                bundle_path.to_str().unwrap(),
                "--receipt-out",
                receipt_path.to_str().unwrap(),
            ],
        );
        assert!(text(data(&result), "verify").contains("fa-verify report"));
        let verified = fa_verify::report::verify_report_expected(
            &std::fs::read(&bundle_path).unwrap(),
            &[key],
            None,
            Some(&std::fs::read(&receipt_path).unwrap()),
            Some(&certificate.digest),
        )
        .unwrap();
        assert_eq!(verified.output, certificate.output);
        assert_eq!(verified.known_at, certificate.known_at.0);
        let custom = verified.custom_statement.unwrap();
        assert_eq!(custom.statement.definition_version, 1);
        assert_eq!(custom.functional_unit.is_some(), family == "functional");
        assert!(!custom.activation.approval_admission_verified);
        assert!(!custom.activation.definition_birth_verified);
    }
}

#[test]
fn functional_company_statement_refuses_unvalued_sources_before_certificate_retention() {
    let fixture = Fixture::new();
    let source = fixture.file("unvalued-company.json", r#"{"effective_date":"2026-02-05","idempotency_key":"unvalued-company","legs":[{"side":"debit","account":"1200","amount":"10.00 EUR"},{"side":"credit","account":"4000","amount":"10.00 EUR"}]}"#);
    ok(
        &fixture.book,
        &["post", "--intent", &source, "--evidence", &fixture.evidence],
    );
    activate_layout(
        &fixture,
        "income-statement",
        "company-income",
        1,
        "2026-01-01",
    );
    let before = head(&fixture.book);
    let output = fixture.dir.join("unvalued-company.cert");
    for certify in [false, true] {
        let mut args = vec![
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--functional",
            "--for",
            "FY2026-P02",
        ];
        if certify {
            args.extend(["--certificate-out", output.to_str().unwrap()]);
        }
        let (status, refused) = run(&fixture.book, &args);
        assert_ne!(status, 0, "{}", refused.render());
        assert_ne!(text(&refused, "event"), "statement");
        assert!(
            !output.exists(),
            "a refused report must not publish a certificate file"
        );
        assert_eq!(head(&fixture.book), before);
    }
    let native = ok_many(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--for",
            "FY2026-P02",
        ],
    );
    assert_eq!(
        statement_amounts(event(&native, "statement"), "net_income", "EUR"),
        &[Json::Str("10.00 EUR".into())]
    );
}
