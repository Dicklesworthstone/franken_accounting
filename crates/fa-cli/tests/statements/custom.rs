use super::*;

pub(super) fn event<'a>(events: &'a [Json], name: &str) -> &'a Json {
    data(
        events
            .iter()
            .find(|value| text(value, "event") == name)
            .unwrap_or_else(|| panic!("missing {name}: {events:?}")),
    )
}

pub(super) fn approved_review(
    fixture: &Fixture,
    file: &Path,
    from: &str,
    key: &str,
) -> (PathBuf, String, String) {
    let plan = fixture.dir.join(format!("{key}.plan"));
    let result = ok(
        &fixture.book,
        &[
            "statement",
            "define",
            "--file",
            file.to_str().unwrap(),
            "--from",
            from,
            "--key",
            key,
            "--plan-out",
            plan.to_str().unwrap(),
        ],
    );
    let digest = text(
        event(&result, "statement_definition_plan"),
        "proposal_digest",
    );
    let approve = |who| {
        let approved = ok(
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
        );
        text(data(&approved[0]), "approval_vid").to_string()
    };
    (
        plan,
        approve("statement-controller-a"),
        approve("statement-controller-b"),
    )
}

pub(super) fn activate(fixture: &Fixture, plan: &Path, a: &str, b: &str) -> Vec<Json> {
    ok(
        &fixture.book,
        &[
            "statement",
            "activate",
            "--plan",
            plan.to_str().unwrap(),
            "--approval",
            a,
            "--approval",
            b,
        ],
    )
}

fn layout(fixture: &Fixture, version: u32) -> PathBuf {
    let mut definition = fa::CustomStatementDefinition::from_builtin(
        &fa::StatementDefinition::embedded("income-statement").unwrap(),
    );
    definition.name = "company-income".into();
    definition.version = version;
    definition.lines[0].label = format!("Company sales v{version}");
    let path = fixture.dir.join(format!("company-income-v{version}.toml"));
    std::fs::write(&path, definition.to_toml().unwrap()).unwrap();
    path
}

fn issue(fixture: &Fixture, certificate: &str) {
    let plan = ok(
        &fixture.book,
        &[
            "statement",
            "issue",
            "--certificate",
            certificate,
            "--issued-to",
            "board",
            "--dry-run",
        ],
    );
    let plan = event(&plan, "statement_issuance_plan");
    let path = fixture.dir.join("company-issuance.plan");
    std::fs::write(&path, text(plan, "bytes")).unwrap();
    let approved = ok(
        &fixture.book,
        &[
            "approve",
            "--proposal",
            text(plan, "proposal_digest"),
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
            path.to_str().unwrap(),
            "--approval",
            text(data(&approved[0]), "approval_vid"),
        ],
    );
}

#[test]
fn approved_company_layout_certifies_rounding_and_replays_after_postings_and_new_versions() {
    let fixture = Fixture::new();
    let source = layout(&fixture, 1);
    let lint = ok(
        &fixture.book,
        &["statement", "lint", "--file", source.to_str().unwrap()],
    );
    assert_eq!(
        event(&lint, "statement_lint").get("clean"),
        Some(&Json::Bool(true))
    );
    let (plan, a, b) = approved_review(&fixture, &source, "2026-01-01", "company-v1");
    let activated = activate(&fixture, &plan, &a, &b);
    let activation = text(
        event(&activated, "statement_definition_activated"),
        "activation",
    );
    let retry = activate(&fixture, &plan, &a, &b);
    assert_eq!(
        event(&retry, "statement_definition_activated").get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        text(
            event(&retry, "statement_definition_activated"),
            "activation"
        ),
        activation
    );

    let report = ok(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
            "--certify",
            "--scale-digits",
            "3",
            "--rounding",
            "HalfEven",
            "--residual-line",
            "rounding",
            "--residual-label",
            "Presentation rounding",
        ],
    );
    let exact = event(&report, "statement").clone();
    assert_eq!(
        line(&exact, "net_income", "USD"),
        &[Json::Str("80.00 USD".into()), Json::Str("75.00 USD".into())]
    );
    let presented = event(&report, "custom_statement").clone();
    assert_eq!(presented.get("rounded"), Some(&Json::Bool(true)));
    assert_eq!(presented.get("divisor"), Some(&Json::Int(1000)));
    assert_eq!(text(&presented, "activation"), activation);
    let certificate = format!("C:{}", text(event(&report, "report_certificate"), "oid"));
    issue(&fixture, &certificate);

    fixture.post(
        "later-custom-sale",
        "2026-03-12",
        "1000",
        "4000",
        "5.00 USD",
    );
    let after = ok(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
            "--certify",
            "--scale-digits",
            "3",
            "--rounding",
            "HalfEven",
            "--residual-line",
            "rounding",
            "--residual-label",
            "Presentation rounding",
        ],
    );
    let after_certificate = format!("C:{}", text(event(&after, "report_certificate"), "oid"));
    let v2 = layout(&fixture, 2);
    let (plan2, a2, b2) = approved_review(&fixture, &v2, "2026-02-01", "company-v2");
    activate(&fixture, &plan2, &a2, &b2);
    let current = ok(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--for",
            "FY2026-P03",
            "--as-currently-stated",
            "--certify",
        ],
    );
    assert_eq!(
        event(&current, "custom_statement").get("version"),
        Some(&Json::Int(2))
    );
    assert_eq!(
        line(event(&current, "statement"), "net_income", "USD"),
        &[Json::Str("85.00 USD".into())]
    );
    let replay = ok(&fixture.book, &["replay", &certificate]);
    assert_eq!(event(&replay, "statement"), &exact);
    assert_eq!(event(&replay, "custom_statement"), &presented);
    // The saved question includes its comparative and presentation. Leaving
    // those flags out inherits them, including after v2 became active.
    let command = [
        "statement",
        "custom",
        "--definition",
        "company-income",
        "--for",
        "FY2026-P03",
    ];
    for view in [
        vec!["--as-originally-reported"],
        vec!["--as-issued-to", "board"],
        vec!["--as-reported-in", &certificate],
    ] {
        let original = ok(
            &fixture.book,
            &[&command[..], &view, &["--certify"]].concat(),
        );
        assert_eq!(event(&original, "statement"), &exact);
        assert_eq!(event(&original, "custom_statement"), &presented);
        assert_eq!(
            text(event(&original, "report_certificate"), "oid"),
            text(event(&report, "report_certificate"), "oid"),
            "the issued certificate is preserved, not regenerated"
        );
    }
    for mismatch in [
        vec!["--compare", "FY2026-P01"],
        vec!["--functional"],
        vec![
            "--scale-digits",
            "2",
            "--rounding",
            "HalfEven",
            "--residual-line",
            "rounding",
            "--residual-label",
            "Presentation rounding",
        ],
    ] {
        let (exit, events, _) = run(
            &fixture.book,
            &[
                &command[..],
                &["--as-reported-in", &certificate, "--certify"],
                &mismatch,
            ]
            .concat(),
        );
        assert_eq!(exit, 8, "{events:?}");
        assert_eq!(
            events.len(),
            1,
            "no statement or certificate before refusal"
        );
        assert_eq!(text(&events[0], "event"), "error");
    }
    // Both source certificates survive an unrelated later activation.
    // Their exact financial differences never use rounded displayed cells.
    let compared = ok(
        &fixture.book,
        &[
            "statement",
            "diff",
            "--before-certificate",
            &certificate,
            "--after-certificate",
            &after_certificate,
            "--definition",
            "company-income",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
            "--certify",
        ],
    );
    let diff = event(&compared, "statement_diff");
    let net = array(diff, "lines")
        .iter()
        .find(|line| text(line, "code") == "net_income" && text(line, "unit") == "USD")
        .unwrap();
    assert_eq!(
        array(net, "delta"),
        &[Json::Str("5.00 USD".into()), Json::Str("0.00 USD".into())]
    );
    let saved = event(&compared, "report_certificate");
    let decoded = fa::StatementDiffCertificate::decode(&unhex(text(saved, "bytes"))).unwrap();
    assert!(decoded.is_custom());
    assert_eq!(decoded.sources().0.selection, decoded.sources().1.selection);
    assert_eq!(hex(&decoded.sources().0.digest), &certificate[2..]);
    assert_eq!(hex(&decoded.sources().1.digest), &after_certificate[2..]);
    let diff_reference = format!("C:{}", text(saved, "oid"));
    assert_eq!(
        event(
            &ok(&fixture.book, &["replay", &diff_reference]),
            "statement_diff"
        ),
        diff
    );
    let current_certificate = format!("C:{}", text(event(&current, "report_certificate"), "oid"));
    let (exit, events, _) = run(
        &fixture.book,
        &[
            "statement",
            "diff",
            "--before-certificate",
            &certificate,
            "--after-certificate",
            &current_certificate,
            "--certify",
        ],
    );
    assert_eq!(
        exit, 8,
        "a changed layout cannot be compared silently: {events:?}"
    );
    assert_eq!(events.len(), 1);
    let traced = ok(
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
    assert_eq!(trace.get("lines"), diff.get("lines"));
    assert_eq!(trace.get("after_known_at"), diff.get("after_known_at"));
    assert_eq!(trace.get("definition_version"), Some(&Json::Int(1)));
    let trace_source = event(&traced, "report_certificate");
    assert_eq!(
        text(trace_source, "output_format"),
        "fa:custom-statement-trace:v1"
    );
    let attributed =
        fa::StatementTraceCertificate::decode(&unhex(text(trace_source, "bytes"))).unwrap();
    assert!(attributed.is_custom());
    assert_eq!(attributed.sources().first().unwrap(), decoded.sources().0);
    assert_eq!(attributed.sources().last().unwrap(), decoded.sources().1);
    assert_eq!(
        attributed.sources().len() as u64,
        decoded.sources().1.known_at.0 - decoded.sources().0.known_at.0 + 1
    );
    let trace_reference = format!("C:{}", text(trace_source, "oid"));
    let replayed = ok(&fixture.book, &["replay", &trace_reference, "--workpaper"]);
    assert_eq!(event(&replayed, "statement_trace"), trace);
    assert!(
        text(event(&replayed, "workpaper_exported"), "text")
            .contains("\"format\":\"fa:custom-statement-trace-jsonl:v1\"")
    );

    // Direct selection resolves v1 at BEFORE, even though v2 is active now.
    // It asks the same complete question and keeps exact unrounded deltas.
    let before = decoded.sources().0.known_at.0.to_string();
    let after = decoded.sources().1.known_at.0.to_string();
    let direct_args = [
        "statement",
        "trace",
        "--definition",
        "company-income",
        "--for",
        "FY2026-P03",
        "--compare",
        "FY2026-P02",
        "--before",
        &before,
        "--after",
        &after,
        "--scale-digits",
        "3",
        "--rounding",
        "HalfEven",
        "--residual-line",
        "rounding",
        "--residual-label",
        "Presentation rounding",
    ];
    let direct = ok(&fixture.book, &direct_args);
    assert_eq!(event(&direct, "statement_trace"), trace);
    assert_eq!(direct[0].get("certificate"), Some(&Json::Null));
    for (mismatch, expected_exit) in [
        (vec!["--definition", "another-layout"], 8),
        (vec!["--for", "FY2026-P01"], 8),
        (vec!["--functional"], 8),
        (vec!["--max-publications", "1"], 3),
        (vec!["--rounding", "HalfEven"], 2),
        (vec!["--unit", "EUR"], 2),
        (vec!["--from", "2020-01-01", "--to", "2020-12-31"], 2),
        (vec!["--issuance", "3000"], 2),
        (vec!["--form", "041"], 2),
        (vec!["--dry-run"], 2),
    ] {
        let (exit, events, _) = run(
            &fixture.book,
            &[
                &[
                    "statement",
                    "trace",
                    "--from-diff",
                    &diff_reference,
                    "--certify",
                ][..],
                &mismatch,
            ]
            .concat(),
        );
        assert_eq!(exit, expected_exit, "{mismatch:?}: {events:?}");
        assert_eq!(events.len(), 1, "no partial trace or certificate");
        assert_eq!(text(&events[0], "event"), "error");
    }
    let fa::ReportSelection::CustomStatement(question) = decoded.report_selection().unwrap() else {
        panic!("custom question")
    };
    let before_activation = (question.activated_at.0 - 1).to_string();
    let (exit, events, _) = run(
        &fixture.book,
        &[
            "statement",
            "trace",
            "--definition",
            "company-income",
            "--for",
            "FY2026-P03",
            "--before",
            &before_activation,
            "--after",
            &after,
            "--certify",
        ],
    );
    assert_eq!(exit, 2, "the layout must exist at BEFORE: {events:?}");
    assert_eq!(events.len(), 1);
    let status = ok(&fixture.book, &["certificate", "status", &certificate]);
    assert_eq!(
        text(event(&status, "certificate_status"), "status"),
        "SupersededBy"
    );
    ok(&fixture.book, &["verify", "projections"]);
}

#[test]
fn company_activation_refuses_single_approval_and_an_unmapped_chart() {
    let fixture = Fixture::new();
    let source = layout(&fixture, 1);
    let (plan, a, b) = approved_review(&fixture, &source, "2026-01-01", "approval-check");
    let (exit, refused, _) = run(
        &fixture.book,
        &[
            "statement",
            "activate",
            "--plan",
            plan.to_str().unwrap(),
            "--approval",
            &a,
        ],
    );
    assert_eq!(exit, 7, "{refused:?}");
    let (exit, missing, _) = run(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--for",
            "FY2026-P03",
        ],
    );
    assert_eq!(exit, 2, "{missing:?}");
    activate(&fixture, &plan, &a, &b);

    let mut bad =
        fa::CustomStatementDefinition::from_toml(&std::fs::read_to_string(&source).unwrap())
            .unwrap();
    let fa::CustomLineSource::AccountSet { expr, .. } = &mut bad.lines[0].source else {
        panic!("revenue mapping")
    };
    *expr = fa::AccountSetExpr::AccountCodes(vec!["4000".into()]);
    let unmapped = fixture.dir.join("unmapped-company.toml");
    std::fs::write(&unmapped, bad.to_toml().unwrap()).unwrap();
    let lint = ok(
        &fixture.book,
        &["statement", "lint", "--file", unmapped.to_str().unwrap()],
    );
    assert_eq!(
        event(&lint, "statement_lint").get("clean"),
        Some(&Json::Bool(false))
    );
    assert_eq!(
        array(event(&lint, "statement_lint"), "unmapped_leaves"),
        &[Json::Str("4100".into())]
    );
    let (exit, refused, _) = run(
        &fixture.book,
        &[
            "statement",
            "define",
            "--file",
            unmapped.to_str().unwrap(),
            "--from",
            "2026-02-01",
            "--key",
            "unmapped",
        ],
    );
    // FA-REF-100 STRUCTURE exits usage, as refusal_catalog.toml registers it
    // (d83f19076 aligned statement_definition's `invalid()` to it).
    assert_eq!(exit, 2, "{refused:?}");
}

#[test]
fn company_statement_template_and_explicit_rounding_options_are_reachable() {
    let fixture = Fixture::new();
    for name in fa::statements::LINTABLE_DEFINITIONS {
        let result = ok(
            &fixture.book,
            &["statement", "template", "--definition", name],
        );
        let template = event(&result, "statement_definition_template");
        assert_eq!(text(template, "definition"), *name);
        let definition = fa::CustomStatementDefinition::from_toml(text(template, "source"));
        assert_eq!(definition.unwrap().name, *name);
    }
    let (exit, errors, _) = run(
        &fixture.book,
        &["statement", "template", "--definition", "balance"],
    );
    assert_eq!(exit, 2, "{errors:?}");
    let message = text(data(&errors[0]), "message");
    assert!(
        message.contains("us_gaap_small_company_balance_sheet"),
        "the refusal lists what a layout can start from: {message}"
    );
    let (exit, errors, _) = run(
        &fixture.book,
        &[
            "statement",
            "custom",
            "--definition",
            "company-income",
            "--for",
            "FY2026-P03",
            "--branch",
            "unsupported-branch",
        ],
    );
    assert_eq!(exit, 2, "{errors:?}");
    let (exit, errors, _) = run(
        &fixture.book,
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--scale-digits",
            "3",
        ],
    );
    assert_eq!(exit, 2, "{errors:?}");
}

/// A company takes the shipped small-company balance sheet, which places
/// accounts by the roles they hold, as a layout of its own. A role assigned
/// late moves the account on the next statement; the statement certified
/// before it still replays and still verifies without the book.
#[test]
fn a_company_layout_by_role_is_certified_and_verifies_offline_after_a_role_changes() {
    let fixture = Fixture::new();
    let file = |name: &str| fixture.dir.join(name).to_str().unwrap().to_string();
    let template = ok(
        &fixture.book,
        &[
            "statement",
            "template",
            "--definition",
            "us_gaap_small_company_balance_sheet",
        ],
    );
    let source = text(event(&template, "statement_definition_template"), "source").replacen(
        "name = \"us_gaap_small_company_balance_sheet\"",
        "name = \"company-balance\"",
        1,
    );
    let source_path = file("company-balance.toml");
    std::fs::write(&source_path, source).unwrap();
    let lint = || {
        let events = ok(
            &fixture.book,
            &["statement", "lint", "--file", &source_path],
        );
        event(&events, "statement_lint").clone()
    };

    // The chart assigns no role yet.
    assert_eq!(lint().get("clean"), Some(&Json::Bool(false)));
    let (exit, refused, _) = run(
        &fixture.book,
        &[
            "statement",
            "define",
            "--file",
            &source_path,
            "--from",
            "2026-01-01",
            "--key",
            "by-role-early",
        ],
    );
    assert_eq!(exit, 2, "{refused:?}");
    let refusal = data(&refused[0]);
    assert!(
        text(refusal, "message").contains("no account of this chart has a role"),
        "{refusal:?}"
    );
    assert!(
        text(refusal, "fix").contains("fa chart role"),
        "{refusal:?}"
    );

    // The yen account is forgotten: the lint shows it among other assets.
    let assign = |account: &str, role: &str| {
        let events = ok(&fixture.book, &["chart", "role", account, role]);
        let role = event(&events, "account_role_recorded").get("role").unwrap();
        text(role, "control_entry").to_string()
    };
    assign("1000", "cash");
    assign("3000", "contributed_capital");
    let linted = lint();
    assert_eq!(linted.get("clean"), Some(&Json::Bool(true)), "{linted:?}");
    let absorbed: Vec<(&str, &str)> = array(&linted, "absorbed")
        .iter()
        .map(|row| (text(row, "account"), text(row, "line")))
        .collect();
    assert_eq!(absorbed, [("1100", "other_assets")]);

    let (plan, a, b) = approved_review(
        &fixture,
        Path::new(&source_path),
        "2026-01-01",
        "company-balance",
    );
    activate(&fixture, &plan, &a, &b);
    let certify = || {
        ok(
            &fixture.book,
            &[
                "statement",
                "custom",
                "--definition",
                "company-balance",
                "--for",
                "FY2026-P03",
                "--certify",
            ],
        )
    };
    let shows = |statement: &Json, rows: &[(&str, &str, &str)]| {
        for (code, unit, amount) in rows {
            assert_eq!(
                line(statement, code, unit),
                &[Json::Str((*amount).into())],
                "{code}"
            );
        }
    };
    let first = certify();
    let original = event(&first, "statement");
    shows(
        original,
        &[
            ("cash", "USD", "355.00 USD"),
            ("common_stock", "USD", "200.00 USD"),
            ("retained_earnings", "USD", "155.00 USD"),
            ("total_assets", "USD", "355.00 USD"),
            ("cash", "JPY", "0 JPY"),
            ("other_assets", "JPY", "89 JPY"),
            ("total_assets", "JPY", "89 JPY"),
        ],
    );
    let oid = text(event(&first, "report_certificate"), "oid");
    let status = |oid: &str| {
        let events = ok(&fixture.book, &["certificate", "status", oid]);
        let status = data(&events[0]);
        let later: Vec<String> = array(status, "later_entries")
            .iter()
            .map(|entry| entry.as_str().unwrap().to_string())
            .collect();
        (text(status, "status").to_string(), later)
    };
    assert_eq!(status(oid), ("Current".to_string(), Vec::new()));

    let control = assign("1100", "cash");
    assert_eq!(status(oid), ("SupersededBy".to_string(), vec![control]));
    let certificate = format!("C:{oid}");
    let replayed = ok(&fixture.book, &["replay", &certificate]);
    assert_eq!(event(&replayed, "statement"), original);
    let second = certify();
    shows(
        event(&second, "statement"),
        &[
            ("cash", "USD", "355.00 USD"),
            ("cash", "JPY", "89 JPY"),
            ("other_assets", "JPY", "0 JPY"),
            ("total_assets", "JPY", "89 JPY"),
        ],
    );
    let later = text(event(&second, "report_certificate"), "oid");
    let compared = ok(
        &fixture.book,
        &[
            "statement",
            "diff",
            "--before-certificate",
            &certificate,
            "--after-certificate",
            &format!("C:{later}"),
            "--certify",
        ],
    );
    let difference = text(event(&compared, "report_certificate"), "oid");

    // The recipient has the book's later role change in the bundle's journal,
    // and still reads each statement by the roles held when it was made.
    ok(
        &fixture.book,
        &["checkpoint", "create", "--grant", "witness"],
    );
    for (name, oid) in [("first", oid), ("second", later), ("diff", difference)] {
        let bundle = file(&format!("{name}.fab"));
        let receipt = file(&format!("{name}.receipt"));
        let produced = ok(
            &fixture.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                &format!("C:{oid}"),
                "--out",
                &bundle,
                "--receipt-out",
                &receipt,
            ],
        );
        let produced = event(&produced, "bundle_produced");
        let mut argv = [
            "report",
            &bundle,
            "--key",
            text(produced, "checkpoint_public_key"),
            "--receipt",
            &receipt,
            "--json",
        ]
        .map(str::to_string)
        .to_vec();
        if let Some((_, expected)) = text(produced, "verify").split_once("--expect ") {
            argv.push("--expect".to_string());
            argv.extend(expected.split_whitespace().map(str::to_string));
        }
        let offline = fa_verify::cli::run(&argv, &|file| std::fs::read(file));
        assert_eq!(
            offline.exit, 0,
            "{name}: {}{}",
            offline.stdout, offline.stderr
        );
    }
}

#[test]
fn pinned_custom_statement_reads_at_prefix_and_refuses_head_scope_and_certify_pre_stamp() {
    let fixture = Fixture::new();
    ok(&fixture.book, &["period", "open", "FY2026-P04"]);
    let source = layout(&fixture, 1);
    let (plan, a, b) = approved_review(&fixture, &source, "2026-01-01", "w24-custom-layout");
    activate(&fixture, &plan, &a, &b);

    let post_sale = |key: &str, date: &str, amount: &str| {
        let path = fixture.dir.join(format!("{key}.json"));
        std::fs::write(
            &path,
            format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
            ),
        )
        .unwrap();
        ok(
            &fixture.book,
            &[
                "post",
                "--intent",
                path.to_str().unwrap(),
                "--evidence",
                &fixture.evidence,
            ],
        )
        .into_iter()
        .next()
        .unwrap()
    };
    let int_field = |value: &Json, key: &str| match value.get(key) {
        Some(Json::Int(n)) => *n,
        other => panic!("missing int {key}: {other:?} in {value:?}"),
    };
    let run_in = |args: &[&str]| -> (i32, Vec<Json>, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&fixture.dir)
            .args(["--book", "book"])
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .expect("run fa");
        let text_out = String::from_utf8(output.stdout).expect("UTF-8 stdout");
        let reg = fa_cli::verbs::registry().expect("verb registry");
        let events = text_out
            .lines()
            .map(|line| {
                reg.check_line(line)
                    .unwrap_or_else(|error| panic!("args={args:?}: {error:?}\n{line}"));
                json::parse(line).expect("robot JSON")
            })
            .collect();
        (
            output.status.code().unwrap_or(-1),
            events,
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let head = || {
        let (_, events, _) = run_in(&["book", "info"]);
        int_field(events[0].get("coordinate").unwrap(), "known_at")
    };
    let issue = |holder: &str, ops: &[&str], scope: &[&str]| -> String {
        let token = format!("{holder}.token");
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            "human",
            "--out",
            token.as_str(),
            "--grant",
            "issue_capability",
        ];
        for op in ops {
            args.extend(["--op", *op, "--grant", *op]);
        }
        args.extend_from_slice(scope);
        let (exit, events, stderr) = run_in(&args);
        assert_eq!(exit, 0, "issue {holder}: {events:?}\n{stderr}");
        token
    };
    let refused_unstamped = |args: &[&str], expected_msg: &str| {
        let (exit, events, stderr) = run_in(args);
        assert_eq!(exit, 7, "args={args:?}\n{events:?}\n{stderr}");
        assert_eq!(events.len(), 1, "args={args:?}\n{events:?}");
        let event = &events[0];
        assert_eq!(text(event, "event"), "error");
        assert_eq!(text(data(event), "refusal_id"), "FA-REF-011");
        assert!(
            text(data(event), "message").contains(expected_msg),
            "args={args:?}: expected `{expected_msg}` in {event:?}"
        );
        assert_eq!(
            event.get("book"),
            Some(&Json::Null),
            "args={args:?}\n{event:?}"
        );
        assert_eq!(
            event.get("coordinate"),
            Some(&Json::Null),
            "args={args:?}\n{event:?}"
        );
    };

    let march = post_sale("w24-custom-mar", "2026-03-10", "50.00");
    let pin = int_field(data(&march), "recorded_at");
    let pin_text = pin.to_string();
    let past_pin = (pin + 1).to_string();
    post_sale("w24-custom-apr", "2026-04-10", "75.00");

    let pinned = issue(
        "w24-custom-pinned",
        &["read"],
        &["--known-at-most", &pin_text],
    );
    let pinned_producer = issue(
        "w24-custom-pinned-producer",
        &["read", "produce"],
        &["--known-at-most", &pin_text],
    );
    let march_only = issue(
        "w24-custom-march-only",
        &["read", "produce"],
        &["--period", "FY2026-P03"],
    );
    let through_march = issue(
        "w24-custom-through",
        &["read"],
        &["--effective-through", "2026-03-31"],
    );
    let cash_only = issue("w24-custom-cash", &["read"], &["--account", "1000"]);
    let readonly_whole = issue("w24-custom-readonly", &["read"], &[]);

    // 1. Positive proof: a `known_at_most`-pinned reader evaluates the approved custom statement
    //    at `--as-known-at <pin>` with exact owner parity and `coordinate.known_at == pin`
    //    on both emitted events (`statement` and `custom_statement`).
    let custom_at_pin = [
        "statement",
        "custom",
        "--definition",
        "company-income",
        "--for",
        "FY2026-P03",
        "--as-known-at",
        pin_text.as_str(),
    ];
    let (exit_owner, expected, stderr_owner) = run_in(&custom_at_pin);
    assert_eq!(exit_owner, 0, "{expected:?}\n{stderr_owner}");
    let mut scoped = vec!["--token", pinned.as_str()];
    scoped.extend_from_slice(&custom_at_pin);
    let (exit_scoped, actual, stderr_scoped) = run_in(&scoped);
    assert_eq!(exit_scoped, 0, "{actual:?}\n{stderr_scoped}");
    assert_eq!(actual.len(), 2, "{actual:?}");
    for (got, want) in actual.iter().zip(expected.iter()) {
        assert_eq!(int_field(got.get("coordinate").unwrap(), "known_at"), pin);
        assert_eq!(data(got), data(want));
    }

    // Even when a definition is unknown at an admitted prefix, exit-2 keeps `pin`, not HEAD.
    let (exit_missing, missing_events, _) = run_in(&[
        "--token",
        &pinned,
        "statement",
        "custom",
        "--definition",
        "no-such-layout",
        "--for",
        "FY2026-P03",
        "--as-known-at",
        &pin_text,
    ]);
    assert_eq!(exit_missing, 2, "{missing_events:?}");
    assert_eq!(
        int_field(missing_events[0].get("coordinate").unwrap(), "known_at"),
        pin
    );

    // 2. Negative pre-stamp + zero-AccessEvent proofs for HEAD, past-pin, and scope caveats.
    let settled = head();
    let base = [
        "statement",
        "custom",
        "--definition",
        "company-income",
        "--for",
        "FY2026-P03",
    ];
    for suffix in [
        vec![],
        vec!["--as-known-at", "HEAD"],
        vec!["--as-known-at", past_pin.as_str()],
    ] {
        let mut argv = vec!["--token", pinned.as_str()];
        argv.extend_from_slice(&base);
        argv.extend_from_slice(&suffix);
        refused_unstamped(&argv, "`known_at`");
    }
    for (token, caveat) in [
        (march_only.as_str(), "`periods`"),
        (through_march.as_str(), "`effective`"),
        (cash_only.as_str(), "`accounts`"),
    ] {
        let mut argv = vec!["--token", token];
        argv.extend_from_slice(&base);
        refused_unstamped(&argv, caveat);
    }

    // 3. Certification retention guards: pinned producer and readonly token refuse pre-stamp,
    //    publish no AccessEvent, and create no `--certificate-out` file.
    for (token, extra, out_name, expected_msg) in [
        (
            readonly_whole.as_str(),
            vec![
                "--certify",
                "--certificate-out",
                "denied-custom-readonly.bin",
            ],
            "denied-custom-readonly.bin",
            "produce",
        ),
        (
            pinned_producer.as_str(),
            vec![
                "--as-known-at",
                pin_text.as_str(),
                "--certify",
                "--certificate-out",
                "denied-custom-pinned.bin",
            ],
            "denied-custom-pinned.bin",
            "`known_at`",
        ),
    ] {
        let mut argv = vec!["--token", token];
        argv.extend_from_slice(&base);
        argv.extend_from_slice(&extra);
        refused_unstamped(&argv, expected_msg);
        assert!(
            !fixture.dir.join(out_name).exists(),
            "refused custom statement certification must not create {out_name}"
        );
    }
    assert_eq!(
        head(),
        settled,
        "refused custom statement reads and certifications must publish no AccessEvent"
    );
}

/// fa-caud: a comparison of two certified company statements across the
/// registration of a currency verifies offline on the custom path. The
/// bundle carries the earlier statement's units document, and the earlier
/// company statement lists one unit fewer.
#[test]
fn a_company_statement_diff_across_a_registered_currency_verifies_offline() {
    let fixture = Fixture::new();
    let (plan, a, b) = approved_review(&fixture, &layout(&fixture, 1), "2026-01-01", "company-sgd");
    activate(&fixture, &plan, &a, &b);
    let certify = || {
        let events = ok(
            &fixture.book,
            &[
                "statement",
                "custom",
                "--definition",
                "company-income",
                "--for",
                "FY2026-P03",
                "--certify",
            ],
        );
        format!("C:{}", text(event(&events, "report_certificate"), "oid"))
    };
    fixture.post("before-sgd", "2026-03-12", "6000", "1000", "40.00 USD");
    let before = certify();
    ok(
        &fixture.book,
        &[
            "unit",
            "add",
            "SGD",
            "--scale",
            "2",
            "--kind",
            "currency",
            "--iso-code",
            "702",
        ],
    );
    fixture.post("after-sgd", "2026-03-14", "1000", "4000", "17.00 USD");
    let after = certify();
    let compared = ok(
        &fixture.book,
        &[
            "statement",
            "diff",
            "--before-certificate",
            &before,
            "--after-certificate",
            &after,
            "--certify",
        ],
    );
    let oid = text(event(&compared, "report_certificate"), "oid").to_string();

    ok(
        &fixture.book,
        &["checkpoint", "create", "--grant", "witness"],
    );
    let comparison = verified_offline(&fixture, "diff", &oid, 1);
    assert!(comparison.custom.is_some(), "{comparison:?}");
    let (_, minor) = produced_bundle(&fixture, "diff", &oid);
    assert_eq!(minor & 2, 2, "minor {minor}");
    // The 17.00 USD sale after the registration.
    assert!(
        comparison
            .lines
            .iter()
            .any(|line| line.delta.first() == Some(&1_700)),
        "{:?}",
        comparison.lines
    );
}
