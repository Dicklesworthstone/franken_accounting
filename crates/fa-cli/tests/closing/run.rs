//! Actual task effects, durable restart, independent approval and safe retry.

use super::*;

const PERIOD: &str = "FY2026-P12";
const PREPARER: &str = "close-task-preparer";
const CONTROLLER: &str = "close-task-controller";

fn append(f: &Fixture, draft: &str, key: &str, amount: &str) {
    let path = write(
        &f.dir,
        &format!("{key}.json"),
        &format!(
            r#"{{"effective_date":"2026-12-30","description":"Reviewed close expense","idempotency_key":"{key}","evidence":["{}"],"legs":[{{"side":"debit","account":"6000","amount":"{amount} USD"}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#,
            f.evidence,
        ),
    );
    ok(
        &f.book,
        &["draft", "plan", draft, "--intent", &path, "--as", PREPARER],
    );
}

fn reviewed_draft(f: &Fixture, draft: &str, amount: &str) -> String {
    ok(&f.book, &["draft", "new", draft, "--as", PREPARER]);
    append(f, draft, &format!("{draft}-entry"), amount);
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&f.book)
        .args([
            "close",
            "dry-run",
            "--draft",
            draft,
            "--period",
            PERIOD,
            "--certify",
            "--json",
        ])
        .env_remove("FA_BOOK")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let events: Vec<Json> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            fa_cli::verbs::registry().unwrap().check_line(line).unwrap();
            json::parse(line).unwrap()
        })
        .collect();
    let certificate = events
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .unwrap();
    format!("C:{}", text(certificate, "oid"))
}

fn status(f: &Fixture, name: &str) -> Json {
    get(&ok(&f.book, &["close", "status", "--run", name]), "run").clone()
}

fn task<'a>(view: &'a Json, id: &str) -> &'a Json {
    get(view, "tasks")
        .as_arr()
        .unwrap()
        .iter()
        .find(|task| text(task, "id") == id)
        .unwrap()
}

#[test]
fn expanded_close_graph_publishes_128_tasks_and_refuses_invalid_graphs_atomically() {
    let f = Fixture::new(false);
    let definition = |count: usize, id_bytes: usize, first_dependency: Option<&str>| {
        let ids: Vec<_> = (0..count)
            .map(|index| format!("t{index:03}{}", "x".repeat(id_bytes - 4)))
            .collect();
        let tasks: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(index, id)| {
                let dependency = if index == 0 {
                    first_dependency.map(str::to_string)
                } else {
                    Some(ids[index - 1].clone())
                };
                let dependencies = dependency
                    .map(|dependency| format!("[\"{dependency}\"]"))
                    .unwrap_or_else(|| "[]".to_string());
                let action = if index + 1 == count {
                    r#""transition":"close""#.to_string()
                } else {
                    format!(r#""verify_bank_reconciliation":"D:{:064x}""#, index + 1)
                };
                format!(r#"{{"id":"{id}","depends_on":{dependencies},{action}}}"#)
            })
            .collect();
        format!("[{}]", tasks.join(","))
    };
    let before = head(&f.book);
    for (name, source, expected) in [
        (
            "too-many",
            definition(129, 4, None),
            "max_close_run_tasks=128",
        ),
        (
            "too-large",
            definition(128, 128, None),
            "max_close_run_bytes=12288",
        ),
        (
            "cyclic",
            definition(128, 4, Some("t127")),
            "close_run.cycle",
        ),
        (
            "missing",
            definition(128, 4, Some("absent")),
            "close_run.unknown_dependency",
        ),
    ] {
        let path = write(&f.dir, &format!("{name}.json"), &source);
        let (code, refusal) = run(
            &f.book,
            &[
                "close",
                "start",
                "--run",
                "expanded",
                "--period",
                PERIOD,
                "--tasks",
                &path,
                "--as",
                CONTROLLER,
                "--grant",
                "reconcile",
            ],
        );
        assert_eq!(code, 2, "{name}: {}", refusal.render());
        assert!(
            refusal.render().contains(expected),
            "{name}: {}",
            refusal.render()
        );
        assert_eq!(
            head(&f.book),
            before,
            "{name}: no partial graph or opening entry"
        );
    }

    // Declaring future reconciliation checkpoints is supported. No task may
    // claim completion until its exact manifest has native reconciliation.
    let path = write(&f.dir, "expanded.json", &definition(128, 4, None));
    let args = [
        "close",
        "start",
        "--run",
        "expanded",
        "--period",
        PERIOD,
        "--tasks",
        &path,
        "--as",
        CONTROLLER,
        "--grant",
        "reconcile",
    ];
    let opened = ok(&f.book, &args);
    let view = get(&opened, "run");
    let tasks = get(view, "tasks").as_arr().unwrap();
    assert_eq!(tasks.len(), 128);
    assert_eq!(get(view, "complete"), &Json::Bool(false));
    for (index, task) in tasks.iter().enumerate() {
        assert_eq!(get(task, "ready"), &Json::Bool(index == 0));
        assert_eq!(get(task, "completion"), &Json::Null);
    }
    assert_eq!(head(&f.book), before + 1);
    assert_eq!(
        &status(&f, "expanded"),
        view,
        "status survives a fresh process"
    );
    let retry = ok(&f.book, &args);
    assert_eq!(get(&retry, "run"), view);
    assert_eq!(
        head(&f.book),
        before + 1,
        "exact declaration retry adds nothing"
    );
}

#[test]
fn close_start_resolves_an_inline_statement_package_against_the_book() {
    let f = Fixture::new(false);
    let (code, refusal) = run(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "auditor-package",
            "--period",
            PERIOD,
            "--tasks",
            r#"{"statement_package":"auditor","transition":"close"}"#,
            "--as",
            CONTROLLER,
        ],
    );
    assert_eq!(code, 3, "{}", refusal.render());
    assert!(refusal.render().contains("FA-REF-173"));
    assert!(refusal.render().contains("balance-sheet"));
}

#[test]
fn close_statement_package_includes_approved_company_layouts_through_the_binary() {
    let f = Fixture::new(false);
    let mut definition = fa::CustomStatementDefinition::from_builtin(
        &fa::StatementDefinition::embedded("income-statement").unwrap(),
    );
    definition.name = "company-income".into();
    definition.title = "Company income package".into();
    let source = write(
        &f.dir,
        "company-income.toml",
        &definition.to_toml().unwrap(),
    );
    let definition_plan = f.dir.join("company-definition.plan").display().to_string();
    let plan = ok(
        &f.book,
        &[
            "statement",
            "define",
            "--file",
            &source,
            "--from",
            "2026-01-01",
            "--key",
            "company-definition",
            "--plan-out",
            &definition_plan,
        ],
    );
    let approve = |who: &str, digest: &str| {
        let approved = ok(
            &f.book,
            &[
                "approve",
                "--proposal",
                digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(&f.book, who),
            ],
        );
        text(&approved, "approval_vid").to_string()
    };
    let digest = text(&plan, "proposal_digest");
    let first = approve("package-layout-controller-a", digest);
    let second = approve("package-layout-controller-b", digest);
    ok(
        &f.book,
        &[
            "statement",
            "activate",
            "--plan",
            &definition_plan,
            "--approval",
            &first,
            "--approval",
            &second,
        ],
    );
    f.post("company-package-sale", "1000", "4000", "123.45");

    let issue = |name: &str| {
        let mut args = vec!["statement"];
        if name == "company-income" {
            args.extend(["custom", "--definition", name]);
        } else {
            args.push(name);
        }
        args.extend(["--for", PERIOD, "--certify"]);
        let events = close_events(&f, &args);
        let certificate = events
            .iter()
            .find(|event| text(event, "event") == "report_certificate")
            .unwrap();
        let digest = text(certificate, "oid");
        let plan = ok(
            &f.book,
            &[
                "statement",
                "issue",
                "--certificate",
                digest,
                "--issued-to",
                "auditor",
                "--dry-run",
                "--as",
                CONTROLLER,
            ],
        );
        let plan_file = write(&f.dir, &format!("issue-{name}.plan"), text(&plan, "bytes"));
        let approval = approve(
            "package-issuance-controller",
            text(&plan, "proposal_digest"),
        );
        ok(
            &f.book,
            &[
                "statement",
                "issue",
                "--plan",
                &plan_file,
                "--approval",
                &approval,
                "--as",
                CONTROLLER,
            ],
        );
        let exact = events
            .iter()
            .find(|event| text(event, "event") == "statement")
            .unwrap();
        get(exact, "lines").clone()
    };
    issue("balance-sheet");
    issue("income-statement");
    let start = [
        "close",
        "start",
        "--run",
        "company-package",
        "--period",
        PERIOD,
        "--tasks",
        r#"{"statement_package":"auditor","transition":"close","include_active_definitions":true}"#,
        "--as",
        CONTROLLER,
    ];
    let before = head(&f.book);
    let (exit, refusal) = run(&f.book, &start);
    assert_eq!(exit, 3, "{}", refusal.render());
    assert!(refusal.render().contains("FA-REF-173"));
    assert!(refusal.render().contains("company-income"));
    assert_eq!(head(&f.book), before);

    let original_company_lines = issue("company-income");
    let opened = ok(&f.book, &start);
    let original = get(&opened, "run").clone();
    assert_eq!(get(&original, "tasks").as_arr().unwrap().len(), 4);
    let selected = task(&original, "definition:company-income");
    assert_eq!(text(selected, "kind"), "require-current-statement-issuance");
    assert_eq!(integer(selected, "issuance_ordinal"), 3);
    assert_eq!(
        get(task(&original, "finish"), "depends_on"),
        &Json::Arr(
            [
                "balance-sheet",
                "definition:company-income",
                "income-statement"
            ]
            .into_iter()
            .map(|s| Json::Str(s.into()))
            .collect()
        ),
    );
    let review = combined_certificate(&f, "company-package");
    close_events(
        &f,
        &[
            "close",
            "run",
            "--run",
            "company-package",
            "--rehearsal",
            &review,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    let progress = status(&f, "company-package");
    assert_ne!(
        get(task(&progress, "definition:company-income"), "completion"),
        &Json::Null
    );
    assert_eq!(get(task(&progress, "finish"), "completion"), &Json::Null);
    let before = head(&f.book);
    let retried = ok(&f.book, &start);
    assert_eq!(get(get(&retried, "run"), "tasks"), get(&progress, "tasks"));
    assert_eq!(head(&f.book), before);
    let package_args = [
        "close",
        "status",
        "--run",
        "company-package",
        "--package-audience",
        "auditor",
    ];
    assert_ne!(run(&f.book, &package_args).0, 0);
    let plan = f.dir.join("package-close.plan").display().to_string();
    ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "company-package",
            "--task",
            "finish",
            "--key",
            "company-package-close",
            "--reason",
            "AuditComplete",
            "--dry-run",
            "--plan-out",
            &plan,
            "--as",
            CONTROLLER,
        ],
    );
    let remaining = combined_certificate(&f, "company-package");
    ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "company-package",
            "--task",
            "finish",
            "--plan",
            &plan,
            "--rehearsal",
            &remaining,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    let terminal = head(&f.book);
    let events = close_events(&f, &package_args);
    let amounts: Vec<_> = events
        .iter()
        .filter(|event| text(event, "event") == "statement")
        .collect();
    assert_eq!(amounts.len(), 3);
    let company_report = amounts
        .iter()
        .find(|event| text(event, "name") == "company-income")
        .unwrap();
    assert_eq!(get(company_report, "lines"), &original_company_lines);
    assert!(original_company_lines.render().contains("123.45"));
    let package = events.last().unwrap();
    assert_eq!(text(package, "event"), "completed_close_statements");
    assert_eq!(integer(package, "completed_at"), terminal);
    let coordinate = get(package, "coordinate");
    assert_eq!(integer(coordinate, "known_at"), terminal);
    assert_eq!(text(coordinate, "effective"), format!("period:{PERIOD}"));
    for event in events.iter().take(events.len() - 1) {
        let coordinate = get(event, "coordinate");
        assert_eq!(integer(coordinate, "known_at"), integer(event, "known_at"));
        assert_eq!(text(coordinate, "effective"), format!("period:{PERIOD}"));
    }
    let statements = get(package, "statements").as_arr().unwrap();
    assert_eq!(statements.len(), 3);
    assert_eq!(text(&statements[1], "definition"), "company-income");
    assert_eq!(integer(&statements[1], "ordinal"), 3);
    let mut exact = package_args.to_vec();
    exact.extend(["--digest", text(package, "digest")]);
    let replayed = close_events(&f, &exact);
    assert_eq!(events, replayed);
    assert!(!text(&statements[1], "output_bytes").is_empty());
    let wrong = "00".repeat(32);
    *exact.last_mut().unwrap() = &wrong;
    assert_ne!(run(&f.book, &exact).0, 0);
    assert_eq!(head(&f.book), terminal);
}

#[test]
fn close_run_resumes_real_draft_tasks_then_closes_and_independently_locks_the_period() {
    let f = Fixture::new(false);
    f.post("source-sale", "1000", "4000", "100.00");
    let first = reviewed_draft(&f, "expense-a", "15.00");
    let second = reviewed_draft(&f, "expense-b", "5.00");
    let definition = format!(
        r#"[
        {{"id":"first","certificate":"{first}"}},
        {{"id":"second","depends_on":["first"],"certificate":"{second}"}},
        {{"id":"finish","depends_on":["second"],"transition":"close"}}
    ]"#
    );
    let started = ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "december",
            "--period",
            PERIOD,
            "--tasks",
            &definition,
            "--as",
            CONTROLLER,
        ],
    );
    let view = get(&started, "run");
    assert_eq!(get(task(view, "first"), "ready"), &Json::Bool(true));
    assert_eq!(get(task(view, "second"), "ready"), &Json::Bool(false));
    assert_eq!(get(view, "complete"), &Json::Bool(false));
    let (agent_code, agent_view) =
        closing_agent(&f, &["read"], &["close", "status", "--run", "december"]);
    assert_eq!(
        agent_code, 0,
        "an Agent reader can inspect readiness: {agent_view:?}"
    );
    assert_eq!(get(&agent_view, "run"), view);

    let step = |id: &'static str| {
        vec![
            "close", "step", "--run", "december", "--task", id, "--as", CONTROLLER, "--yes",
        ]
    };
    let before = head(&f.book);
    let (code, _) = run(&f.book, &step("second"));
    assert_ne!(code, 0, "dependency refusal must precede publication");
    assert_eq!(head(&f.book), before);
    let mut owner_step = step("first");
    owner_step[7] = PREPARER;
    assert_ne!(
        run(&f.book, &owner_step).0,
        0,
        "the draft owner cannot promote its own work"
    );
    assert_eq!(head(&f.book), before);

    let first_done = ok(&f.book, &step("first"));
    assert_eq!(get(&first_done, "already_recorded"), &Json::Bool(false));
    assert_eq!(
        head(&f.book),
        before + 1,
        "effect and receipt are one publication"
    );
    assert_eq!(
        integer(get(&first_done, "receipt"), "recorded_at"),
        before + 1
    );
    let reopened = status(&f, "december");
    assert_eq!(get(task(&reopened, "second"), "ready"), &Json::Bool(true));
    assert_eq!(
        get(task(&reopened, "first"), "completion"),
        get(&first_done, "receipt")
    );

    let retry_head = head(&f.book);
    let retry = ok(&f.book, &step("first"));
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(get(&retry, "receipt"), get(&first_done, "receipt"));
    assert_eq!(
        head(&f.book),
        retry_head,
        "restart retry creates no duplicate entry or receipt"
    );
    ok(&f.book, &step("second"));
    let reopened = status(&f, "december");
    assert_eq!(get(task(&reopened, "finish"), "ready"), &Json::Bool(true));

    let plan_path = f.dir.join("period-close.plan").display().to_string();
    let before_plan = head(&f.book);
    ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "december",
            "--task",
            "finish",
            "--key",
            "december-period-close",
            "--reason",
            "AuditComplete",
            "--dry-run",
            "--plan-out",
            &plan_path,
            "--as",
            CONTROLLER,
        ],
    );
    assert_eq!(head(&f.book), before_plan);
    let execute = [
        "close", "step", "--run", "december", "--task", "finish", "--plan", &plan_path, "--as",
        CONTROLLER, "--yes",
    ];
    // Open -> Closed has no independent approver under the native registry.
    // The workflow preserves that law instead of inventing a new requirement.
    let finished = ok(&f.book, &execute);
    assert_eq!(head(&f.book), before_plan + 1);
    assert_eq!(get(get(&finished, "run"), "complete"), &Json::Bool(true));
    assert_eq!(status(&f, "december"), get(&finished, "run").clone());
    let retried = ok(&f.book, &execute);
    assert_eq!(get(&retried, "receipt"), get(&finished, "receipt"));
    assert_eq!(head(&f.book), before_plan + 1);

    // Closed -> Locked requires an independent approval of the exact plan.
    ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "december-lock",
            "--period",
            PERIOD,
            "--tasks",
            r#"[{"id":"lock","transition":"lock"}]"#,
            "--as",
            CONTROLLER,
        ],
    );
    let lock_path = f.dir.join("period-lock.plan").display().to_string();
    let before_lock_plan = head(&f.book);
    let plan = ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "december-lock",
            "--task",
            "lock",
            "--key",
            "december-period-lock",
            "--reason",
            "AuditComplete",
            "--dry-run",
            "--plan-out",
            &lock_path,
            "--as",
            CONTROLLER,
        ],
    );
    assert_eq!(head(&f.book), before_lock_plan);
    let lock = [
        "close",
        "step",
        "--run",
        "december-lock",
        "--task",
        "lock",
        "--plan",
        &lock_path,
        "--as",
        CONTROLLER,
        "--yes",
    ];
    assert_ne!(
        run(&f.book, &lock).0,
        0,
        "Lock still requires its native independent approval"
    );
    assert_eq!(head(&f.book), before_lock_plan);
    let approval = ok(
        &f.book,
        &[
            "approve",
            "--proposal",
            text(&plan, "proposal_digest"),
            "--as",
            "close-task-auditor",
            "--sign-key",
            &signing_key(&f.book, "close-task-auditor"),
        ],
    );
    let mut approved = lock.to_vec();
    approved.extend(["--approval", text(&approval, "approval_vid")]);
    let before_close = head(&f.book);
    let finished = ok(&f.book, &approved);
    assert_eq!(head(&f.book), before_close + 1);
    assert_eq!(get(get(&finished, "run"), "complete"), &Json::Bool(true));
    assert_eq!(status(&f, "december-lock"), get(&finished, "run").clone());
    let retried = ok(&f.book, &approved);
    assert_eq!(get(&retried, "receipt"), get(&finished, "receipt"));
    assert_eq!(head(&f.book), before_close + 1);
    let periods = ok(&f.book, &["period", "list"]);
    assert!(
        get(&periods, "periods")
            .as_arr()
            .unwrap()
            .iter()
            .any(|period| { text(period, "code") == PERIOD && text(period, "state") == "Locked" })
    );
}

#[test]
fn close_run_rejects_cyclic_graphs_and_changed_reviewed_draft_sources() {
    let f = Fixture::new(false);
    let first = reviewed_draft(&f, "reviewed-a", "1.00");
    let second = reviewed_draft(&f, "reviewed-b", "2.00");
    let cyclic = format!(
        r#"[
        {{"id":"a","depends_on":["b"],"certificate":"{first}"}},
        {{"id":"b","depends_on":["a"],"certificate":"{second}"}}
    ]"#
    );
    let before = head(&f.book);
    assert_ne!(
        run(
            &f.book,
            &[
                "close", "start", "--run", "cycle", "--period", PERIOD, "--tasks", &cyclic, "--as",
                CONTROLLER
            ]
        )
        .0,
        0
    );
    assert_eq!(head(&f.book), before);
    append(&f, "reviewed-a", "unreviewed-extra", "3.00");
    let before = head(&f.book);
    let stale = format!(r#"[{{"id":"a","certificate":"{first}"}}]"#);
    assert_ne!(
        run(
            &f.book,
            &[
                "close", "start", "--run", "stale", "--period", PERIOD, "--tasks", &stale, "--as",
                CONTROLLER
            ]
        )
        .0,
        0
    );
    assert_eq!(head(&f.book), before);
}

#[test]
fn close_run_command_executes_ready_tasks_resumes_and_waits_for_native_period_review() {
    let f = Fixture::new(false);
    f.post("run-source", "1000", "4000", "100.00");
    let first = reviewed_draft(&f, "run-first", "15.00");
    let second = reviewed_draft(&f, "run-second", "5.00");
    let definition = format!(
        r#"[
        {{"id":"z-first","certificate":"{first}"}},
        {{"id":"a-second","depends_on":["z-first"],"certificate":"{second}"}},
        {{"id":"finish","depends_on":["a-second"],"transition":"close"}}
    ]"#
    );
    ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "automatic",
            "--period",
            PERIOD,
            "--tasks",
            &definition,
            "--as",
            CONTROLLER,
        ],
    );
    let before = head(&f.book);
    assert_eq!(
        run(
            &f.book,
            &["close", "run", "--run", "automatic", "--as", CONTROLLER]
        )
        .0,
        7
    );
    assert_eq!(
        head(&f.book),
        before,
        "explicit execution confirmation remains mandatory"
    );
    assert_ne!(
        run(
            &f.book,
            &[
                "close",
                "run",
                "--run",
                "automatic",
                "--task",
                "z-first",
                "--key",
                "wrong-target",
                "--reason",
                "AuditComplete",
                "--as",
                CONTROLLER,
                "--yes"
            ]
        )
        .0,
        0
    );
    assert_eq!(
        head(&f.book),
        before,
        "a wrong transition target refuses before any task publishes"
    );

    let args = [
        "close",
        "run",
        "--run",
        "automatic",
        "--as",
        CONTROLLER,
        "--yes",
    ];
    let progress = ok(&f.book, &args);
    assert_eq!(text(&progress, "event"), "close_run_progress");
    assert_eq!(text(&progress, "state"), "transition-required");
    assert_eq!(text(&progress, "pending_task"), "finish");
    let completed = get(&progress, "completed").as_arr().unwrap();
    assert_eq!(completed.len(), 2);
    assert_eq!(text(&completed[0], "task"), "z-first");
    assert_eq!(text(&completed[1], "task"), "a-second");
    assert_eq!(
        head(&f.book),
        before + 2,
        "each effect and its receipt share one transaction"
    );
    let retried = ok(&f.book, &args);
    assert!(get(&retried, "completed").as_arr().unwrap().is_empty());
    assert_eq!(get(&retried, "run"), get(&progress, "run"));
    assert_eq!(
        head(&f.book),
        before + 2,
        "reopening cannot repeat completed effects"
    );

    let plan_path = f.dir.join("automatic-close.plan").display().to_string();
    ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "automatic",
            "--task",
            "finish",
            "--key",
            "automatic-finish",
            "--reason",
            "AuditComplete",
            "--dry-run",
            "--plan-out",
            &plan_path,
            "--as",
            CONTROLLER,
        ],
    );
    let execute = [
        "close",
        "run",
        "--run",
        "automatic",
        "--task",
        "finish",
        "--plan",
        &plan_path,
        "--as",
        CONTROLLER,
        "--yes",
    ];
    let finished = ok(&f.book, &execute);
    assert_eq!(text(&finished, "state"), "complete");
    assert_eq!(get(get(&finished, "run"), "complete"), &Json::Bool(true));
    assert_eq!(get(&finished, "completed").as_arr().unwrap().len(), 1);
    let completed_head = head(&f.book);
    let final_retry = ok(&f.book, &execute);
    assert!(get(&final_retry, "completed").as_arr().unwrap().is_empty());
    assert_eq!(get(&final_retry, "run"), get(&finished, "run"));
    assert_eq!(head(&f.book), completed_head);
}

#[test]
fn close_run_command_preflights_every_draft_before_publishing_the_first_task() {
    let f = Fixture::new(false);
    let first = reviewed_draft(&f, "preflight-first", "15.00");
    let second = reviewed_draft(&f, "preflight-second", "5.00");
    let definition = format!(
        r#"[
        {{"id":"first","certificate":"{first}"}},
        {{"id":"second","depends_on":["first"],"certificate":"{second}"}}
    ]"#
    );
    ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "preflight",
            "--period",
            PERIOD,
            "--tasks",
            &definition,
            "--as",
            CONTROLLER,
        ],
    );
    append(&f, "preflight-second", "unreviewed-preflight-extra", "1.00");
    let before = head(&f.book);
    let args = [
        "close",
        "run",
        "--run",
        "preflight",
        "--as",
        CONTROLLER,
        "--yes",
    ];
    for _ in 0..2 {
        let (code, refused) = run(&f.book, &args);
        assert_ne!(
            code, 0,
            "the changed later draft must refuse the invocation"
        );
        assert_eq!(text(&refused, "event"), "error");
        let detail = get(&refused, "detail");
        assert_eq!(text(detail, "pending_task"), "second");
        assert!(get(detail, "completed").as_arr().unwrap().is_empty());
        assert_eq!(head(&f.book), before);
        let durable = status(&f, "preflight");
        assert_eq!(get(task(&durable, "first"), "completion"), &Json::Null);
        assert_eq!(get(task(&durable, "second"), "completion"), &Json::Null);
    }
}

#[test]
fn close_run_command_reports_durable_partial_progress_on_later_task_refusal() {
    let f = Fixture::new(false);
    let first = reviewed_draft(&f, "partial-first", "15.00");
    let second = reviewed_draft(&f, "partial-second", "5.00");
    let definition = format!(
        r#"[
        {{"id":"first","certificate":"{first}"}},
        {{"id":"second","depends_on":["first"],"certificate":"{second}"}}
    ]"#
    );
    ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "partial",
            "--period",
            PERIOD,
            "--tasks",
            &definition,
            "--as",
            CONTROLLER,
        ],
    );
    ok(
        &f.book,
        &[
            "close", "step", "--run", "partial", "--task", "first", "--as", CONTROLLER, "--yes",
        ],
    );
    append(&f, "partial-second", "unreviewed-extra", "1.00");
    let before = head(&f.book);
    let args = [
        "close", "run", "--run", "partial", "--as", CONTROLLER, "--yes",
    ];
    let (code, refused) = run(&f.book, &args);
    assert_ne!(code, 0, "a stopped close never reports whole-run success");
    assert_eq!(text(&refused, "event"), "error");
    let detail = get(&refused, "detail");
    assert_eq!(text(detail, "state"), "refused");
    assert_eq!(text(detail, "pending_task"), "second");
    let completed = get(detail, "completed").as_arr().unwrap();
    assert!(completed.is_empty());
    assert_eq!(head(&f.book), before);
    let durable = status(&f, "partial");
    assert_ne!(get(task(&durable, "first"), "completion"), &Json::Null);
    assert_eq!(get(task(&durable, "second"), "completion"), &Json::Null);
    assert_ne!(run(&f.book, &args).0, 0);
    assert_eq!(
        head(&f.book),
        before,
        "retry preserves exactly the first task's one effect"
    );
}

fn close_events(f: &Fixture, args: &[&str]) -> Vec<Json> {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&f.book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "args={args:?}: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            fa_cli::verbs::registry().unwrap().check_line(line).unwrap();
            json::parse(line).unwrap()
        })
        .collect()
}

fn combined_certificate(f: &Fixture, name: &str) -> String {
    let events = close_events(f, &["close", "dry-run", "--run", name, "--certify"]);
    let certificate = events
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .unwrap();
    format!("C:{}", text(certificate, "oid"))
}

fn issue_close_statement(f: &Fixture) -> String {
    let events = close_events(
        f,
        &[
            "statement",
            "income-statement",
            "--for",
            PERIOD,
            "--certify",
        ],
    );
    let certificate = events
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .unwrap();
    let digest = text(certificate, "oid").to_string();
    let plan = ok(
        &f.book,
        &[
            "statement",
            "issue",
            "--certificate",
            &digest,
            "--issued-to",
            "board",
            "--dry-run",
            "--as",
            CONTROLLER,
        ],
    );
    let path = write(&f.dir, "issued-statement.plan", text(&plan, "bytes"));
    let approval = ok(
        &f.book,
        &[
            "approve",
            "--proposal",
            text(&plan, "proposal_digest"),
            "--as",
            "issued-statement-auditor",
            "--sign-key",
            &signing_key(&f.book, "issued-statement-auditor"),
        ],
    );
    ok(
        &f.book,
        &[
            "statement",
            "issue",
            "--plan",
            &path,
            "--approval",
            text(&approval, "approval_vid"),
            "--as",
            CONTROLLER,
        ],
    );
    digest
}

fn start_issued_close(f: &Fixture) {
    let started = ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "issued-close",
            "--period",
            PERIOD,
            "--tasks",
            r#"[{"id":"issued","require_current_statement_issuance":1},{"id":"finish","depends_on":["issued"],"transition":"close"}]"#,
            "--as",
            CONTROLLER,
        ],
    );
    let issued = task(get(&started, "run"), "issued");
    assert_eq!(text(issued, "kind"), "require-current-statement-issuance");
    assert_eq!(integer(issued, "issuance_ordinal"), 1);
}

#[test]
fn issued_statement_close_requires_retained_review_and_finishes_across_restarts() {
    let f = Fixture::new(false);
    f.post("issued-source", "1000", "4000", "100.00");
    let certificate = issue_close_statement(&f);
    start_issued_close(&f);
    let before = head(&f.book);
    let report = ok(&f.book, &["close", "dry-run", "--run", "issued-close"]);
    let checked = task(&report, "issued");
    assert_eq!(text(checked, "state"), "statement-issuance-current");
    let issuance = get(checked, "statement_issuance");
    assert_eq!(text(issuance, "certificate"), certificate);
    assert_eq!(integer(issuance, "ordinal"), 1);
    assert_eq!(integer(issuance, "checked_at"), before);
    assert!(integer(issuance, "certified_at") < before);
    assert_eq!(head(&f.book), before, "rehearsal is a read");
    let review = combined_certificate(&f, "issued-close");
    let before = head(&f.book);
    let step = [
        "close",
        "step",
        "--run",
        "issued-close",
        "--task",
        "issued",
        "--as",
        CONTROLLER,
        "--yes",
    ];
    assert_ne!(
        run(&f.book, &step).0,
        0,
        "native execution requires the retained combined review"
    );
    assert_eq!(head(&f.book), before);
    let mut reviewed_step = step.to_vec();
    reviewed_step.extend(["--rehearsal", &review]);
    let done = ok(&f.book, &reviewed_step);
    assert_eq!(
        head(&f.book),
        before + 1,
        "check and receipt commit atomically"
    );
    assert_eq!(
        get(task(&status(&f, "issued-close"), "issued"), "completion"),
        get(&done, "receipt"),
    );
    let retried = ok(&f.book, &reviewed_step);
    assert_eq!(get(&retried, "already_recorded"), &Json::Bool(true));
    assert_eq!(get(&retried, "receipt"), get(&done, "receipt"));
    assert_eq!(head(&f.book), before + 1);
    let path = f.dir.join("issued-close.plan").display().to_string();
    ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "issued-close",
            "--task",
            "finish",
            "--key",
            "issued-close-finish",
            "--reason",
            "AuditComplete",
            "--dry-run",
            "--plan-out",
            &path,
            "--as",
            CONTROLLER,
        ],
    );
    let remaining = combined_certificate(&f, "issued-close");
    let finished = ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "issued-close",
            "--task",
            "finish",
            "--plan",
            &path,
            "--rehearsal",
            &remaining,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    assert_eq!(get(get(&finished, "run"), "complete"), &Json::Bool(true));
    let after = head(&f.book);
    let replay = close_events(&f, &["replay", &review]);
    let original = replay
        .iter()
        .find(|event| text(event, "event") == "close_run_rehearsal")
        .unwrap();
    assert_eq!(get(original, "tasks"), get(&report, "tasks"));
    assert_eq!(get(original, "complete_on_trunk"), &Json::Bool(false));
    assert_eq!(
        head(&f.book),
        after,
        "historical replay never repeats close effects"
    );
}

#[test]
fn issued_statement_close_rejects_offsetting_entries_even_after_checkpoint_completion() {
    let f = Fixture::new(false);
    f.post("issued-initial", "1000", "4000", "100.00");
    issue_close_statement(&f);
    start_issued_close(&f);
    let original = combined_certificate(&f, "issued-close");
    ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "issued-close",
            "--task",
            "issued",
            "--rehearsal",
            &original,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    let completion = get(task(&status(&f, "issued-close"), "issued"), "completion").clone();
    f.post("issued-later", "1000", "4000", "2.00");
    f.post("issued-offset", "4000", "1000", "2.00");
    let before = head(&f.book);
    for args in [
        vec!["close", "dry-run", "--run", "issued-close"],
        vec![
            "close",
            "step",
            "--run",
            "issued-close",
            "--task",
            "finish",
            "--key",
            "stale-issued-close",
            "--reason",
            "AuditComplete",
            "--dry-run",
            "--as",
            CONTROLLER,
        ],
    ] {
        let (code, refusal) = run(&f.book, &args);
        assert_ne!(
            code, 0,
            "offsetting source activity must invalidate the issuance: {refusal:?}"
        );
        assert_eq!(head(&f.book), before);
    }
    let view = status(&f, "issued-close");
    assert_eq!(get(task(&view, "issued"), "completion"), &completion);
    assert_eq!(get(task(&view, "finish"), "completion"), &Json::Null);
    let replay = close_events(&f, &["replay", &original]);
    assert!(
        replay
            .iter()
            .any(|event| text(event, "event") == "close_run_rehearsal")
    );
    assert_eq!(head(&f.book), before);
}

#[test]
fn combined_close_rehearsal_retains_and_replays_after_real_execution() {
    let f = Fixture::new(false);
    f.post("combined-source", "1000", "4000", "100.00");
    let first = reviewed_draft(&f, "combined-first", "15.00");
    let second = reviewed_draft(&f, "combined-second", "5.00");
    let definition = format!(
        r#"[
        {{"id":"first","certificate":"{first}"}},
        {{"id":"second","depends_on":["first"],"certificate":"{second}"}},
        {{"id":"finish","depends_on":["second"],"transition":"close"}}
    ]"#
    );
    ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "combined",
            "--period",
            PERIOD,
            "--tasks",
            &definition,
            "--as",
            CONTROLLER,
        ],
    );
    let before = head(&f.book);
    let review = ok(
        &f.book,
        &["close", "dry-run", "--run", "combined", "--period", PERIOD],
    );
    assert_eq!(text(&review, "event"), "close_run_rehearsal");
    assert_eq!(
        head(&f.book),
        before,
        "plain combined rehearsal never publishes"
    );
    assert_eq!(get(&review, "complete_on_trunk"), &Json::Bool(false));
    let rows = get(&review, "rows").as_arr().unwrap();
    let expense = rows.iter().find(|row| text(row, "code") == "6000").unwrap();
    assert_eq!(text(expense, "delta"), "20.00 USD");
    let tasks = get(&review, "tasks").as_arr().unwrap();
    assert_eq!(tasks.len(), 3);
    assert_eq!(text(&tasks[0], "state"), "rehearsed");
    assert_eq!(text(&tasks[1], "state"), "rehearsed");
    assert_eq!(text(&tasks[2], "state"), "transition-review-required");

    let certificate_path = f.dir.join("combined.cert").display().to_string();
    let certified = close_events(
        &f,
        &[
            "close",
            "dry-run",
            "--run",
            "combined",
            "--certificate-out",
            &certificate_path,
        ],
    );
    assert_eq!(certified.len(), 2);
    let certificate_event = certified
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .unwrap();
    let oid = format!("C:{}", text(certificate_event, "oid"));
    let original = std::fs::read(&certificate_path).unwrap();
    let certificate = fa::CloseRunRehearsalCertificate::decode(&original).unwrap();
    assert_eq!(
        fa::ReportArtifact::decode(&original).unwrap().family(),
        fa::ReportArtifactFamily::CloseRunRehearsal
    );
    assert_eq!(
        head(&f.book),
        before + 1,
        "only complete certificate retention publishes"
    );
    let current = ok(&f.book, &["certificate", "status", &oid]);
    assert_eq!(text(&current, "status"), "Current");
    assert_eq!(integer(&current, "checked_at"), before + 1);
    assert_eq!(
        get(task(&status(&f, "combined"), "first"), "completion"),
        &Json::Null
    );

    // Review generation after real posting is a writing command even with
    // --plan-out. It emits progress and a separate unexecuted native plan.
    let plan_path = f.dir.join("combined-close.plan").display().to_string();
    let executed = close_events(
        &f,
        &[
            "close",
            "run",
            "--run",
            "combined",
            "--rehearsal",
            &oid,
            "--task",
            "finish",
            "--key",
            "combined-finish",
            "--reason",
            "AuditComplete",
            "--plan-out",
            &plan_path,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    assert_eq!(executed.len(), 2);
    assert_eq!(text(&executed[0], "state"), "transition-review");
    assert_eq!(
        text(&executed[0], "rehearsal"),
        oid.strip_prefix("C:").unwrap()
    );
    assert_eq!(get(&executed[0], "completed").as_arr().unwrap().len(), 2);
    assert_eq!(text(&executed[1], "event"), "close_task_planned");
    assert_eq!(
        get(task(&status(&f, "combined"), "finish"), "completion"),
        &Json::Null
    );
    let partial = status(&f, "combined");
    let selected_reviews = get(&partial, "reviews").as_arr().unwrap();
    assert_eq!(selected_reviews.len(), 1);
    assert_eq!(
        text(&selected_reviews[0], "certificate"),
        oid.strip_prefix("C:").unwrap()
    );
    assert_eq!(
        get(&selected_reviews[0], "recorded_at"),
        get(get(task(&partial, "first"), "completion"), "recorded_at")
    );
    for id in ["first", "second"] {
        assert_eq!(
            text(task(&partial, id), "rehearsal"),
            oid.strip_prefix("C:").unwrap()
        );
    }
    let before_resume = head(&f.book);
    for command in ["run", "step"] {
        let (code, refusal) = run(
            &f.book,
            &[
                "close", command, "--run", "combined", "--task", "finish", "--plan", &plan_path,
                "--as", CONTROLLER, "--yes",
            ],
        );
        assert_eq!(
            code, 6,
            "a reopened bound run requires explicit review: {refusal:?}"
        );
        assert_eq!(head(&f.book), before_resume);
    }
    let retried = ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "combined",
            "--task",
            "first",
            "--rehearsal",
            &oid,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    assert_eq!(get(&retried, "already_recorded"), &Json::Bool(true));
    assert_eq!(
        get(&retried, "receipt"),
        get(task(&partial, "first"), "completion")
    );
    assert_eq!(head(&f.book), before_resume);
    let remaining = combined_certificate(&f, "combined");
    let completed = ok(
        &f.book,
        &[
            "close",
            "run",
            "--run",
            "combined",
            "--rehearsal",
            &remaining,
            "--task",
            "finish",
            "--plan",
            &plan_path,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    assert_eq!(
        text(&completed, "rehearsal"),
        remaining.strip_prefix("C:").unwrap()
    );
    let completed_view = get(&completed, "run");
    let reviews = get(completed_view, "reviews").as_arr().unwrap();
    assert_eq!(reviews.len(), 2);
    assert_eq!(reviews[0], selected_reviews[0]);
    assert_eq!(
        text(&reviews[1], "certificate"),
        remaining.strip_prefix("C:").unwrap()
    );
    assert_eq!(
        text(task(completed_view, "finish"), "rehearsal"),
        remaining.strip_prefix("C:").unwrap()
    );
    assert_eq!(
        text(task(completed_view, "first"), "rehearsal"),
        oid.strip_prefix("C:").unwrap()
    );
    assert_eq!(
        get(&reviews[1], "recorded_at"),
        get(
            get(task(completed_view, "finish"), "completion"),
            "recorded_at"
        )
    );
    let after = head(&f.book);
    let output_path = f.dir.join("combined-replayed.bin").display().to_string();
    let replay = close_events(&f, &["replay", &oid, "--output", &output_path]);
    assert_eq!(replay.len(), 2);
    assert_eq!(text(&replay[0], "event"), "close_run_rehearsal");
    assert_eq!(get(&replay[0], "rows"), get(&review, "rows"));
    assert_eq!(get(&replay[0], "tasks"), get(&review, "tasks"));
    assert_eq!(
        get(&replay[0], "complete_on_trunk"),
        &Json::Bool(false),
        "historical rehearsal never substitutes current completion"
    );
    assert_eq!(std::fs::read(output_path).unwrap(), certificate.output());
    assert_eq!(head(&f.book), after, "replay is a read");
    let changed = ok(&f.book, &["certificate", "status", &oid]);
    assert_eq!(text(&changed, "status"), "Changed");
    assert_eq!(integer(&changed, "checked_at"), after);
    assert_eq!(head(&f.book), after, "complete freshness is read-only");
}

#[test]
fn combined_close_review_rejects_conflicting_selectors_before_retention() {
    let f = Fixture::new(false);
    let review = reviewed_draft(&f, "selector-draft", "1.00");
    let tasks = format!(r#"[{{"id":"one","certificate":"{review}"}}]"#);
    ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "selector-run",
            "--period",
            PERIOD,
            "--tasks",
            &tasks,
            "--as",
            CONTROLLER,
        ],
    );
    let before = head(&f.book);
    for flags in [
        vec!["--draft", "selector-draft"],
        vec!["--period", "FY2026-P11"],
        vec!["--certificate-out", "-"],
        vec!["--comparative", "FY2026-P11"],
        vec!["--statement", "cash-flow"],
    ] {
        let mut args = vec!["close", "dry-run", "--run", "selector-run", "--certify"];
        args.extend(flags);
        assert_eq!(run(&f.book, &args).0, 2);
        assert_eq!(head(&f.book), before);
    }
    for args in [
        vec![
            "close",
            "status",
            "--run",
            "selector-run",
            "--statement",
            "balance-sheet",
        ],
        vec![
            "close",
            "dry-run",
            "--draft",
            "selector-draft",
            "--period",
            PERIOD,
            "--statement",
            "income-statement",
        ],
        vec![
            "close",
            "run",
            "--run",
            "selector-run",
            "--comparative",
            "FY2026-P11",
            "--yes",
        ],
    ] {
        assert_eq!(
            run(&f.book, &args).0,
            2,
            "statement selection belongs only to the combined dry-run"
        );
        assert_eq!(head(&f.book), before);
    }
}

#[test]
fn combined_close_financial_statements_are_certified_replayed_and_executed_across_processes() {
    let f = Fixture::new(false);
    f.post("statement-source-sale", "1000", "4000", "100.00");
    let first = reviewed_draft(&f, "statement-first", "15.00");
    let second = reviewed_draft(&f, "statement-second", "5.00");
    let tasks = format!(
        r#"[{{"id":"first","certificate":"{first}"}},{{"id":"second","depends_on":["first"],"certificate":"{second}"}}]"#
    );
    ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "statements",
            "--period",
            PERIOD,
            "--tasks",
            &tasks,
            "--as",
            CONTROLLER,
        ],
    );
    let mut args = vec![
        "close",
        "dry-run",
        "--run",
        "statements",
        "--statement",
        "income-statement",
        "--statement",
        "balance-sheet",
        "--comparative",
        "FY2026-P11",
        "--comparative",
        "FY2026-P10",
    ];
    let head_before = head(&f.book);
    let preview = ok(&f.book, &args);
    assert_eq!(head(&f.book), head_before);
    let statements = get(&preview, "statements").as_arr().unwrap();
    assert_eq!(statements.len(), 2);
    for (definition, code) in [
        ("balance-sheet", "assets"),
        ("income-statement", "net_income"),
    ] {
        let statement = statements
            .iter()
            .find(|statement| text(statement, "definition") == definition)
            .unwrap();
        assert_eq!(get(statement, "columns").as_arr().unwrap().len(), 2);
        let columns = get(statement, "columns").as_arr().unwrap();
        assert_eq!(
            get(&columns[1], "periods"),
            &Json::Arr(vec![
                Json::Str("FY2026-P10".into()),
                Json::Str("FY2026-P11".into())
            ])
        );
        let line = get(statement, "lines")
            .as_arr()
            .unwrap()
            .iter()
            .find(|line| text(line, "code") == code)
            .unwrap();
        let values = get(line, "values").as_arr().unwrap();
        assert_eq!(text(&values[0], "before"), "100.00 USD");
        assert_eq!(text(&values[0], "after"), "80.00 USD");
        assert_eq!(text(&values[0], "delta"), "-20.00 USD");
        assert_eq!(text(&values[1], "before"), "0.00 USD");
        assert_eq!(text(&values[1], "after"), "0.00 USD");
    }
    let certificate_path = f.dir.join("close-statements.cert").display().to_string();
    args.extend(["--certificate-out", &certificate_path]);
    let certified = close_events(&f, &args);
    let report = certified
        .iter()
        .find(|event| text(event, "event") == "close_run_rehearsal")
        .unwrap();
    assert_eq!(get(report, "statements"), get(&preview, "statements"));
    let certificate_event = certified
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .unwrap();
    assert_eq!(
        text(certificate_event, "output_format"),
        fa::CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT
    );
    let bytes = std::fs::read(&certificate_path).unwrap();
    let certificate = fa::CloseRunRehearsalCertificate::decode(&bytes).unwrap();
    assert_eq!(certificate.statement_selections().unwrap().len(), 2);
    let locator = format!("C:{}", text(certificate_event, "oid"));
    assert_eq!(
        text(&ok(&f.book, &["certificate", "status", &locator]), "status"),
        "Current"
    );
    let executed = ok(
        &f.book,
        &[
            "close",
            "run",
            "--run",
            "statements",
            "--rehearsal",
            &locator,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    assert_eq!(text(&executed, "state"), "complete");
    let after = head(&f.book);
    let replayed = ok(&f.book, &["replay", &locator]);
    assert_eq!(get(&replayed, "statements"), get(report, "statements"));
    assert_eq!(
        head(&f.book),
        after,
        "statement replay is read-only after reopening the durable book"
    );
}

#[test]
fn approved_company_and_functional_close_previews_certify_replay_and_execute_through_binary() {
    let f = Fixture::new(false);
    let mut definition = fa::CustomStatementDefinition::from_builtin(
        &fa::StatementDefinition::embedded("income-statement").unwrap(),
    );
    definition.name = "close-company-income".into();
    definition.title = "Company close income".into();
    let source = write(
        &f.dir,
        "close-company-income.toml",
        &definition.to_toml().unwrap(),
    );
    let plan_file = f
        .dir
        .join("close-company-income.plan")
        .display()
        .to_string();
    let plan = ok(
        &f.book,
        &[
            "statement",
            "define",
            "--file",
            &source,
            "--from",
            "2026-01-01",
            "--key",
            "close-company-income",
            "--plan-out",
            &plan_file,
        ],
    );
    let digest = text(&plan, "proposal_digest");
    let first = ok(
        &f.book,
        &[
            "approve",
            "--proposal",
            digest,
            "--as",
            "close-layout-a",
            "--sign-key",
            &signing_key(&f.book, "close-layout-a"),
        ],
    );
    let second = ok(
        &f.book,
        &[
            "approve",
            "--proposal",
            digest,
            "--as",
            "close-layout-b",
            "--sign-key",
            &signing_key(&f.book, "close-layout-b"),
        ],
    );
    let active = ok(
        &f.book,
        &[
            "statement",
            "activate",
            "--plan",
            &plan_file,
            "--approval",
            text(&first, "approval_vid"),
            "--approval",
            text(&second, "approval_vid"),
        ],
    );
    f.post("company-preview-sale", "1000", "4000", "100.00");
    let first = reviewed_draft(&f, "company-preview-first", "15.00");
    let second = reviewed_draft(&f, "company-preview-second", "5.00");
    let tasks = format!(
        r#"[{{"id":"first","certificate":"{first}"}},{{"id":"second","depends_on":["first"],"certificate":"{second}"}}]"#
    );
    ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "company-previews",
            "--period",
            PERIOD,
            "--tasks",
            &tasks,
            "--as",
            CONTROLLER,
        ],
    );
    let head_before = head(&f.book);
    for extra in [
        vec!["--functional"],
        vec!["--statement", "definition:"],
        vec!["--statement", "definition:absent-company-layout"],
    ] {
        let mut args = vec!["close", "dry-run", "--run", "company-previews"];
        args.extend(extra);
        assert_ne!(run(&f.book, &args).0, 0);
        assert_eq!(head(&f.book), head_before);
    }
    assert_eq!(
        run(
            &f.book,
            &[
                "close",
                "status",
                "--run",
                "company-previews",
                "--functional"
            ]
        )
        .0,
        2,
        "functional valuation belongs to requested statement previews",
    );
    let mut args = vec![
        "close",
        "dry-run",
        "--run",
        "company-previews",
        "--statement",
        "balance-sheet",
        "--statement",
        "definition:close-company-income",
        "--comparative",
        "FY2026-P11",
    ];
    for functional in [false, true] {
        if functional {
            args.push("--functional");
        }
        let preview = ok(&f.book, &args);
        assert_eq!(head(&f.book), head_before);
        let statements = get(&preview, "statements").as_arr().unwrap();
        assert_eq!(statements.len(), 2);
        for (name, code) in [
            ("balance-sheet", "assets"),
            ("close-company-income", "net_income"),
        ] {
            let statement = statements
                .iter()
                .find(|s| text(s, "definition") == name)
                .unwrap();
            assert_eq!(
                text(statement, "basis"),
                if functional { "functional" } else { "native" }
            );
            let line = get(statement, "lines")
                .as_arr()
                .unwrap()
                .iter()
                .find(|line| text(line, "code") == code)
                .unwrap();
            let values = get(line, "values").as_arr().unwrap();
            assert_eq!(text(&values[0], "before"), "100.00 USD");
            assert_eq!(text(&values[0], "after"), "80.00 USD");
            assert_eq!(text(&values[0], "delta"), "-20.00 USD");
            assert_eq!(text(&values[1], "after"), "0.00 USD");
            if name == "close-company-income" {
                assert_eq!(text(statement, "activation"), text(&active, "activation"));
                assert_eq!(
                    integer(statement, "activated_at"),
                    integer(&active, "recorded_at")
                );
            }
        }
    }
    let certificate_path = f
        .dir
        .join("functional-company-close.cert")
        .display()
        .to_string();
    args.extend(["--certificate-out", &certificate_path]);
    let events = close_events(&f, &args);
    let report = events
        .iter()
        .find(|event| text(event, "event") == "close_run_rehearsal")
        .unwrap();
    let certificate = events
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .unwrap();
    assert_eq!(
        text(certificate, "output_format"),
        fa::CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT
    );
    let decoded =
        fa::CloseRunRehearsalCertificate::decode(&std::fs::read(&certificate_path).unwrap())
            .unwrap();
    assert_eq!(decoded.financial_statement_selections().unwrap().len(), 2);
    assert!(
        decoded
            .financial_statement_selections()
            .unwrap()
            .iter()
            .all(|selection| selection.is_functional())
    );
    let locator = format!("C:{}", text(certificate, "oid"));
    assert_eq!(
        text(&ok(&f.book, &["certificate", "status", &locator]), "status"),
        "Current"
    );
    let executed = ok(
        &f.book,
        &[
            "close",
            "run",
            "--run",
            "company-previews",
            "--rehearsal",
            &locator,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    assert_eq!(text(&executed, "state"), "complete");
    let at = head(&f.book);
    let replayed = ok(&f.book, &["replay", &locator]);
    assert_eq!(get(&replayed, "statements"), get(report, "statements"));
    assert_eq!(head(&f.book), at);
}

#[test]
fn close_run_selected_rehearsal_rejects_offsetting_activity_and_accepts_a_fresh_review() {
    let f = Fixture::new(false);
    let first = reviewed_draft(&f, "selected-first", "15.00");
    let second = reviewed_draft(&f, "selected-second", "5.00");
    let definition = format!(
        r#"[
        {{"id":"first","certificate":"{first}"}},
        {{"id":"second","depends_on":["first"],"certificate":"{second}"}}
    ]"#
    );
    ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "selected",
            "--period",
            PERIOD,
            "--tasks",
            &definition,
            "--as",
            CONTROLLER,
        ],
    );
    let selected = combined_certificate(&f, "selected");
    f.post("selected-later", "1000", "4000", "2.00");
    f.post("selected-offset", "4000", "1000", "2.00");
    let before = head(&f.book);
    for _ in 0..2 {
        let (code, refusal) = run(
            &f.book,
            &[
                "close",
                "run",
                "--run",
                "selected",
                "--rehearsal",
                &selected,
                "--as",
                CONTROLLER,
                "--yes",
            ],
        );
        assert_eq!(
            code, 6,
            "a changed source requires a fresh review: {refusal:?}"
        );
        assert_eq!(head(&f.book), before);
        let view = status(&f, "selected");
        assert_eq!(get(task(&view, "first"), "completion"), &Json::Null);
        assert_eq!(get(task(&view, "second"), "completion"), &Json::Null);
    }
    let fresh = combined_certificate(&f, "selected");
    let before = head(&f.book);
    let args = [
        "close",
        "run",
        "--run",
        "selected",
        "--rehearsal",
        &fresh,
        "--as",
        CONTROLLER,
        "--yes",
    ];
    let progress = ok(&f.book, &args);
    assert_eq!(text(&progress, "state"), "complete");
    assert_eq!(
        text(&progress, "rehearsal"),
        fresh.strip_prefix("C:").unwrap()
    );
    assert_eq!(get(&progress, "completed").as_arr().unwrap().len(), 2);
    assert_eq!(head(&f.book), before + 2);
    assert_eq!(run(&f.book, &args).0, 6);
    assert_eq!(
        head(&f.book),
        before + 2,
        "the completed review is stale and cannot repeat its effects"
    );

    let complete = combined_certificate(&f, "selected");
    let before = head(&f.book);
    let retried = ok(
        &f.book,
        &[
            "close",
            "run",
            "--run",
            "selected",
            "--rehearsal",
            &complete,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    assert_eq!(text(&retried, "state"), "complete");
    assert!(get(&retried, "completed").as_arr().unwrap().is_empty());
    assert_eq!(head(&f.book), before);
}

#[test]
fn close_run_selected_rehearsal_requires_the_exact_run_family_and_locator() {
    let f = Fixture::new(false);
    let first = reviewed_draft(&f, "binding-first", "15.00");
    let other = reviewed_draft(&f, "binding-other", "15.00");
    for (name, certificate) in [("binding", &first), ("other", &other)] {
        let definition = format!(r#"[{{"id":"one","certificate":"{certificate}"}}]"#);
        ok(
            &f.book,
            &[
                "close",
                "start",
                "--run",
                name,
                "--period",
                PERIOD,
                "--tasks",
                &definition,
                "--as",
                CONTROLLER,
            ],
        );
    }
    let selected = combined_certificate(&f, "binding");
    let unknown = format!("C:{}", "00".repeat(32));
    let before = head(&f.book);
    for (name, selector) in [
        ("binding", first.as_str()),
        ("binding", unknown.as_str()),
        ("binding", "C:invalid"),
        ("other", selected.as_str()),
    ] {
        assert_ne!(
            run(
                &f.book,
                &[
                    "close",
                    "run",
                    "--run",
                    name,
                    "--rehearsal",
                    selector,
                    "--as",
                    CONTROLLER,
                    "--yes",
                ],
            )
            .0,
            0,
            "wrong family, missing digest, malformed locator or another run must refuse",
        );
        assert_eq!(head(&f.book), before);
    }
    for name in ["binding", "other"] {
        assert_eq!(
            get(task(&status(&f, name), "one"), "completion"),
            &Json::Null
        );
    }
    assert_eq!(
        run(
            &f.book,
            &[
                "close",
                "run",
                "--run",
                "binding",
                "--rehearsal",
                &selected,
                "--rehearsal",
                &selected,
                "--as",
                CONTROLLER,
                "--yes",
            ],
        )
        .0,
        2,
        "a repeated selector cannot silently replace the operator's choice",
    );
    assert_eq!(
        run(
            &f.book,
            &[
                "close",
                "status",
                "--run",
                "binding",
                "--rehearsal",
                &selected
            ],
        )
        .0,
        2,
        "the execution selector belongs only to close run",
    );
    assert_eq!(head(&f.book), before);
}

#[test]
fn close_statement_package_binds_run_receipts_and_issued_reports() {
    let f = Fixture::with_chart(
        false,
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},
            {"code":"3100","name":"Common stock","type":"Equity","unit":"USD"},
            {"code":"3200","name":"Dividends","type":"Equity","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Expense","type":"Expense","unit":"USD"}
        ]}"#,
    );
    f.post("pkg-equity-issue", "1000", "3100", "500.00");
    f.post("pkg-sale", "1000", "4000", "200.00");
    // One transfer pays an expense and a dividend, so the cash flow statement of
    // the package divides a cash line (bead fa-b8u5).
    let transfer = write(
        &f.dir,
        "pkg-transfer.json",
        r#"{"effective_date":"2026-12-30","description":"Expense and dividend","idempotency_key":"pkg-transfer","legs":[{"side":"debit","account":"6000","amount":"75.00 USD"},{"side":"debit","account":"3200","amount":"25.00 USD"},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
    );
    ok(
        &f.book,
        &["post", "--intent", &transfer, "--evidence", &f.evidence],
    );

    let approve = |book: &Path, who: &str, digest: &str| {
        let approved = ok(
            book,
            &[
                "approve",
                "--proposal",
                digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(book, who),
            ],
        );
        text(&approved, "approval_vid").to_string()
    };
    let issue_cert =
        |fixture: &Fixture, cert_oid: &str, period: &str, label: &str| -> (i128, String) {
            let plan = ok(
                &fixture.book,
                &[
                    "statement",
                    "issue",
                    "--certificate",
                    cert_oid,
                    "--for",
                    period,
                    "--issued-to",
                    "auditor",
                    "--dry-run",
                    "--as",
                    CONTROLLER,
                ],
            );
            let plan_file = write(
                &fixture.dir,
                &format!("issue-{label}.plan"),
                text(&plan, "bytes"),
            );
            let approval = approve(
                &fixture.book,
                "package-issuance-approver",
                text(&plan, "proposal_digest"),
            );
            let issued = ok(
                &fixture.book,
                &[
                    "statement",
                    "issue",
                    "--plan",
                    &plan_file,
                    "--approval",
                    &approval,
                    "--as",
                    CONTROLLER,
                ],
            );
            let record = get(&issued, "issuance");
            (
                integer(record, "ordinal"),
                text(record, "control_entry").to_string(),
            )
        };
    let issue_native = |fixture: &Fixture, name: &str, tag: &str| -> (String, i128, String) {
        let events = close_events(fixture, &["statement", name, "--for", PERIOD, "--certify"]);
        let cert = events
            .iter()
            .find(|event| text(event, "event") == "report_certificate")
            .unwrap();
        let oid = text(cert, "oid").to_string();
        let (ordinal, control_entry) = issue_cert(fixture, &oid, PERIOD, &format!("{name}-{tag}"));
        (oid, ordinal, control_entry)
    };
    let cash_policy_file = write(
        &f.dir,
        "close-cash-policy.json",
        r#"{"name":"close-cash","cash_accounts":["1000"],"account_rules":[{"account":"3100","activity":"financing"},{"account":"3200","activity":"financing"},{"account":"4000","activity":"operating"},{"account":"6000","activity":"operating"}],"overrides":[]}"#,
    );
    let certify_cash = |fixture: &Fixture, from: &str, to: &str, label: &str| -> String {
        let events = close_events(
            fixture,
            &[
                "gl",
                "cash-flow",
                "--policy",
                &cash_policy_file,
                "--account",
                "1000",
                "--unit",
                "USD",
                "--from",
                from,
                "--to",
                to,
                "--label",
                label,
                "--certify",
            ],
        );
        let cert = events
            .iter()
            .find(|event| text(event, "event") == "report_certificate")
            .unwrap();
        text(cert, "oid").to_string()
    };
    let certify_equity = |fixture: &Fixture, from: &str, to: &str, label: &str| -> String {
        let events = close_events(
            fixture,
            &[
                "statement",
                "equity-roll-forward",
                "--from",
                from,
                "--to",
                to,
                "--issuance",
                "3100",
                "--distribution",
                "3200",
                "--label",
                label,
                "--certify",
            ],
        );
        let cert = events
            .iter()
            .find(|event| text(event, "event") == "report_certificate")
            .unwrap();
        text(cert, "oid").to_string()
    };

    // 1. Issue balance sheet and income statement only; complete package refuses
    //    because cash flow is missing.
    issue_native(&f, "balance-sheet", "v1");
    issue_native(&f, "income-statement", "v1");
    let complete_tasks = r#"{"statement_package":"auditor","transition":"close","complete":true}"#;
    let before = head(&f.book);
    let (exit, missing_cf) = run(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "stale-package",
            "--period",
            PERIOD,
            "--tasks",
            complete_tasks,
            "--as",
            CONTROLLER,
        ],
    );
    assert_eq!(exit, 3, "{}", missing_cf.render());
    assert!(missing_cf.render().contains("FA-REF-173"));
    assert!(missing_cf.render().contains("cash-flow"));
    assert_eq!(head(&f.book), before);

    // 2. Wrong-period cash flow refuses before issuance.
    let nov_cf = certify_cash(&f, "2026-11-01", "2026-11-30", "November cash");
    let before = head(&f.book);
    let (exit, wrong_cf) = run(
        &f.book,
        &[
            "statement",
            "issue",
            "--certificate",
            &nov_cf,
            "--for",
            PERIOD,
            "--issued-to",
            "auditor",
            "--dry-run",
            "--as",
            CONTROLLER,
        ],
    );
    assert_eq!(exit, 3, "{}", wrong_cf.render());
    assert_eq!(head(&f.book), before);

    // 3. Issue December cash flow; complete package now refuses because an
    //    applicable equity roll-forward is still missing.
    let dec_cf_v1 = certify_cash(&f, "2026-12-01", "2026-12-31", "December cash v1");
    issue_cert(&f, &dec_cf_v1, PERIOD, "cf-v1");
    let before = head(&f.book);
    let (exit, missing_eq) = run(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "stale-package",
            "--period",
            PERIOD,
            "--tasks",
            complete_tasks,
            "--as",
            CONTROLLER,
        ],
    );
    assert_eq!(exit, 3, "{}", missing_eq.render());
    assert!(missing_eq.render().contains("FA-REF-173"));
    assert!(missing_eq.render().contains("equity-roll-forward"));
    assert_eq!(head(&f.book), before);

    // 4. Wrong-period equity roll-forward refuses before issuance; valid YTD
    //    equity roll-forward ending on FY2026-P12's closing day issues cleanly.
    let wrong_eq = certify_equity(&f, "2026-01-01", "2026-11-30", "Wrong equity");
    let (exit, wrong_eq_err) = run(
        &f.book,
        &[
            "statement",
            "issue",
            "--certificate",
            &wrong_eq,
            "--for",
            PERIOD,
            "--issued-to",
            "auditor",
            "--dry-run",
            "--as",
            CONTROLLER,
        ],
    );
    assert_eq!(exit, 3, "{}", wrong_eq_err.render());
    let eq_v1 = certify_equity(&f, "2026-01-01", "2026-12-31", "Annual equity v1");
    issue_cert(&f, &eq_v1, PERIOD, "eq-v1");

    // 5. Open and rehearse the complete 4-statement close package, then mutate
    //    the contributing basis with a late sale. The stale review must fail,
    //    requiring fresh statements and a fresh review.
    let stale_opened = ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "stale-package",
            "--period",
            PERIOD,
            "--tasks",
            complete_tasks,
            "--as",
            CONTROLLER,
        ],
    );
    let stale_run = get(&stale_opened, "run");
    assert_eq!(get(stale_run, "tasks").as_arr().unwrap().len(), 5);
    assert_eq!(
        get(task(stale_run, "finish"), "depends_on"),
        &Json::Arr(
            [
                "balance-sheet",
                "cash-flow",
                "equity-roll-forward",
                "income-statement",
            ]
            .into_iter()
            .map(|id| Json::Str(id.into()))
            .collect()
        )
    );
    let stale_review = combined_certificate(&f, "stale-package");
    f.post("pkg-late-sale", "1000", "4000", "25.00");
    let before = head(&f.book);
    let (exit, stale_exec_err) = run(
        &f.book,
        &[
            "close",
            "run",
            "--run",
            "stale-package",
            "--rehearsal",
            &stale_review,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    assert_ne!(
        exit, 0,
        "stale review must refuse after contributing basis changed"
    );
    assert_eq!(text(&stale_exec_err, "event"), "error");
    assert_eq!(head(&f.book), before);
    let (exit, stale_rehearse_err) = run(
        &f.book,
        &["close", "dry-run", "--run", "stale-package", "--certify"],
    );
    assert_ne!(
        exit,
        0,
        "stale statements pinned by stale-package cannot pass a fresh rehearsal either: {}",
        stale_rehearse_err.render()
    );

    // 6. Certify and issue refreshed statements after the late sale, open a
    //    fresh complete close run, rehearse, execute all 4 checks, and close.
    let (bs_oid, bs_ord, bs_ctrl) = issue_native(&f, "balance-sheet", "v2");
    let (is_oid, is_ord, is_ctrl) = issue_native(&f, "income-statement", "v2");
    let cf_oid = certify_cash(&f, "2026-12-01", "2026-12-31", "December cash v2");
    let (cf_ord, cf_ctrl) = issue_cert(&f, &cf_oid, PERIOD, "cf-v2");
    let eq_oid = certify_equity(&f, "2026-01-01", "2026-12-31", "Annual equity v2");
    let (eq_ord, eq_ctrl) = issue_cert(&f, &eq_oid, PERIOD, "eq-v2");

    let final_opened = ok(
        &f.book,
        &[
            "close",
            "start",
            "--run",
            "final-package",
            "--period",
            PERIOD,
            "--tasks",
            complete_tasks,
            "--as",
            CONTROLLER,
        ],
    );
    assert_eq!(
        get(get(&final_opened, "run"), "tasks")
            .as_arr()
            .unwrap()
            .len(),
        5
    );
    let review_1 = combined_certificate(&f, "final-package");
    close_events(
        &f,
        &[
            "close",
            "run",
            "--run",
            "final-package",
            "--rehearsal",
            &review_1,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    let package_args = [
        "close",
        "status",
        "--run",
        "final-package",
        "--package-audience",
        "auditor",
    ];
    // Incomplete package (terminal close not yet executed) must refuse.
    assert_ne!(run(&f.book, &package_args).0, 0);

    let finish_plan = f.dir.join("final-package-close.plan").display().to_string();
    ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "final-package",
            "--task",
            "finish",
            "--key",
            "final-package-close",
            "--reason",
            "AuditComplete",
            "--dry-run",
            "--plan-out",
            &finish_plan,
            "--as",
            CONTROLLER,
        ],
    );
    let review_2 = combined_certificate(&f, "final-package");
    ok(
        &f.book,
        &[
            "close",
            "step",
            "--run",
            "final-package",
            "--task",
            "finish",
            "--plan",
            &finish_plan,
            "--rehearsal",
            &review_2,
            "--as",
            CONTROLLER,
            "--yes",
        ],
    );
    let terminal = head(&f.book);

    // 7. Inspect completed statement package: all 4 reports replay and bind
    //    their exact run reviews, task receipts, and issued certificates.
    let events = close_events(&f, &package_args);
    let event_names: Vec<&str> = events.iter().map(|ev| text(ev, "event")).collect();
    assert_eq!(
        event_names,
        vec![
            "statement",
            "policy_cash_flow",
            "equity_roll_forward",
            "statement",
            "completed_close_statements",
        ],
        "expected balance sheet, cash flow, equity roll-forward, income statement, and package summary"
    );
    let divided: Vec<_> = get(&events[1], "decisions")
        .as_arr()
        .unwrap()
        .iter()
        .filter(|decision| text(decision, "basis") == "counter_legs")
        .map(|decision| (text(decision, "activity"), text(decision, "amount")))
        .collect();
    assert_eq!(
        divided,
        [("operating", "75.00 USD"), ("financing", "25.00 USD")]
    );
    let package = events.last().unwrap();
    assert_eq!(integer(package, "completed_at"), terminal);
    let run_json = get(package, "run");
    let reviews = get(run_json, "reviews").as_arr().unwrap();
    assert_eq!(reviews.len(), 2);
    assert_eq!(format!("C:{}", text(&reviews[0], "certificate")), review_1);
    assert_eq!(format!("C:{}", text(&reviews[1], "certificate")), review_2);

    let statements = get(package, "statements").as_arr().unwrap();
    assert_eq!(statements.len(), 4);
    let expected = [
        ("balance-sheet", "balance-sheet", bs_oid, bs_ord, bs_ctrl),
        ("cash-flow", "policy-cash-flow", cf_oid, cf_ord, cf_ctrl),
        (
            "equity-roll-forward",
            "equity-roll-forward",
            eq_oid,
            eq_ord,
            eq_ctrl,
        ),
        (
            "income-statement",
            "income-statement",
            is_oid,
            is_ord,
            is_ctrl,
        ),
    ];
    for (member, (task_id, def_name, cert_oid, ord, ctrl)) in statements.iter().zip(expected) {
        assert_eq!(text(member, "definition"), def_name);
        assert_eq!(text(member, "certificate"), cert_oid);
        assert_eq!(integer(member, "ordinal"), ord);
        assert_eq!(text(member, "control_entry"), ctrl);
        let task_receipt = get(task(run_json, task_id), "completion");
        assert_eq!(text(task_receipt, "effect"), ctrl);
    }
    let package_digest = text(package, "digest").to_string();

    // 8. Exact digest pin passes; perturbed digest and wrong audience refuse.
    let pinned = close_events(
        &f,
        &[
            "close",
            "status",
            "--run",
            "final-package",
            "--package-audience",
            "auditor",
            "--digest",
            &package_digest,
        ],
    );
    assert_eq!(text(pinned.last().unwrap(), "digest"), package_digest);
    let bad_digest = format!(
        "{}{}",
        if package_digest.starts_with('0') {
            "1"
        } else {
            "0"
        },
        &package_digest[1..]
    );
    assert_ne!(
        run(
            &f.book,
            &[
                "close",
                "status",
                "--run",
                "final-package",
                "--package-audience",
                "auditor",
                "--digest",
                &bad_digest,
            ],
        )
        .0,
        0
    );
    assert_ne!(
        run(
            &f.book,
            &[
                "close",
                "status",
                "--run",
                "final-package",
                "--package-audience",
                "board",
            ],
        )
        .0,
        0
    );

    // 9. Later activity in a subsequent period does not mutate the completed
    //    package or its commitment digest.
    ok(&f.book, &["period", "create", "--fiscal-year", "2027"]);
    ok(&f.book, &["period", "open", "FY2027-P01"]);
    let later = write(
        &f.dir,
        "later-2027.json",
        r#"{"effective_date":"2027-01-15","description":"Next year activity","idempotency_key":"pkg-later-2027","legs":[{"side":"debit","account":"1000","amount":"99.00 USD"},{"side":"credit","account":"4000","amount":"99.00 USD"}]}"#,
    );
    ok(
        &f.book,
        &["post", "--intent", &later, "--evidence", &f.evidence],
    );
    let after_later = close_events(
        &f,
        &[
            "close",
            "status",
            "--run",
            "final-package",
            "--package-audience",
            "auditor",
            "--digest",
            &package_digest,
        ],
    );
    assert_eq!(text(after_later.last().unwrap(), "digest"), package_digest);

    // 10. Book with no equity accounts omits equity roll-forward cleanly under
    //     complete:true while still requiring balance sheet, income statement,
    //     and cash flow.
    let no_eq = Fixture::with_chart(
        false,
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"2000","name":"Customer deposits","type":"Liability","unit":"USD"}
        ]}"#,
    );
    no_eq.post("custodial-deposit", "1000", "2000", "400.00");
    let no_eq_policy = write(
        &no_eq.dir,
        "custodial-cash.json",
        r#"{"name":"custodial-cash","cash_accounts":["1000"],"account_rules":[{"account":"2000","activity":"financing"}],"overrides":[]}"#,
    );
    issue_native(&no_eq, "balance-sheet", "cust");
    issue_native(&no_eq, "income-statement", "cust");
    let no_eq_cf_events = close_events(
        &no_eq,
        &[
            "gl",
            "cash-flow",
            "--policy",
            &no_eq_policy,
            "--account",
            "1000",
            "--unit",
            "USD",
            "--from",
            "2026-12-01",
            "--to",
            "2026-12-31",
            "--label",
            "Custodial cash",
            "--certify",
        ],
    );
    let no_eq_cf_oid = text(
        no_eq_cf_events
            .iter()
            .find(|ev| text(ev, "event") == "report_certificate")
            .unwrap(),
        "oid",
    )
    .to_string();
    issue_cert(&no_eq, &no_eq_cf_oid, PERIOD, "cust-cf");
    let no_eq_opened = ok(
        &no_eq.book,
        &[
            "close",
            "start",
            "--run",
            "custodial-package",
            "--period",
            PERIOD,
            "--tasks",
            complete_tasks,
            "--as",
            CONTROLLER,
        ],
    );
    assert_eq!(
        get(task(get(&no_eq_opened, "run"), "finish"), "depends_on"),
        &Json::Arr(
            ["balance-sheet", "cash-flow", "income-statement"]
                .into_iter()
                .map(|id| Json::Str(id.into()))
                .collect()
        )
    );
}
