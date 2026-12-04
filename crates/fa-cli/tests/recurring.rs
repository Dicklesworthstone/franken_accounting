//! Recurring approval artifacts survive independent approval publications and
//! separate CLI processes; cancellation never rewrites the approved template.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

fn run(book: &Path, args: &[&str]) -> (i32, Json) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(["--via", "direct"])
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .stdin(Stdio::null())
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "args={args:?}\n{stdout}\n{stderr}");
    fa_cli::verbs::registry()
        .expect("registry")
        .check_line(lines[0])
        .unwrap_or_else(|error| panic!("args={args:?}: {error}\n{stdout}\n{stderr}"));
    (
        output.status.code().unwrap_or(-1),
        json::parse(lines[0]).expect("robot line"),
    )
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (code, line) = run(book, args);
    assert_eq!(code, 0, "args={args:?}: {}", line.render());
    line
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    value
        .get("data")
        .and_then(|data| data.get(key))
        .or_else(|| value.get(key))
        .expect(key)
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    get(value, key).as_str().expect(key)
}

fn integer(value: &Json, key: &str) -> i128 {
    match get(value, key) {
        Json::Int(value) => *value,
        other => panic!("{key}: {other:?}"),
    }
}

fn head(book: &Path) -> i128 {
    integer(get(&ok(book, &["book", "info"]), "coordinate"), "known_at")
}

fn directory() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let dir = std::env::temp_dir().join(format!(
            "fa-recurring-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create retained fixture {}: {error}", dir.display()),
        }
    }
}

fn write(dir: &Path, name: &str, contents: &str) -> String {
    let file = dir.join(name);
    std::fs::write(&file, contents).expect("write retained fixture");
    file.display().to_string()
}

#[test]
fn manual_sweep_names_calendar_and_posting_refusals() {
    let dir = directory();
    let book = dir.join("book");
    ok(
        &book,
        &[
            "book",
            "create",
            "--name",
            "Month-end sweeps",
            "--opening-date",
            "2026-01-01",
            "--time-zone",
            "UTC",
        ],
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    let source = write(&dir, "lease.txt", "Reviewed lease: monthly rent 50.00 USD.");
    let evidence = ok(
        &book,
        &[
            "document",
            "add",
            &source,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let template = write(
        &dir,
        "rent.json",
        &format!(
            r#"{{"effective_date":"2026-03-31","description":"Monthly rent","idempotency_key":"month-end","evidence":["{}"],"legs":[{{"side":"debit","account":"6000","amount":"50.00 USD"}},{{"side":"credit","account":"1000","amount":"50.00 USD"}}]}}"#,
            text(&evidence, "oid")
        ),
    );
    for (name, cadence) in [
        ("strict-rent", "PreserveDay"),
        ("clamped-rent", "ClampToMonthEnd"),
    ] {
        let file = dir.join(format!("{name}.plan"));
        let file = file.to_str().unwrap();
        let plan = ok(
            &book,
            &[
                "schedule",
                "recurring",
                "create",
                name,
                "--template",
                &template,
                "--every-months",
                "1",
                "--month-end",
                cadence,
                "--dry-run",
                "--plan-out",
                file,
            ],
        );
        let approval = ok(
            &book,
            &[
                "approve",
                "--proposal",
                text(&plan, "proposal_digest"),
                "--as",
                "controller",
            ],
        );
        ok(
            &book,
            &[
                "schedule",
                "recurring",
                "create",
                name,
                "--plan",
                file,
                "--approval",
                text(&approval, "approval_vid"),
            ],
        );
    }
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P03"]);
    let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
    let tick = |instant| {
        let mut opened =
            fa::Book::open_dir(&book, keys.clone(), fa::Entropy::production()).unwrap();
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let cx = runtime.request_cx_with_budget(asupersync::types::Budget::INFINITE);
        let witness = fa_policy::Capability::embedded(fgdb_types::VId(7), &["witness"]).unwrap();
        let observed = fa_time::UtcInstant::parse(instant).unwrap();
        runtime
            .block_on(opened.record_tick(&cx, observed.unix_ns(), true, &witness))
            .unwrap()
            .unwrap();
    };
    tick("2026-03-31T12:00:00Z");
    let march = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&march, "recurring_posted"), 2);
    assert_eq!(integer(&march, "recurring_blocked"), 0);
    assert!(
        get(&march, "blocked_recurring_occurrences")
            .as_arr()
            .unwrap()
            .is_empty()
    );

    tick("2026-04-30T12:00:00Z");
    let april = ok(&book, &["schedule", "sweep"]);
    assert_eq!(integer(&april, "recurring_posted"), 0);
    assert_eq!(integer(&april, "recurring_blocked"), 2);
    let blocked = get(&april, "blocked_recurring_occurrences")
        .as_arr()
        .unwrap();
    assert_eq!(blocked.len(), 2);
    let occurrence = |name| {
        blocked
            .iter()
            .find(|row| text(row, "schedule") == name)
            .unwrap()
    };
    let strict = occurrence("strict-rent");
    assert_eq!(integer(strict, "index"), 1);
    assert_eq!(get(strict, "date"), &Json::Null);
    assert_eq!(text(strict, "code"), fa_journal::refusal::code::STRUCTURE);
    assert!(text(strict, "fix_hint").contains("cancel the blocked schedule"));
    let clamped = occurrence("clamped-rent");
    assert_eq!(integer(clamped, "index"), 1);
    assert_eq!(text(clamped, "date"), "2026-04-30");
    assert_eq!(text(clamped, "code"), fa_journal::refusal::code::PERIOD_LAW);
    assert!(text(clamped, "cite").contains("Future"));
    assert!(text(clamped, "fix_hint").contains("fa period open FY2026-P04"));

    let human = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&book)
        .args(["--via", "direct", "sweep", "now"])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .stdin(Stdio::null())
        .output()
        .expect("run human sweep");
    assert!(human.status.success(), "{human:?}");
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(stdout.contains("strict-rent"), "{stdout}");
    assert!(stdout.contains("clamped-rent"), "{stdout}");
    assert!(stdout.contains("fa period open FY2026-P04"), "{stdout}");
}

#[test]
fn a_saved_recurring_plan_requires_independent_approval_then_lists_and_cancels_across_reopens() {
    let dir = directory();
    let book = dir.join("book");
    ok(
        &book,
        &[
            "book",
            "create",
            "--name",
            "Monthly rent",
            "--opening-date",
            "2026-01-01",
            "--time-zone",
            "UTC",
        ],
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1010","name":"Reserve bank","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    let source = write(
        &dir,
        "lease.txt",
        "Reviewed annual lease: monthly rent 123.45 USD.",
    );
    let document = ok(
        &book,
        &[
            "document",
            "add",
            &source,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let template = write(
        &dir,
        "rent.json",
        &format!(
            r#"{{"effective_date":"2026-01-31","description":"Monthly lease payment","idempotency_key":"rent-template","evidence":["{}"],"legs":[{{"side":"debit","account":"6000","amount":"123.45 USD"}},{{"side":"credit","account":"1000","amount":"123.45 USD"}}]}}"#,
            text(&document, "oid")
        ),
    );
    let plan_file = dir.join("rent.plan").display().to_string();
    let before = head(&book);
    let plan = ok(
        &book,
        &[
            "schedule",
            "recurring",
            "create",
            "rent",
            "--template",
            &template,
            "--every-months",
            "1",
            "--month-end",
            "ClampToMonthEnd",
            "--end",
            "2026-12-31",
            "--dry-run",
            "--plan-out",
            &plan_file,
        ],
    );
    assert_eq!(text(&plan, "event"), "recurring_plan");
    assert_eq!(text(&plan, "scope"), "fixed-effects-approval");
    assert_eq!(
        head(&book),
        before,
        "planning does not activate the schedule"
    );
    let bytes = std::fs::read(&plan_file).unwrap();
    let decoded = fa::RecurringPlan::decode(&bytes).unwrap();
    assert_eq!(decoded.spec().name, "rent");
    assert_eq!(decoded.spec().template.legs.len(), 2);
    assert_eq!(decoded.spec().template.evidence.len(), 1);
    assert_eq!(decoded.encode().unwrap(), bytes);
    assert!(
        get(&ok(&book, &["schedule", "recurring", "list"]), "schedules")
            .as_arr()
            .unwrap()
            .is_empty()
    );
    let (status, missing) = run(
        &book,
        &[
            "schedule",
            "recurring",
            "create",
            "rent",
            "--plan",
            &plan_file,
        ],
    );
    assert_ne!(status, 0);
    assert_eq!(text(&missing, "event"), "error");
    assert_eq!(head(&book), before);
    // Approval is a separate publication. It does not stale this fixed-effect
    // artifact: the scheduled effects still undergo fresh admission when due.
    let approval = ok(
        &book,
        &[
            "approve",
            "--proposal",
            text(&plan, "proposal_digest"),
            "--as",
            "controller",
        ],
    );
    let approval_vid = text(&approval, "approval_vid");
    let before_create = head(&book);
    assert!(before_create > before);
    let (status, wrong_name) = run(
        &book,
        &[
            "schedule",
            "recurring",
            "create",
            "different-rent",
            "--plan",
            &plan_file,
            "--approval",
            approval_vid,
        ],
    );
    assert_eq!(status, 2);
    assert_eq!(text(&wrong_name, "event"), "error");
    assert_eq!(head(&book), before_create);
    let create_args = [
        "schedule",
        "recurring",
        "create",
        "rent",
        "--plan",
        &plan_file,
        "--approval",
        approval_vid,
    ];
    let created = ok(&book, &create_args);
    assert_eq!(text(&created, "event"), "recurring_recorded");
    assert_eq!(get(&created, "already_recorded"), &Json::Bool(false));
    let created_at = integer(&created, "recorded_at");
    assert!(created_at > before_create);
    let retry = ok(&book, &create_args);
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(integer(&retry, "recorded_at"), created_at);
    assert_eq!(head(&book), created_at);
    let listed = ok(&book, &["schedule", "recurring", "list"]);
    let schedules = get(&listed, "schedules").as_arr().unwrap();
    assert_eq!(schedules.len(), 1);
    let row = &schedules[0];
    assert_eq!(text(row, "name"), "rent");
    assert_eq!(text(row, "schedule"), text(&created, "schedule"));
    assert_eq!(text(row, "next_date"), "2026-01-31");
    assert_eq!(integer(row, "next_index"), 0);
    assert_eq!(get(row, "cancelled_at"), &Json::Null);
    // A different poster cannot stop the approved schedule without Approve.
    let (status, unauthorized) = run(
        &book,
        &[
            "schedule",
            "recurring",
            "cancel",
            "rent",
            "--reason",
            "unapproved stop",
            "--as",
            "other-preparer",
        ],
    );
    assert_ne!(status, 0);
    assert_eq!(text(&unauthorized, "event"), "error");
    assert_eq!(head(&book), created_at);

    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P01"]);
    let mut draft_plan_ids = Vec::new();
    for (draft, amount) in [("z-fees", "7.55"), ("a-bills", "19.00")] {
        ok(&book, &["draft", "new", draft, "--date", "2026-01-20"]);
        let intent = write(
            &dir,
            &format!("{draft}.json"),
            &format!(
                r#"{{"effective_date":"2026-01-20","description":"January {draft}","idempotency_key":"{draft}","evidence":["{}"],"legs":[{{"side":"debit","account":"6000","amount":"{amount} USD"}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#,
                text(&document, "oid")
            ),
        );
        let planned = ok(&book, &["draft", "plan", draft, "--intent", &intent]);
        draft_plan_ids.push(text(&planned, "control_entry").to_owned());
    }
    let rehearsal_args = [
        "close",
        "dry-run",
        "--include-recurring",
        "--period",
        "FY2026-P01",
        "--staged-draft",
        "z-fees",
        "--staged-draft",
        "a-bills",
    ];
    let before_tick = head(&book);
    let before_tick_arg = before_tick.to_string();
    let (exit, missing_time) = run(
        &book,
        &[
            &rehearsal_args[..],
            &["--as-known-at", &before_tick_arg][..],
        ]
        .concat(),
    );
    assert_eq!(exit, 6, "{}", missing_time.render());
    assert!(text(&missing_time, "message").contains("TimeEvidence"));
    assert_eq!(head(&book), before_tick);
    let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
    let open = || fa::Book::open_dir(&book, keys.clone(), fa::Entropy::production()).unwrap();
    let tick = {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let cx = runtime.request_cx_with_budget(asupersync::types::Budget::INFINITE);
        let witness = fa_policy::Capability::embedded(fgdb_types::VId(7), &["witness"]).unwrap();
        let tick = fa_time::UtcInstant::parse("2026-01-31T12:00:00Z").unwrap();
        runtime
            .block_on(open().record_tick(&cx, tick.unix_ns(), true, &witness))
            .unwrap()
            .unwrap()
    };
    let at = head(&book);
    let at_arg = at.to_string();
    let rehearsal = ok(
        &book,
        &[&rehearsal_args[..], &["--as-known-at", &at_arg][..]].concat(),
    );
    assert_eq!(text(&rehearsal, "event"), "close_recurring_rehearsal");
    assert_eq!(integer(&rehearsal, "source_known_at"), at);
    assert_eq!(integer(get(&rehearsal, "coordinate"), "known_at"), at);
    assert_eq!(
        text(get(&rehearsal, "time_evidence"), "entry"),
        format!("{:032x}", tick.entry_ref.vid.0)
    );
    let recurring = get(&rehearsal, "recurring").as_arr().unwrap();
    assert_eq!(recurring.len(), 1);
    assert_eq!(text(&recurring[0], "schedule"), "rent");
    assert_eq!(text(&recurring[0], "date"), "2026-01-31");
    assert_eq!(
        text(get(&recurring[0], "creation"), "entry"),
        text(&created, "control_entry")
    );
    let staged = get(&rehearsal, "drafts").as_arr().unwrap();
    assert_eq!(staged.len(), 2);
    for ((draft, name), plan) in staged
        .iter()
        .zip(["z-fees", "a-bills"])
        .zip(&draft_plan_ids)
    {
        assert_eq!(text(draft, "name"), name);
        let plans = get(draft, "plans").as_arr().unwrap();
        assert_eq!(plans.len(), 1);
        assert_eq!(text(&plans[0], "entry"), plan);
        assert_eq!(get(draft, "effects").as_arr().unwrap().len(), 1);
    }
    assert!(integer(&staged[0], "scratch_seq") < integer(&staged[1], "scratch_seq"));
    assert_eq!(
        integer(&staged[1], "scratch_seq"),
        integer(&rehearsal, "scratch_known_at")
    );
    let rows = get(&rehearsal, "rows").as_arr().unwrap();
    let rent = rows.iter().find(|row| text(row, "code") == "6000").unwrap();
    assert_eq!(text(rent, "debits"), "150.00 USD");
    assert_eq!(
        head(&book),
        at,
        "the hypothetical effects stay out of trunk"
    );
    let (exit, repeated_draft) = run(
        &book,
        &[
            &rehearsal_args[..],
            &["--as-known-at", &at_arg, "--staged-draft", "z-fees"][..],
        ]
        .concat(),
    );
    assert_eq!(exit, 2, "{}", repeated_draft.render());
    assert_eq!(head(&book), at);

    let swept = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&swept, "recurring_posted"), 1);
    let executed_at = head(&book);

    let cancelled = ok(
        &book,
        &[
            "schedule",
            "recurring",
            "cancel",
            "rent",
            "--reason",
            "lease ended",
        ],
    );
    assert_eq!(text(&cancelled, "event"), "recurring_cancelled");
    let cancelled_at = integer(&cancelled, "recorded_at");
    assert!(cancelled_at > created_at);
    let repeated = ok(
        &book,
        &[
            "schedule",
            "recurring",
            "cancel",
            "rent",
            "--reason",
            "lease ended",
        ],
    );
    assert_eq!(get(&repeated, "already_recorded"), &Json::Bool(true));
    assert_eq!(integer(&repeated, "recorded_at"), cancelled_at);
    assert_eq!(head(&book), cancelled_at);
    let listed = ok(&book, &["schedule", "recurring", "list"]);
    let schedules = get(&listed, "schedules").as_arr().unwrap();
    assert_eq!(integer(&schedules[0], "cancelled_at"), cancelled_at);
    assert_eq!(get(&schedules[0], "next_date"), &Json::Null);
    assert_eq!(integer(&schedules[0], "next_index"), 1);
    assert_eq!(std::fs::read(&plan_file).unwrap(), bytes);

    open().compact_storage().unwrap();
    let before_reads = head(&book);
    let at = |prefix: i128| {
        let answer = ok(
            &book,
            &[
                "schedule",
                "recurring",
                "list",
                "--as-known-at",
                &prefix.to_string(),
            ],
        );
        assert_eq!(integer(get(&answer, "coordinate"), "known_at"), prefix);
        answer
    };
    assert!(
        get(&at(before_create), "schedules")
            .as_arr()
            .unwrap()
            .is_empty()
    );
    let original = at(created_at);
    let row = &get(&original, "schedules").as_arr().unwrap()[0];
    assert_eq!(integer(row, "next_index"), 0);
    assert_eq!(text(row, "next_date"), "2026-01-31");
    assert_eq!(get(row, "cancelled_at"), &Json::Null);
    let executed = at(executed_at);
    let row = &get(&executed, "schedules").as_arr().unwrap()[0];
    assert_eq!(integer(row, "next_index"), 1);
    assert_eq!(text(row, "next_date"), "2026-02-28");
    assert_eq!(get(row, "cancelled_at"), &Json::Null);
    let after = at(cancelled_at);
    let row = &get(&after, "schedules").as_arr().unwrap()[0];
    assert_eq!(integer(row, "cancelled_at"), cancelled_at);
    assert_eq!(get(row, "next_date"), &Json::Null);
    assert_eq!(
        get(&ok(&book, &["schedule", "recurring", "list"]), "schedules"),
        get(&after, "schedules")
    );
    assert_eq!(
        run(
            &book,
            &[
                "schedule",
                "recurring",
                "list",
                "--as-known-at",
                &(before_reads + 1).to_string(),
            ]
        )
        .0,
        2
    );
    assert_eq!(head(&book), before_reads, "direct reads publish nothing");

    // Keep the standalone sweep coverage above, then exercise the same
    // posting laws through a reviewed durable close and separate processes.
    exercise_reviewed_recurring_close(&book, &template, "january", None);

    // Reconcile an actual period-end statement for a different account so
    // this run can verify the original attestation after the rent posts.
    let statement = write(
        &dir,
        "reserve.mt940",
        ":20:CLOSE-RESERVE\n:25:RESERVE\n:28C:1\n:60F:C260101USD0,\n:62F:C260131USD0,\n",
    );
    let imported = ok(
        &book,
        &[
            "bank",
            "import",
            &statement,
            "--bank-format",
            "mt940",
            "--account",
            "1010",
        ],
    );
    let manifest = text(&imported, "manifest_oid");
    let reconciled = ok(
        &book,
        &[
            "bank",
            "reconcile",
            "--import",
            manifest,
            "--source-known-at",
            &head(&book).to_string(),
            "--as",
            "statement-reviewer",
            "--grant",
            "privileged",
            "--yes",
        ],
    );
    let attestation = text(get(&reconciled, "reconciliation"), "attestation_vid");
    exercise_reviewed_recurring_close(
        &book,
        &template,
        "january-bank",
        Some((manifest, attestation)),
    );
}

fn exercise_reviewed_recurring_close(
    book: &Path,
    template: &str,
    name: &str,
    bank: Option<(&str, &str)>,
) {
    let schedule = format!("{name}-rent");
    let extra = ok(
        book,
        &[
            "schedule",
            "recurring",
            "create",
            &schedule,
            "--template",
            template,
            "--every-months",
            "1",
            "--month-end",
            "ClampToMonthEnd",
            "--end",
            "2026-01-31",
            "--dry-run",
        ],
    );
    let extra_approval = ok(
        book,
        &[
            "approve",
            "--proposal",
            text(&extra, "proposal_digest"),
            "--as",
            "controller",
        ],
    );
    ok(
        book,
        &[
            "schedule",
            "recurring",
            "create",
            &schedule,
            "--plan",
            text(&extra, "bytes"),
            "--approval",
            text(&extra_approval, "approval_vid"),
        ],
    );
    let prefix = head(book);
    let mut tasks = format!(r#"[{{"id":"recurring","post_recurring":{prefix}}}"#);
    if let Some((manifest, _)) = bank {
        tasks.push_str(&format!(
            r#",{{"id":"verify-bank","depends_on":["recurring"],"verify_bank_reconciliation":"D:{manifest}"}}"#,
        ));
    }
    tasks.push(']');
    let mut start = vec![
        "close",
        "start",
        "--run",
        name,
        "--period",
        "FY2026-P01",
        "--tasks",
        &tasks,
    ];
    if bank.is_some() {
        start.extend(["--grant", "reconcile"]);
    }
    let started = ok(book, &start);
    assert_eq!(
        text(
            &get(get(&started, "run"), "tasks").as_arr().unwrap()[0],
            "kind"
        ),
        "post-recurring"
    );
    let certify = || {
        let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
        let mut book = fa::Book::open_dir(book, keys, fa::Entropy::production()).unwrap();
        let mut ops = vec!["read", "produce"];
        if bank.is_some() {
            ops.push("reconcile");
        }
        let reviewer = fa_policy::Capability::embedded(fgdb_types::VId(7), &ops).unwrap();
        let principal = reviewer.holder();
        let reviewed = book
            .certify_close_run_rehearsal(principal, &reviewer, name)
            .unwrap()
            .unwrap();
        book.retain_close_run_rehearsal(principal, &reviewer, &reviewed.certificate)
            .unwrap()
            .unwrap();
        let hex = reviewed
            .certificate
            .digest()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        format!("C:{hex}")
    };
    let digest = certify();
    let before_step = head(book);
    let mut step = vec![
        "close",
        "step",
        "--run",
        name,
        "--task",
        "recurring",
        "--rehearsal",
        &digest,
        "--as",
        "system",
        "--yes",
    ];
    if bank.is_some() {
        let (exit, refused) = run(book, &step);
        assert_eq!(exit, 7, "{}", refused.render());
        assert_eq!(
            text(&refused, "refusal_id"),
            fa_journal::refusal::code::CAPABILITY
        );
        assert!(text(&refused, "message").contains("reconcile"));
        assert_eq!(
            head(book),
            before_step,
            "the refused task publishes nothing"
        );
        step.extend(["--grant", "reconcile"]);
    }
    let posted = ok(book, &step);
    assert_eq!(text(&posted, "event"), "close_task_recorded");
    assert_eq!(get(&posted, "already_recorded"), &Json::Bool(false));
    assert_eq!(
        integer(get(&posted, "receipt"), "recorded_at"),
        before_step + 1
    );
    let recovered = ok(book, &step);
    assert_eq!(get(&recovered, "already_recorded"), &Json::Bool(true));
    assert_eq!(get(&recovered, "receipt"), get(&posted, "receipt"));
    assert_eq!(head(book), before_step + 1);
    if let Some((_, attestation)) = bank {
        let digest = certify();
        let before_bank = head(book);
        let checked = ok(
            book,
            &[
                "close",
                "step",
                "--run",
                name,
                "--task",
                "verify-bank",
                "--rehearsal",
                &digest,
                "--as",
                "controller",
                "--grant",
                "reconcile",
                "--yes",
            ],
        );
        assert_eq!(text(get(&checked, "receipt"), "effect"), attestation);
        assert_eq!(get(get(&checked, "run"), "complete"), &Json::Bool(true));
        assert_eq!(head(book), before_bank + 1);
        let preview = ok(book, &["close", "dry-run", "--run", name]);
        assert_eq!(get(&preview, "complete_on_trunk"), &Json::Bool(true));
        assert_eq!(head(book), before_bank + 1);
    }
}
