//! Recurring approval artifacts survive independent approval publications and
//! separate CLI processes; cancellation never rewrites the approved template.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

#[path = "cli_support/signing_key.rs"]
mod signing_key;
use signing_key::signing_key;

fn run(book: &Path, args: &[&str]) -> (i32, Json) {
    run_at(None, book, args)
}

/// `run` from `cwd`: a token confines host paths to the directory it runs in.
fn run_at(cwd: Option<&Path>, book: &Path, args: &[&str]) -> (i32, Json) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fa"));
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let output = command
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

/// The daemon's half: one corroborated clock record at a chosen instant.
fn record_tick(book: &Path, instant: &str) {
    record_judged_tick(book, instant, true);
}

/// One clock record at a chosen instant, corroborated by the recorder's
/// monotonic timer or not, as a daemon records it after a clock step.
fn record_judged_tick(book: &Path, instant: &str, corroborated: bool) {
    let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
    let mut opened = fa::Book::open_dir(book, keys, fa::Entropy::production()).unwrap();
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    let cx = runtime.request_cx_with_budget(asupersync::types::Budget::INFINITE);
    let witness = fa_policy::Capability::embedded(fgdb_types::VId(7), &["witness"]).unwrap();
    let observed = fa_time::UtcInstant::parse(instant).unwrap();
    runtime
        .block_on(opened.record_tick(&cx, observed.unix_ns(), corroborated, &witness))
        .unwrap()
        .unwrap();
}

/// `fa` run the way fad runs a client's command, under `clock`: with
/// `DaemonClock::Recorded`, a daemon with timed work that keeps the book's
/// clock. Paths resolve against `dir`.
fn run_in_daemon(
    dir: &Path,
    book: &Path,
    clock: fa_cli::cli::DaemonClock,
    args: &[&str],
) -> (u8, Json) {
    let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
    let mut opened = fa::Book::open_dir(book, keys, fa::Entropy::production()).unwrap();
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    argv.push("--json".into());
    let (exit, captured) = fa_cli::cli::run_for_daemon_with_witness(
        &argv,
        &mut opened,
        book.to_path_buf(),
        Some(dir.to_path_buf()),
        Some(dir.to_path_buf()),
        fa_cli::cli::Stdin::Missing,
        clock,
        false,
        true,
    );
    let line = captured.stdout.lines().last().unwrap_or_default();
    fa_cli::verbs::registry()
        .expect("registry")
        .check_line(line)
        .unwrap_or_else(|error| panic!("args={args:?}: {error}\n{}", captured.stderr));
    (exit, json::parse(line).expect("robot line"))
}

/// The envelope's warnings, in order.
fn warnings(line: &Json) -> Vec<String> {
    line.get("warnings")
        .and_then(Json::as_arr)
        .expect("warnings")
        .iter()
        .map(|warning| warning.as_str().expect("a warning is text").to_owned())
        .collect()
}

/// A book used only through `fa`, with March 2026 open and one document.
fn cli_only_book(dir: &Path) -> (PathBuf, String) {
    cli_only_book_with(dir, &["--opening-date", "2026-01-01"])
}

fn cli_only_book_with(dir: &Path, more: &[&str]) -> (PathBuf, String) {
    let book = dir.join("book");
    let mut create = vec![
        "book",
        "create",
        "--name",
        "No daemon",
        "--time-zone",
        "UTC",
    ];
    create.extend_from_slice(more);
    ok(&book, &create);
    let chart = write(
        dir,
        "chart.json",
        r#"{"accounts":[{"code":"1010","name":"Reserve bank account","type":"Asset","unit":"USD"},{"code":"2000","name":"Accrued rent","type":"Liability","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P03"]);
    let source = write(dir, "lease.txt", "Reviewed lease: monthly rent 150.00 USD.");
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
    let evidence = text(&evidence, "oid").to_owned();
    (book, evidence)
}

/// Accrue 150.00 USD on `date`, to be reversed on `reverse_on`.
fn accrue(dir: &Path, book: &Path, evidence: &str, date: &str, reverse_on: &str) -> String {
    let intent = write(
        dir,
        &format!("accrual-{date}.json"),
        &format!(
            r#"{{"class":"Adjusting","effective_date":"{date}","idempotency_key":"accrual-{date}","reverse_on":"{reverse_on}","legs":[{{"side":"debit","account":"6000","amount":"150.00 USD"}},{{"side":"credit","account":"2000","amount":"150.00 USD"}}]}}"#
        ),
    );
    let posted = ok(book, &["post", "--intent", &intent, "--evidence", evidence]);
    text(&posted, "vid").to_owned()
}

/// The one scheduled reversal that `event` lists.
fn only_reversal(event: &Json) -> &Json {
    let items: Vec<_> = get(event, "scheduled")
        .as_arr()
        .unwrap()
        .iter()
        .filter(|item| text(item, "kind") == "reversal")
        .collect();
    assert_eq!(items.len(), 1, "{}", event.render());
    items[0]
}

fn next_commands(event: &Json) -> Vec<&str> {
    get(event, "next_actions")
        .as_arr()
        .unwrap()
        .iter()
        .map(|action| text(action, "command"))
        .collect()
}

/// fa-r8zg.33: nothing but the daemon used to record the clock, so a book
/// without one never reversed an accrual. `fa sweep now` reads this host's
/// clock, mints the reversal once, and says whose clock it was.
#[test]
fn a_cli_only_book_mints_its_scheduled_reversal_after_sweep_now() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let target = accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    ok(&book, &["period", "open", "FY2026-P04"]);
    let before = ok(&book, &["schedule", "list"]);
    assert_eq!(get(&before, "clock_day"), &Json::Null);
    assert_eq!(text(&before, "clock_wait"), "no_clock_record");
    let waiting = only_reversal(&before);
    assert_eq!(text(waiting, "entry"), target);
    assert_eq!(text(waiting, "state"), "waiting");
    assert_eq!(text(waiting, "reason"), "no_clock_record");

    // Planted negatives: a sweep that records no clock mints nothing, and a
    // person who is not the book's System principal records none.
    let at = head(&book);
    let dry = ok(&book, &["sweep", "now", "--no-tick"]);
    assert_eq!(integer(&dry, "reversals_minted"), 0);
    assert_eq!(get(&dry, "tick_entry"), &Json::Null);
    assert_eq!(head(&book), at);
    let (code, refused) = run(&book, &["sweep", "now", "--as", "alice"]);
    assert_eq!(code, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-011");
    assert_eq!(head(&book), at);

    let swept = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&swept, "reversals_minted"), 1, "{}", swept.render());
    assert_eq!(integer(&swept, "due_reversals_remaining"), 0);
    assert_eq!(text(&swept, "tick_source"), "command_clock");
    let after = ok(&book, &["schedule", "list"]);
    assert!(get(&after, "scheduled").as_arr().unwrap().is_empty());
    assert_eq!(get(&after, "clock_wait"), &Json::Null);

    // A second sweep records the clock again and finds nothing to mint.
    let again = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&again, "reversals_minted"), 0);
    let verified = ok(&book, &["verify", "schedules"]);
    assert_eq!(integer(&verified, "executed"), 1);
    assert!(get(&verified, "drift").as_arr().unwrap().is_empty());
}

/// fa-r8zg.38: the clock's reversal ends an accrual. It does not say that the
/// bill behind it was entered by mistake, so the bill keeps its place and a
/// second entry of it is still refused.
#[test]
fn a_scheduled_reversal_leaves_the_bill_of_its_accrual_entered() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let landlord = write(
        &dir,
        "landlord.json",
        r#"{"code":"LANDLORD","kind":"Vendor","name":"Landlord Ltd"}"#,
    );
    ok(&book, &["party", "add", &landlord]);
    let intent = |key: &str, class: &str, date: &str, more: &str| {
        write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"class":"{class}","effective_date":"{date}","idempotency_key":"{key}"{more},"document":{{"kind":"bill","number":"R-3","party":"LANDLORD"}},"legs":[{{"side":"debit","account":"6000","amount":"150.00 USD"}},{{"side":"credit","account":"2000","amount":"150.00 USD","party":"LANDLORD"}}]}}"#
            ),
        )
    };
    let accrual = intent(
        "accrual",
        "Adjusting",
        "2026-03-31",
        r#","reverse_on":"2026-04-01""#,
    );
    let accrued = ok(
        &book,
        &["post", "--intent", &accrual, "--evidence", &evidence],
    );
    let accrued = text(&accrued, "vid").to_owned();
    ok(&book, &["period", "open", "FY2026-P04"]);
    let swept = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&swept, "reversals_minted"), 1, "{}", swept.render());
    ok(&book, &["verify", "documents"]);

    let again = intent("again", "Original", "2026-04-02", "");
    let at = head(&book);
    let (code, refused) = run(
        &book,
        &["post", "--intent", &again, "--evidence", &evidence],
    );
    assert_eq!(code, 6, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-032");
    let said = text(get(&refused, "refusal"), "what_failed");
    assert!(
        said.contains("bill R-3") && said.contains(&accrued),
        "{said}"
    );
    assert_eq!(head(&book), at);
}

/// fa-r8zg.56: a book left alone for more than a year could never sweep
/// again. It says so wherever it used to offer another sweep; a person's
/// confirmation ends it, and the waiting reversal is minted once.
#[test]
fn a_book_idle_for_more_than_a_year_can_sweep_again_after_confirming_the_gap() {
    const CONFIRM: &str = "fa schedule confirm-clock --reason <why>";
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    // More than 366 days before this test can run.
    record_tick(&book, "2025-06-01T12:00:00Z");
    accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    ok(&book, &["period", "open", "FY2026-P04"]);

    // Planted: before any reading shows a gap there is nothing to confirm.
    let confirm = [
        "schedule",
        "confirm-clock",
        "--reason",
        "The company was dormant",
        "--as",
        "alice",
        "--yes",
    ];
    let before = head(&book);
    let (code, refused) = run(&book, &confirm);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-218");
    assert_eq!(head(&book), before);

    // Each sweep records this host's clock, and none of them can end the gap.
    for sweep in 1..=2 {
        let (code, refused) = run(&book, &["sweep", "now"]);
        assert_eq!(code, 3, "{}", refused.render());
        assert_eq!(text(&refused, "refusal_id"), "FA-REF-217");
        assert!(refused.render().contains("fa schedule confirm-clock"));
        assert_eq!(head(&book), before + sweep, "only the reading is recorded");
    }
    let listed = ok(&book, &["schedule", "list"]);
    assert_eq!(text(&listed, "clock_wait"), "clock_gap");
    let waiting = only_reversal(&listed);
    assert_eq!(text(waiting, "state"), "waiting");
    assert_eq!(text(waiting, "reason"), "clock_gap");
    assert_eq!(text(waiting, "next_command"), CONFIRM);
    let triage = ok(&book, &["triage"]);
    let commands = next_commands(&triage);
    assert!(
        commands.contains(&format!("{CONFIRM} --json").as_str()),
        "{commands:?}"
    );
    assert!(!commands.contains(&"fa sweep now --json"), "{commands:?}");

    // It moves the book's clock, so it asks first and names the command that
    // shows the reading to check. That one writes nothing.
    let before = head(&book);
    let (code, refused) = run(&book, &confirm[..confirm.len() - 1]);
    assert_eq!(code, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-007");
    assert!(
        refused.render().contains("fa sweep now --no-tick"),
        "{}",
        refused.render()
    );
    let (code, refused) = run(&book, &["sweep", "now", "--no-tick"]);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-217");
    assert!(
        refused.render().contains("2025-06-01T12:00:00"),
        "{}",
        refused.render()
    );
    let (code, refused) = run(&book, &["schedule", "confirm-clock", "--yes"]);
    assert_eq!(code, 2, "{}", refused.render());
    assert_eq!(head(&book), before);
    let confirmed = ok(&book, &confirm);
    assert!(
        integer(&confirmed, "gap_days") > 366,
        "{}",
        confirmed.render()
    );
    assert!(integer(&confirmed, "tick_utc_ns") > integer(&confirmed, "first_reading_utc_ns"));
    assert_eq!(
        text(&confirmed, "confirmed_by"),
        format!("{:032x}", fa_model::principal_vid("alice").0)
    );
    // The person and their reason stay in the journal with the reading.
    let shown = ok(&book, &["entry", "show", text(&confirmed, "tick_entry")]);
    assert!(
        shown.render().contains("The company was dormant"),
        "{}",
        shown.render()
    );

    let swept = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&swept, "reversals_minted"), 1, "{}", swept.render());
    assert_eq!(text(&swept, "tick_source"), "command_clock");
    let again = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&again, "reversals_minted"), 0);
    let (code, refused) = run(&book, &confirm);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-218");
    let verified = ok(&book, &["verify", "schedules"]);
    assert_eq!(integer(&verified, "executed"), 1);
}

/// A host whose clock once ran ahead left a clock record that real time has
/// not reached. Each later `fa sweep now` is refused (FA-REF-094), records
/// nothing, and names `fa sweep now --no-tick`, which sweeps under that record
/// and records no reading.
#[test]
fn a_book_whose_clock_ran_ahead_names_the_sweep_that_still_works() {
    let dir = directory();
    let (book, _) = cli_only_book(&dir);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a host clock after 1970");
    let ahead = now + std::time::Duration::from_secs(30 * 86_400);
    let ahead = fa_time::UtcInstant::from_unix_ns(u64::try_from(ahead.as_nanos()).unwrap());
    record_tick(&book, &ahead.to_string());

    let before = head(&book);
    let (code, refused) = run(&book, &["sweep", "now"]);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-094");
    assert!(
        refused.render().contains(&ahead.to_string()),
        "the refusal names the record ahead: {}",
        refused.render()
    );
    let fix = text(&refused, "fix");
    assert!(fix.contains("fa sweep now --no-tick"), "{fix}");
    assert_eq!(head(&book), before, "a refused reading records nothing");

    let swept = ok(&book, &["sweep", "now", "--no-tick"]);
    assert_eq!(
        integer(&swept, "tick_utc_ns"),
        i128::from(ahead.unix_ns()),
        "{}",
        swept.render()
    );
}

/// fa-r8zg.33: opening the month and `fa triage` name a reversal that did not
/// happen, why, and the command that makes it happen.
#[test]
fn period_open_and_triage_name_every_waiting_reversal_and_its_next_command() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let target = accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    let listed = ok(&book, &["schedule", "list"]);
    let unopened = only_reversal(&listed);
    assert_eq!(text(unopened, "reason"), "period_not_open");
    assert_eq!(text(unopened, "next_command"), "fa period open FY2026-P04");
    let quiet = ok(&book, &["triage"]);
    assert_eq!(integer(&quiet, "waiting_reversals"), 0);
    assert!(!next_commands(&quiet).contains(&"fa sweep now --json"));

    let opened = ok(&book, &["period", "open", "FY2026-P04"]);
    let waiting = only_reversal(&opened);
    assert_eq!(text(waiting, "entry"), target);
    assert_eq!(text(waiting, "date"), "2026-04-01");
    assert_eq!(text(waiting, "state"), "waiting");
    assert_eq!(text(waiting, "reason"), "no_clock_record");
    assert_eq!(text(waiting, "next_command"), "fa sweep now");
    let triage = ok(&book, &["triage"]);
    assert_eq!(integer(&triage, "waiting_reversals"), 1);
    assert_eq!(integer(&triage, "due_reversals"), 0);
    assert!(next_commands(&triage).contains(&"fa sweep now --json"));

    ok(&book, &["sweep", "now"]);
    let done = ok(&book, &["triage"]);
    assert_eq!(integer(&done, "waiting_reversals"), 0);
    assert!(!next_commands(&done).contains(&"fa sweep now --json"));

    // With a clock record that reaches the date, the opening itself mints
    // and names the reversal.
    accrue(&dir, &book, &evidence, "2026-04-30", "2026-05-01");
    let opened = ok(&book, &["period", "open", "FY2026-P05"]);
    let minted = only_reversal(&opened);
    assert_eq!(text(minted, "state"), "minted");
    assert_eq!(text(minted, "reversal").len(), 32);
}

/// fa-r8zg.33: from the second month on the book does have a clock record,
/// only an older one. The reversal says so until a later record arrives, and
/// triage does not send anyone to sweep before that day.
#[test]
fn a_reversal_after_the_last_clock_record_is_shown_as_waiting_in_every_later_month() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    record_tick(&book, "2026-03-31T12:00:00Z");
    accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    for period in ["FY2026-P04", "FY2026-P05"] {
        ok(&book, &["period", "open", period]);
        let listed = ok(&book, &["schedule", "list"]);
        assert_eq!(text(&listed, "clock_day"), "2026-03-31");
        let waiting = only_reversal(&listed);
        assert_eq!(text(waiting, "state"), "waiting", "{period}");
        assert_eq!(text(waiting, "reason"), "clock_record_before_date");
        assert!(text(waiting, "detail").contains("on or after 2026-04-01"));
        let triage = ok(&book, &["triage"]);
        assert_eq!(integer(&triage, "waiting_reversals"), 1);
        let commands = next_commands(&triage);
        assert!(!commands.contains(&"fa sweep now --json"), "{commands:?}");
        assert!(
            commands.contains(&"fa schedule list --json"),
            "{commands:?}"
        );
    }

    record_tick(&book, "2026-04-01T12:00:00Z");
    let due = ok(&book, &["schedule", "list"]);
    assert_eq!(text(only_reversal(&due), "state"), "due");
    let swept = ok(&book, &["sweep", "now", "--no-tick"]);
    assert_eq!(integer(&swept, "reversals_minted"), 1);
    assert_eq!(text(&swept, "tick_source"), "daemon_clock");

    accrue(&dir, &book, &evidence, "2026-04-30", "2026-05-01");
    let next_month = ok(&book, &["schedule", "list"]);
    assert_eq!(
        text(only_reversal(&next_month), "reason"),
        "clock_record_before_date"
    );
}

/// fa-r8zg.33: a month without its scheduled reversal is not ready to close.
/// The rehearsal shows it, the close refuses it, and closing without it needs
/// a stated reason. A month that has its reversal closes as before.
#[test]
fn a_month_with_a_waiting_reversal_is_not_ready_to_close() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let target = accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    ok(&book, &["period", "open", "FY2026-P04"]);
    ok(
        &book,
        &[
            "close",
            "start",
            "--run",
            "april",
            "--period",
            "FY2026-P04",
            "--tasks",
            r#"[{"id":"soft-close","transition":"soft-close"}]"#,
        ],
    );
    let rehearse = || ok(&book, &["close", "dry-run", "--run", "april"]);
    let rehearsed = rehearse();
    let waiting = get(&rehearsed, "waiting_reversals").as_arr().unwrap();
    assert_eq!(waiting.len(), 1, "{}", rehearsed.render());
    assert_eq!(text(&waiting[0], "entry"), target);
    let at = head(&book);
    for transition in ["soft-close", "close"] {
        let (code, refused) = run(
            &book,
            &[
                "period",
                transition,
                "FY2026-P04",
                "--reason",
                "Scheduled",
                "--yes",
            ],
        );
        assert_eq!(code, 3, "{}", refused.render());
        assert_eq!(text(&refused, "refusal_id"), "FA-REF-216");
        assert!(text(&refused, "message").contains(&target));
        // The fix that the next step below runs.
        assert_eq!(
            text(get(get(&refused, "refusal"), "fix"), "command"),
            "fa sweep now"
        );
        assert_eq!(head(&book), at, "a refused {transition} writes nothing");
    }
    let unexplained = [
        "period",
        "close",
        "FY2026-P04",
        "--reason",
        "Scheduled",
        "--yes",
        "--accept-waiting",
        " ",
    ];
    assert_eq!(run(&book, &unexplained).0, 2);
    assert_eq!(head(&book), at);

    ok(&book, &["sweep", "now"]);
    let ready = rehearse();
    assert!(
        get(&ready, "waiting_reversals")
            .as_arr()
            .unwrap()
            .is_empty()
    );
    let closed = ok(&book, &["period", "soft-close", "FY2026-P04"]);
    assert!(get(&closed, "scheduled").as_arr().unwrap().is_empty());

    // The other way out: the reversal is left out, and the close says so.
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let target = accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    ok(&book, &["period", "open", "FY2026-P04"]);
    let why = "The landlord confirmed the invoice for May";
    let close = [
        "period",
        "close",
        "FY2026-P04",
        "--reason",
        "Scheduled",
        "--yes",
        "--key",
        "april-close",
        "--accept-waiting",
        why,
    ];
    let closed = ok(&book, &close);
    let left_out = only_reversal(&closed);
    assert_eq!(text(left_out, "entry"), target);
    assert_eq!(text(left_out, "state"), "blocked");
    assert_eq!(text(left_out, "reason"), "period_closed");
    let control = text(&closed, "control_entry");
    let journaled = ok(&book, &["entry", "show", control]).render();
    assert!(
        journaled.contains("1 scheduled reversal(s) of this period left out")
            && journaled.contains(why),
        "{journaled}"
    );

    // The same command again finds that close. Another reason is another
    // request.
    let at = head(&book);
    let again = ok(&book, &close);
    assert_eq!(text(&again, "vid"), control);
    let mut other = close;
    other[9] = "Another reason";
    let (code, refused) = run(&book, &other);
    assert_eq!(code, 6, "{}", refused.render());
    assert_eq!(head(&book), at);

    // The closed month takes no reversal any more, so the listing leads to
    // the first month that does.
    ok(&book, &["sweep", "now"]);
    let next = |book: &Path| {
        let listed = ok(book, &["schedule", "list"]);
        text(only_reversal(&listed), "next_command").to_owned()
    };
    assert_eq!(next(&book), "fa period open FY2026-P05");
    ok(&book, &["period", "open", "FY2026-P05"]);
    reverse_as_told(&book, &next(&book), &target, "2026-05-01");
    let listed = ok(&book, &["schedule", "list"]);
    assert!(get(&listed, "scheduled").as_arr().unwrap().is_empty());
}

/// Run the listed command that reverses `entry` on `date`, with a reason in
/// place of its placeholder.
fn reverse_as_told(book: &Path, command: &str, entry: &str, date: &str) {
    assert_eq!(
        command,
        format!("fa reverse {entry} --effective {date} --reason Other --description <why>")
    );
    let words: Vec<&str> = command.split(' ').skip(1).collect();
    let (last, words) = words.split_last().unwrap();
    assert_eq!(*last, "<why>");
    let mut words = words.to_vec();
    words.push("The scheduler could not reverse it");
    ok(book, &words);
}

/// fa-r8zg.33: reversing an accrual by hand ends its schedule. When that was
/// a mistake and is undone, the accrual stands again and nothing would ever
/// reverse it: the listing and the close say so, and name the entry that a
/// person reverses. Undoing the scheduler's own reversal is a decision.
#[test]
fn an_accrual_whose_hand_made_reversal_was_undone_is_not_forgotten() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let target = accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    ok(&book, &["period", "open", "FY2026-P04"]);
    let reverse = |entry: &str| {
        let done = ok(&book, &["reverse", entry, "--reason", "DataEntryError"]);
        text(&done, "vid").to_owned()
    };
    let scheduled = || {
        let listed = ok(&book, &["schedule", "list"]);
        get(&listed, "scheduled").as_arr().unwrap().to_vec()
    };
    let mistake = reverse(&target);
    assert!(scheduled().is_empty());
    let standing = reverse(&mistake);

    let swept = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&swept, "reversals_minted"), 0);
    let items = scheduled();
    assert_eq!(items.len(), 1);
    assert_eq!(text(&items[0], "entry"), target);
    assert_eq!(text(&items[0], "state"), "blocked");
    assert_eq!(text(&items[0], "reason"), "reversal_undone");
    let (code, refused) = run(&book, &["period", "soft-close", "FY2026-P04"]);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-216");
    assert!(text(&refused, "message").contains(&standing));

    reverse_as_told(
        &book,
        text(&items[0], "next_command"),
        &standing,
        "2026-04-01",
    );
    assert!(scheduled().is_empty());
    ok(&book, &["period", "soft-close", "FY2026-P04"]);

    // The scheduler reversed this one on its date; a person put it back.
    let kept = accrue(&dir, &book, &evidence, "2026-03-30", "2026-04-02");
    let swept = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&swept, "reversals_minted"), 1);
    let looked_up = fa_journal::rows::reversal_vid(fgdb_types::VId(
        u128::from_str_radix(&kept, 16).expect("an entry id"),
    ));
    reverse(&format!("{:032x}", looked_up.0));
    assert!(scheduled().is_empty());
}

/// fa-r8zg.33: closing a month does not by itself give the right to read the
/// book, so the refusal then counts the missing reversals and names none.
/// A whole close run accepts no exception, and says where one is made.
#[test]
fn a_close_names_missing_reversals_only_to_a_reader_and_where_to_accept_them() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let target = accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    ok(&book, &["period", "open", "FY2026-P04"]);
    let token = dir.join("closer.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "closer",
            "--profile",
            "human",
            "--out",
            &token,
            "--grant",
            "issue_capability",
            "--op",
            "close",
            "--grant",
            "close",
        ],
    );
    let soft_close = ["period", "soft-close", "FY2026-P04"];
    let mut confined = vec!["--token", token.as_str()];
    confined.extend(soft_close);
    let (code, refused) = run(&book, &confined);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-216");
    assert!(text(&refused, "message").contains("1 scheduled reversal(s)"));
    assert!(!refused.render().contains(&target), "{}", refused.render());
    let (_, owner) = run(&book, &soft_close);
    assert!(text(&owner, "message").contains(&target));

    confined.extend(["--accept-waiting", "Reversed by hand in May"]);
    let closed = ok(&book, &confined);
    assert_eq!(get(&closed, "scheduled"), &Json::Null);

    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    ok(&book, &["period", "open", "FY2026-P04"]);
    ok(
        &book,
        &[
            "close",
            "start",
            "--run",
            "april",
            "--period",
            "FY2026-P04",
            "--tasks",
            r#"[{"id":"soft-close","transition":"soft-close"}]"#,
        ],
    );
    let task = ["--run", "april", "--task", "soft-close"];
    let request = ["--key", "april", "--reason", "Scheduled"];
    let mut whole = vec!["close", "run", "--yes"];
    whole.extend(task);
    whole.extend(request);
    let (code, refused) = run(&book, &whole);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-216");
    let fix = text(&refused, "fix");
    assert!(fix.contains("fa close step --run <name> --task <task> --dry-run"));
    let mut step = vec!["close", "step", "--dry-run"];
    step.extend(task);
    step.extend(request);
    step.extend(["--accept-waiting", "Reversed by hand in May"]);
    ok(&book, &step);
}

/// fa-r8zg.33: a close plan that accepts missing reversals accepts the ones
/// its approvers saw. Another one that appears afterwards needs a new plan.
#[test]
fn a_close_plan_does_not_cover_a_reversal_scheduled_after_it() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    ok(&book, &["period", "open", "FY2026-P04"]);
    let file = |name: &str| dir.join(name).display().to_string();
    let plan = |out: &str, accept: bool| {
        let mut args = vec!["period", "soft-close", "FY2026-P04", "--plan-out", out];
        if accept {
            args.extend(["--accept-waiting", "Reversed by hand in May"]);
        }
        run(&book, &args)
    };
    let (code, refused) = plan(&file("unaccepted.plan"), false);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-216");
    let first = file("first.plan");
    let (code, planned) = plan(&first, true);
    assert_eq!(code, 0, "{}", planned.render());

    let later = accrue(&dir, &book, &evidence, "2026-03-30", "2026-04-02");
    let at = head(&book);
    let (code, refused) = run(
        &book,
        &["period", "soft-close", "FY2026-P04", "--plan", &first],
    );
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-216");
    assert!(text(&refused, "message").contains(&later));
    assert_eq!(head(&book), at);

    let second = file("second.plan");
    let (code, planned) = plan(&second, true);
    assert_eq!(code, 0, "{}", planned.render());
    let closed = ok(
        &book,
        &["period", "soft-close", "FY2026-P04", "--plan", &second],
    );
    assert_eq!(get(&closed, "scheduled").as_arr().unwrap().len(), 2);
}

/// fa-r8zg.33: an attested bank reconciliation covers the reversal's date, so
/// the scheduler may not post it. It is shown as blocked with that reason and
/// the command for a person, never as due, and later sweeps add only their
/// own clock record.
#[test]
fn a_reversal_blocked_by_a_bank_reconciliation_is_shown_as_blocked_not_due() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let intent = write(
        &dir,
        "bank-accrual.json",
        r#"{"class":"Adjusting","effective_date":"2026-03-31","idempotency_key":"bank-accrual","reverse_on":"2026-04-01","legs":[{"side":"debit","account":"1010","amount":"150.00 USD"},{"side":"credit","account":"2000","amount":"150.00 USD"}]}"#,
    );
    let posted = ok(
        &book,
        &["post", "--intent", &intent, "--evidence", &evidence],
    );
    let target = text(&posted, "vid");
    ok(&book, &["period", "open", "FY2026-P04"]);
    let statement = write(
        &dir,
        "april.mt940",
        ":20:APRIL\n:25:RESERVE\n:28C:1\n:60F:C260401USD150,\n:62F:C260430USD150,\n",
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
    ok(
        &book,
        &[
            "bank",
            "reconcile",
            "--import",
            text(&imported, "manifest_oid"),
            "--source-known-at",
            &head(&book).to_string(),
            "--as",
            "statement-reviewer",
            "--grant",
            "privileged",
            "--yes",
        ],
    );

    let swept = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&swept, "reversals_minted"), 0);
    assert_eq!(integer(&swept, "due_reversals_remaining"), 0);
    let listed = ok(&book, &["schedule", "list"]);
    let blocked = only_reversal(&listed);
    assert_eq!(text(blocked, "entry"), target);
    assert_eq!(text(blocked, "state"), "blocked", "{}", listed.render());
    assert_eq!(text(blocked, "reason"), "scheduler_refused");
    assert!(text(blocked, "detail").contains("reconciled_through"));
    let by_hand = format!("fa reverse {target} ");
    assert!(text(blocked, "next_command").starts_with(&by_hand));
    let triage = ok(&book, &["triage"]);
    assert_eq!(integer(&triage, "due_reversals"), 0);
    let commands = next_commands(&triage);
    assert!(!commands.contains(&"fa sweep now --json"), "{commands:?}");
    assert!(
        commands.contains(&"fa schedule list --json"),
        "{commands:?}"
    );

    let at = head(&book);
    let again = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&again, "reversals_minted"), 0);
    assert_eq!(
        head(&book),
        at + 2,
        "the clock record and the sweep's index over it, no entry"
    );
}

/// fa-r8zg.33: a report read at an instant that rests on a command's clock
/// record verifies offline, and the verifier names whose clock it was. The
/// book declares no opening date: a report bundle cannot yet authenticate that
/// policy for a report read at an instant (FA-REF-126).
#[test]
fn a_report_at_a_command_recorded_instant_verifies_offline_and_names_that_clock() {
    let dir = directory();
    let (book, evidence) = cli_only_book_with(&dir, &[]);
    accrue(&dir, &book, &evidence, "2026-03-31", "2026-04-01");
    ok(&book, &["period", "open", "FY2026-P04"]);
    let swept = ok(&book, &["sweep", "now"]);
    let observed = u64::try_from(integer(&swept, "tick_utc_ns")).unwrap();
    let instant = fa_time::UtcInstant::from_unix_ns(observed).to_string();
    let path = |name: &str| dir.join(name).display().to_string();
    let (certificate, bundle, receipt) = (path("tb.cert"), path("tb.fab"), path("tb.receipt"));
    // `--certify` answers with two lines, the report and its certificate.
    let certified = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&book)
        .args(["--via", "direct", "tb", "--period", "FY2026-P04"])
        .args(["--as-known-at", &instant, "--certify"])
        .args(["--certificate-out", &certificate, "--json"])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .stdin(Stdio::null())
        .output()
        .expect("run fa");
    assert!(
        certified.status.success(),
        "{}{}",
        String::from_utf8_lossy(&certified.stdout),
        String::from_utf8_lossy(&certified.stderr)
    );
    ok(&book, &["checkpoint", "create", "--grant", "witness"]);
    let produced = ok(
        &book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &certificate,
            "--out",
            &bundle,
            "--receipt-out",
            &receipt,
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
    let grade = r#""source_grade":"corroborated_command_clock""#;
    assert!(offline.stdout.contains(grade), "{}", offline.stdout);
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
                "--sign-key",
                &signing_key(&book, "controller"),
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
    record_tick(&book, "2026-03-31T12:00:00Z");
    let march = ok(&book, &["sweep", "now", "--no-tick"]);
    assert_eq!(integer(&march, "recurring_posted"), 2);
    assert_eq!(integer(&march, "recurring_blocked"), 0);
    assert!(
        get(&march, "blocked_recurring_occurrences")
            .as_arr()
            .unwrap()
            .is_empty()
    );

    record_tick(&book, "2026-04-30T12:00:00Z");
    let april = ok(&book, &["schedule", "sweep", "--no-tick"]);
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
        .args(["--via", "direct", "sweep", "now", "--no-tick"])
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
            "--sign-key",
            &signing_key(&book, "controller"),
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

    let swept = ok(&book, &["sweep", "now", "--no-tick"]);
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
            "--sign-key",
            &signing_key(book, "controller"),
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

/// fa-udh9: a schedule with a month left to post keeps its accounts posting
/// leaves. The refusal names the schedule and the command that settles it,
/// and records nothing; once the schedule is cancelled the account becomes a
/// summary.
#[test]
fn a_promotion_names_the_live_definitions_that_still_post_to_the_account() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let template = write(
        &dir,
        "rent.json",
        &format!(
            r#"{{"effective_date":"2026-03-31","description":"Monthly rent","idempotency_key":"month-end","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"6000","amount":"150.00 USD"}},{{"side":"credit","account":"1010","amount":"150.00 USD"}}]}}"#
        ),
    );
    let file = dir.join("rent.plan");
    let file = file.to_str().unwrap();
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
            "--sign-key",
            &signing_key(&book, "controller"),
        ],
    );
    ok(
        &book,
        &[
            "schedule",
            "recurring",
            "create",
            "rent",
            "--plan",
            file,
            "--approval",
            text(&approval, "approval_vid"),
        ],
    );

    let before = head(&book);
    for account in ["6000", "1010"] {
        let (status, refused) = run(&book, &["chart", "promote", account, "--on", "2026-02-28"]);
        assert_eq!(status, 3, "{}", refused.render());
        assert_eq!(text(&refused, "refusal_id"), "FA-REF-002");
        assert!(
            text(&refused, "message").contains("recurring schedule `rent` would still post to it"),
            "{}",
            refused.render()
        );
        assert!(
            text(&refused, "fix").contains("fa schedule recurring cancel rent --reason <why>"),
            "{}",
            refused.render()
        );
        assert!(
            text(&refused, "fix").contains(&format!("keep `{account}` as a posting leaf")),
            "{}",
            refused.render()
        );
    }
    assert_eq!(head(&book), before, "a refused promotion records nothing");

    ok(
        &book,
        &[
            "schedule",
            "recurring",
            "cancel",
            "rent",
            "--reason",
            "the rent moves to the new office's account",
        ],
    );
    ok(&book, &["chart", "promote", "6000", "--on", "2026-02-28"]);
}

/// fa-o48x: a schedule whose template posts to a summary account is refused
/// when it is planned, before anyone approves it. The refusal is the one the
/// first occurrence would have met, and no plan file is written. (Recording
/// an approved plan checks again: `genesis::recurring::
/// a_chart_change_after_planning_is_refused_when_the_schedule_is_recorded`.)
#[test]
fn a_recurring_schedule_naming_a_summary_account_is_refused_at_creation() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    ok(&book, &["chart", "promote", "6000", "--on", "2026-02-28"]);
    let template = write(
        &dir,
        "rent.json",
        &format!(
            r#"{{"effective_date":"2026-03-31","description":"Monthly rent","idempotency_key":"month-end","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"6000","amount":"150.00 USD"}},{{"side":"credit","account":"1010","amount":"150.00 USD"}}]}}"#
        ),
    );
    let file = dir.join("rent.plan");
    let file = file.to_str().unwrap();
    let before = head(&book);
    let create = |template: &str| {
        run(
            &book,
            &[
                "schedule",
                "recurring",
                "create",
                "rent",
                "--template",
                template,
                "--every-months",
                "1",
                "--month-end",
                "ClampToMonthEnd",
                "--dry-run",
                "--plan-out",
                file,
            ],
        )
    };
    // What speaks for one entry has no place in a template either.
    let reasoned = std::fs::read_to_string(&template).unwrap().replacen(
        '{',
        r#"{"allow_duplicate":"Rent again","#,
        1,
    );
    let reasoned = write(&dir, "reasoned.json", &reasoned);
    let (status, refused) = create(&reasoned);
    assert_eq!(status, 2, "{}", refused.render());
    assert!(
        refused.render().contains("speaks for one"),
        "{}",
        refused.render()
    );

    let (status, refused) = create(&template);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-002");
    assert!(
        text(&refused, "message").contains("leg 0 posts to `6000`, a summary account"),
        "{}",
        refused.render()
    );
    assert_eq!(head(&book), before, "a refused plan records nothing");
    assert!(
        !std::path::Path::new(file).exists(),
        "a refused plan writes no plan file"
    );
}

const DAY_NS: u64 = 86_400_000_000_000;

/// This host's clock, as the command under test reads it.
fn now_ns() -> u64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970");
    u64::try_from(since.as_nanos()).expect("nanoseconds fit u64")
}

fn instant(ns: u64) -> String {
    fa_time::UtcInstant::from_unix_ns(ns).to_string()
}

/// A 10.00 USD hold on the reserve bank account, without its timeout.
fn hold_intent(dir: &Path, key: &str) -> String {
    write(
        dir,
        &format!("{key}.json"),
        &format!(
            r#"{{"class":"Pending","effective_date":"2026-03-15","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"10.00 USD"}},{{"side":"credit","account":"1010","amount":"10.00 USD"}}]}}"#
        ),
    )
}

/// The reserve bank account's pending credits in March; none before any
/// entry names it.
fn reserved(book: &Path) -> Option<String> {
    let tb = ok(book, &["tb", "--period", "FY2026-P03"]);
    let rows = get(&tb, "rows").as_arr().unwrap();
    rows.iter()
        .find(|row| text(row, "code") == "1010")
        .map(|row| text(row, "credits_pending").to_owned())
        .filter(|pending| pending != "0.00 USD")
}

/// The book's latest clock record, read through the library.
fn latest_tick(book: &Path) -> Option<fa_journal::Tick> {
    let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
    let opened = fa::Book::open_dir(book, keys, fa::Entropy::production()).unwrap();
    let reader = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    opened.latest_tick(&reader).unwrap().unwrap()
}

/// fa-o9b7: in a book without the daemon whose last clock record is 20 days
/// old, a 7-day hold counts from the moment it is posted. `fa reserve`
/// records this host's clock first and shows the deadline as an instant; the
/// next `fa sweep now` keeps the hold, and an exact retry writes nothing, not
/// even a clock record. Planted: the old behaviour, which `--no-tick` keeps
/// on request, counts from the 20-day-old record, so that hold is 13 days
/// past its deadline when it is posted and the same sweep releases it.
#[test]
fn a_timed_hold_counts_from_the_moment_it_is_posted() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let recorded = now_ns() - 20 * DAY_NS;
    record_tick(&book, &instant(recorded));
    let week = (7 * DAY_NS).to_string();

    let stale = hold_intent(&dir, "stale");
    let planted = ok(
        &book,
        &[
            "reserve",
            "--intent",
            &stale,
            "--evidence",
            &evidence,
            "--timeout-ns",
            &week,
            "--no-tick",
        ],
    );
    assert_eq!(
        integer(&planted, "deadline_utc_ns"),
        i128::from(recorded + 7 * DAY_NS),
        "{}",
        planted.render()
    );
    assert_eq!(get(&planted, "clock_entry"), &Json::Null);

    let fresh = hold_intent(&dir, "fresh");
    let args = [
        "reserve",
        "--intent",
        &fresh,
        "--evidence",
        &evidence,
        "--timeout-ns",
        &week,
    ];
    let before = now_ns();
    let posted = ok(&book, &args);
    let after = now_ns();
    let deadline = u64::try_from(integer(&posted, "deadline_utc_ns")).unwrap();
    assert!(
        (before + 7 * DAY_NS..=after + 7 * DAY_NS).contains(&deadline),
        "the deadline counts from the posting: {}",
        posted.render()
    );
    assert_eq!(text(&posted, "deadline"), instant(deadline));
    let clock = text(&posted, "clock_entry").to_owned();
    let tick = latest_tick(&book).expect("the command's clock record");
    assert_eq!(format!("{:032x}", tick.entry.0), clock);
    assert_eq!(tick.observed_utc_ns + 7 * DAY_NS, deadline);
    assert_eq!(reserved(&book).as_deref(), Some("20.00 USD"));

    let at = head(&book);
    let again = ok(&book, &args);
    assert_eq!(text(&again, "vid"), text(&posted, "vid"));
    assert_eq!(head(&book), at, "a retry records no clock either");

    let swept = ok(&book, &["sweep", "now"]);
    assert_eq!(integer(&swept, "expired"), 1, "{}", swept.render());
    assert_eq!(integer(&swept, "due_holds_remaining"), 0);
    assert_eq!(
        reserved(&book).as_deref(),
        Some("10.00 USD"),
        "the fresh hold is still held"
    );
}

/// fa-o9b7: recording the clock takes the witness op. A clerk's token
/// without it is refused before anything is written, and the refusal names
/// the ways out, which never count from an old record. Asked for
/// explicitly, `--no-tick` still posts the hold counted from the latest
/// record, and the result warns which record that is and when it was made.
#[test]
fn a_timed_hold_without_witness_is_refused_before_anything_is_written() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let recorded = now_ns() - 20 * DAY_NS;
    record_tick(&book, &instant(recorded));
    let token = dir.join("clerk.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "clerk",
            "--profile",
            "human",
            "--op",
            "read",
            "--op",
            "post",
            "--grant",
            "read",
            "--grant",
            "post",
            "--grant",
            "issue_capability",
            "--out",
            &token,
        ],
    );
    hold_intent(&dir, "clerk-hold");
    let week = (7 * DAY_NS).to_string();
    let reserve = [
        "--token",
        &token,
        "reserve",
        "--intent",
        "clerk-hold.json",
        "--evidence",
        &evidence,
        "--timeout-ns",
        &week,
    ];
    let (code, refused) = run_at(Some(&dir), &book, &reserve);
    assert_eq!(code, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-011");
    let rendered = refused.render();
    assert!(rendered.contains("witness"), "{rendered}");
    assert!(!rendered.contains("--no-tick"), "{rendered}");
    assert!(rendered.contains("--bootstrap-system"), "{rendered}");
    let tick = latest_tick(&book).unwrap();
    assert_eq!(tick.observed_utc_ns, recorded, "no clock record was made");
    assert_eq!(reserved(&book), None, "no hold was posted");

    let mut counted = reserve.to_vec();
    counted.push("--no-tick");
    let (code, posted) = run_at(Some(&dir), &book, &counted);
    assert_eq!(code, 0, "{}", posted.render());
    assert_eq!(get(&posted, "clock_entry"), &Json::Null);
    assert_eq!(
        integer(&posted, "deadline_utc_ns"),
        i128::from(recorded + 7 * DAY_NS)
    );
    let said = warnings(&posted);
    assert!(
        said.iter()
            .any(|warning| warning.contains(&instant(recorded))
                && warning.contains(&format!("{:032x}", tick.entry.0))),
        "{said:?}"
    );
    assert_eq!(reserved(&book).as_deref(), Some("10.00 USD"));
}

/// fa-o9b7 with fa-r8zg.56: a book with no clock record yet anchors its
/// first timed hold on the record the command makes; a book whose clock has
/// stopped for more than a year refuses the hold (FA-REF-217) and posts
/// nothing, as the sweep does.
#[test]
fn a_timed_hold_needs_a_running_clock_and_starts_one_in_a_new_book() {
    let week = (7 * DAY_NS).to_string();
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    assert!(latest_tick(&book).is_none());
    let intent = hold_intent(&dir, "first");
    let before = now_ns();
    let posted = ok(
        &book,
        &[
            "reserve",
            "--intent",
            &intent,
            "--evidence",
            &evidence,
            "--timeout-ns",
            &week,
        ],
    );
    let deadline = u64::try_from(integer(&posted, "deadline_utc_ns")).unwrap();
    assert!(deadline >= before + 7 * DAY_NS, "{}", posted.render());
    assert_eq!(reserved(&book).as_deref(), Some("10.00 USD"));

    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    // More than 366 days before this test can run.
    record_tick(&book, "2025-06-01T12:00:00Z");
    let intent = hold_intent(&dir, "stopped");
    let at = head(&book);
    let (code, refused) = run(
        &book,
        &[
            "reserve",
            "--intent",
            &intent,
            "--evidence",
            &evidence,
            "--timeout-ns",
            &week,
        ],
    );
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-217");
    assert!(refused.render().contains("fa schedule confirm-clock"));
    assert_eq!(head(&book), at + 1, "only the reading is recorded");
    assert_eq!(reserved(&book), None);
}

/// fa-o9b7: a saved plan witnesses the book's latest clock record, so a
/// fresh record at commit would invalidate it. The plan shows the deadline
/// it commits, counted from that record, and on a host that records no clock
/// `fa commit --plan` keeps it only when told to with `--no-tick`.
#[test]
fn a_saved_plan_of_a_timed_hold_commits_its_shown_deadline_only_with_no_tick() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let recorded = now_ns() - 20 * DAY_NS;
    record_tick(&book, &instant(recorded));
    let intent = hold_intent(&dir, "planned");
    let week = (7 * DAY_NS).to_string();
    let file = dir.join("hold.plan").display().to_string();
    let at = head(&book);
    let planned = ok(
        &book,
        &[
            "reserve",
            "--intent",
            &intent,
            "--evidence",
            &evidence,
            "--timeout-ns",
            &week,
            "--dry-run",
            "--plan-out",
            &file,
        ],
    );
    assert_eq!(
        integer(&planned, "deadline_utc_ns"),
        i128::from(recorded + 7 * DAY_NS),
        "{}",
        planned.render()
    );
    assert_eq!(head(&book), at, "a rehearsal records no clock");

    let (code, refused) = run(&book, &["commit", "--plan", &file]);
    assert_eq!(code, 2, "{}", refused.render());
    assert!(
        refused.render().contains("--no-tick"),
        "{}",
        refused.render()
    );
    assert_eq!(head(&book), at);
    let committed = ok(&book, &["commit", "--plan", &file, "--no-tick"]);
    let said = warnings(&committed);
    assert!(
        said.iter()
            .any(|warning| warning.contains(&instant(recorded))),
        "{said:?}"
    );
    assert_eq!(reserved(&book).as_deref(), Some("10.00 USD"));
    let at = head(&book);
    let (code, again) = run(&book, &["commit", "--plan", &file]);
    assert_eq!(
        code,
        0,
        "an exact retry needs no --no-tick: {}",
        again.render()
    );
    assert_eq!(get(&again, "already_recorded"), &Json::Bool(true));
    assert_eq!(head(&book), at);
}

/// fa-o9b7: the clock checks read the book's clock records. A capability
/// that holds `post` but not `read` cannot see them, so its `--no-tick` hold
/// is posted as before the checks, and the result warns that nothing was
/// checked. Planted: refusing it would stop a clerk posting a hold at all,
/// and posting it silently would hide that its anchor went unchecked.
#[test]
fn a_timed_hold_whose_clock_cannot_be_read_is_posted_with_a_warning() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    record_tick(&book, &instant(now_ns() - 20 * DAY_NS));
    let token = dir.join("poster.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "poster",
            "--profile",
            "human",
            "--op",
            "post",
            "--grant",
            "post",
            "--grant",
            "issue_capability",
            "--out",
            &token,
        ],
    );
    // A token session names host files relative to the directory it runs in.
    hold_intent(&dir, "poster-hold");
    let week = (7 * DAY_NS).to_string();
    let (code, posted) = run_at(
        Some(&dir),
        &book,
        &[
            "--token",
            &token,
            "reserve",
            "--intent",
            "poster-hold.json",
            "--evidence",
            &evidence,
            "--timeout-ns",
            &week,
            "--no-tick",
        ],
    );
    assert_eq!(code, 0, "{}", posted.render());
    let said = warnings(&posted);
    assert!(
        said.iter()
            .any(|warning| warning.contains("was not checked")),
        "{said:?}"
    );
    assert_eq!(reserved(&book).as_deref(), Some("10.00 USD"));
}

/// A 10.00 USD hold whose intent carries its own timeout, as an MCP client
/// may send it: fad cannot see such a timeout before the command runs.
fn timed_hold_intent(dir: &Path, key: &str, timeout_ns: u64) -> String {
    write(
        dir,
        &format!("{key}.json"),
        &format!(
            r#"{{"class":"Pending","effective_date":"2026-03-15","idempotency_key":"{key}","timeout_ns":{timeout_ns},"legs":[{{"side":"debit","account":"6000","amount":"10.00 USD"}},{{"side":"credit","account":"1010","amount":"10.00 USD"}}]}}"#
        ),
    )
}

/// fa-o9b7: a timed hold the command records no clock for counts from the
/// book's latest record, and is refused, with nothing written, where that
/// record cannot be right: in a book whose clock has stopped for more than a
/// year (FA-REF-217), and when the latest record is not corroborated
/// (FA-REF-144), because the kernel would then count from an older one.
/// Both under `--no-tick` and through a daemon with timed work; once the
/// clock corroborates again the daemon's latest record is the anchor, with
/// no warning. Planted: without the check the `--no-tick` and daemon holds
/// here post, the ones behind the uncorroborated record counted from a day
/// earlier. (The first plain reserve was refused before it too, after its
/// reading opened the gap.)
#[test]
fn a_hold_counts_from_no_record_behind_a_clock_gap_or_an_uncorroborated_one() {
    use fa_cli::cli::DaemonClock;
    let day = DAY_NS.to_string();

    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    // More than 366 days before this test can run.
    record_tick(&book, "2025-06-01T12:00:00Z");
    let gap = hold_intent(&dir, "gap");
    let mut reserve = vec![
        "reserve",
        "--intent",
        &gap,
        "--evidence",
        &evidence,
        "--timeout-ns",
        &day,
    ];
    let (code, refused) = run(&book, &reserve);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-217");
    let at = head(&book);
    reserve.push("--no-tick");
    let (code, refused) = run(&book, &reserve);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-217");
    let timed = timed_hold_intent(&dir, "gap-daemon", DAY_NS);
    let (code, refused) = run_in_daemon(
        &dir,
        &book,
        DaemonClock::Recorded,
        &["reserve", "--intent", &timed, "--evidence", &evidence],
    );
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-217");
    assert_eq!(head(&book), at, "nothing is written in a clock gap");
    assert_eq!(reserved(&book), None);

    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let corroborated = now_ns() - 2 * DAY_NS;
    record_tick(&book, &instant(corroborated));
    let stepped = now_ns() - DAY_NS;
    record_judged_tick(&book, &instant(stepped), false);
    let at = head(&book);
    let hold = hold_intent(&dir, "stepped");
    let (code, refused) = run(
        &book,
        &[
            "reserve",
            "--intent",
            &hold,
            "--evidence",
            &evidence,
            "--timeout-ns",
            &day,
            "--no-tick",
        ],
    );
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-144");
    assert!(
        text(&refused, "message").contains(&instant(corroborated)),
        "{}",
        refused.render()
    );
    let timed = timed_hold_intent(&dir, "stepped-daemon", DAY_NS);
    let daemon_reserve = ["reserve", "--intent", &timed, "--evidence", &evidence];
    let (code, refused) = run_in_daemon(&dir, &book, DaemonClock::Recorded, &daemon_reserve);
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-144");
    assert!(
        refused.render().contains("restart fad"),
        "{}",
        refused.render()
    );
    assert_eq!(
        head(&book),
        at,
        "nothing is written behind an uncorroborated record"
    );
    assert_eq!(reserved(&book), None);

    let latest = now_ns();
    record_tick(&book, &instant(latest));
    let (code, posted) = run_in_daemon(&dir, &book, DaemonClock::Recorded, &daemon_reserve);
    assert_eq!(code, 0, "{}", posted.render());
    assert_eq!(get(&posted, "clock_entry"), &Json::Null);
    assert_eq!(
        integer(&posted, "deadline_utc_ns"),
        i128::from(latest + DAY_NS),
        "{}",
        posted.render()
    );
    assert!(warnings(&posted).is_empty(), "{}", posted.render());
    assert_eq!(reserved(&book).as_deref(), Some("10.00 USD"));
}

/// fa-o9b7: `fa post` and a batch record this host's clock before a timed
/// hold as `fa reserve` does. Under `--record-refusal` a timed hold the
/// kernel refuses is recorded as refused with no clock record before it,
/// and its retry writes nothing. Planted: the earlier order recorded the
/// clock first, and again on every retry, because a refusal is no posted
/// entry for the retry to find.
#[test]
fn a_timed_hold_records_the_clock_through_post_and_batch_and_not_for_a_recorded_refusal() {
    let dir = directory();
    let (book, evidence) = cli_only_book(&dir);
    let recorded = now_ns() - 20 * DAY_NS;
    record_tick(&book, &instant(recorded));
    let day = DAY_NS.to_string();

    let unbalanced = write(
        &dir,
        "unbalanced.json",
        r#"{"class":"Pending","effective_date":"2026-03-15","idempotency_key":"unbalanced","timeout_ns":86400000000000,"legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1010","amount":"9.99 USD"}]}"#,
    );
    let refused_post = [
        "post",
        "--intent",
        &unbalanced,
        "--evidence",
        &evidence,
        "--record-refusal",
    ];
    let at = head(&book);
    let (code, first) = run(&book, &refused_post);
    assert_eq!(code, 3, "{}", first.render());
    assert_eq!(text(&first, "refusal_id"), "FA-REF-001");
    assert_eq!(head(&book), at + 1, "only the refusal is recorded");
    assert_eq!(latest_tick(&book).unwrap().observed_utc_ns, recorded);
    let (code, again) = run(&book, &refused_post);
    assert_eq!(code, 3, "{}", again.render());
    assert_eq!(
        get(&again, "detail").get("already_recorded"),
        Some(&Json::Bool(true)),
        "{}",
        again.render()
    );
    assert_eq!(head(&book), at + 1, "a retry records no clock");

    let hold = hold_intent(&dir, "posted-hold");
    let before = now_ns();
    let posted = ok(
        &book,
        &[
            "post",
            "--intent",
            &hold,
            "--evidence",
            &evidence,
            "--timeout-ns",
            &day,
        ],
    );
    let tick = latest_tick(&book).unwrap();
    assert!(tick.observed_utc_ns >= before, "{}", posted.render());
    assert_eq!(
        text(&posted, "clock_entry"),
        format!("{:032x}", tick.entry.0)
    );
    assert_eq!(
        integer(&posted, "deadline_utc_ns"),
        i128::from(tick.observed_utc_ns + DAY_NS)
    );

    let batch = write(
        &dir,
        "held-batch.json",
        &format!(
            r#"{{"idempotency_key":"held-batch","intents":[{{"class":"Pending","effective_date":"2026-03-15","idempotency_key":"batch-hold","timeout_ns":{DAY_NS},"evidence":["{evidence}"],"legs":[{{"side":"debit","account":"6000","amount":"10.00 USD"}},{{"side":"credit","account":"1010","amount":"10.00 USD"}}]}}]}}"#
        ),
    );
    let ahead = latest_tick(&book).unwrap();
    ok(&book, &["post", "--intent", &batch]);
    let batch_tick = latest_tick(&book).unwrap();
    assert_ne!(
        batch_tick.entry, ahead.entry,
        "the batch recorded the clock"
    );
    assert!(batch_tick.observed_utc_ns >= ahead.observed_utc_ns);
    assert_eq!(reserved(&book).as_deref(), Some("20.00 USD"));
}
