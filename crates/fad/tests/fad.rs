//! `fad` with real processes and a real Unix socket (bead fa-i8j): the
//! writer lease is exclusive (a second daemon exits 6, FA-REF-018), `fa`
//! routes through the daemon that holds it and gets byte-identical answers,
//! every registered verb and subcommand is served by both hosts (the parity
//! gate), stdin and relative paths travel with the request, `stop` releases
//! the lease, and a crashed daemon (SIGKILL) leaves nothing that blocks the
//! next one. `fa` runs in-process through `fa_cli::entry::fa`, the same front
//! door the `fa` binary uses; every `--json` line and every frame is checked
//! against `registries/verbs.toml`.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::client;
use fa_cli::lease::Lease;
use fa_cli::verbs::registry;
use fa_cli::wire::{Op, Request};

#[path = "fad/session_admission.rs"]
mod session_admission;

#[path = "fad/grouped_stage.rs"]
mod grouped_stage;

#[path = "fad/client_signing.rs"]
mod client_signing;

#[path = "fad/resident_recon.rs"]
mod resident_recon;

fn tmp(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        // RCH's private TMPDIR may exceed sockaddr_un's path limit before
        // the real daemon can start. Keep these retained socket fixtures short.
        let d = Path::new("/tmp").join(format!("fad-{}-{name}-{n}", std::process::id()));
        if std::fs::create_dir(&d).is_ok() {
            let d = d.canonicalize().unwrap_or(d);
            assert!(
                d.join("book/fad.sock").as_os_str().as_encoded_bytes().len() < 104,
                "portable Unix socket fixture: {}",
                d.display()
            );
            return d;
        }
        assert!(n < 1_000, "cannot create a scratch directory");
    }
}

fn write(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, text).expect("write fixture");
    p.display().to_string()
}

/// Every robot-mode line names a declared event and carries exactly its fields.
fn checked(stdout: &str) -> Vec<String> {
    let reg = registry().expect("verbs.toml");
    stdout
        .lines()
        .map(|l| {
            let e = reg.check_line(l);
            assert!(e.is_ok(), "{}", e.clone().err().unwrap_or_default());
            e.unwrap_or_default().to_string()
        })
        .collect()
}

/// `fa`, in-process, through the front door: (exit, stdout, stderr).
fn fa(args: &[&str]) -> (u8, String, String) {
    let argv: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    let (code, out) = fa_cli::entry::fa(&argv, true);
    if args.contains(&"--json") {
        checked(&out.stdout);
    }
    (code, out.stdout, out.stderr)
}

fn ok(args: &[&str]) -> String {
    let (code, out, err) = fa(args);
    assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
    out
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":");
    let i = line.find(&pat)? + pat.len();
    let rest = &line[i..];
    if let Some(r) = rest.strip_prefix('"') {
        r.split('"').next()
    } else {
        rest.split([',', '}']).next()
    }
}

/// A book with a chart, an open March, a source document, and one posting.
/// Returns (book dir, document oid).
fn book(dir: &Path) -> (PathBuf, String) {
    book_with_options(dir, &[])
}

fn book_with_options(dir: &Path, options: &[&str]) -> (PathBuf, String) {
    let book = dir.join("book");
    let b = book.display().to_string();
    let mut create = vec![
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Daemon Co",
        "--json",
    ];
    create.extend_from_slice(options);
    ok(&create);
    let chart = write(
        dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--book", &b, "--json"]);
    ok(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    ok(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let source = write(dir, "source.txt", "INVOICE (fad fixture source document)");
    let added = ok(&[
        "document",
        "add",
        &source,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
        "--book",
        &b,
        "--json",
    ]);
    let oid = field(&added, "oid").unwrap_or_default().to_string();
    let rent = write(
        dir,
        "rent.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"rent","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    ok(&[
        "post",
        "--intent",
        &rent,
        "--evidence",
        &oid,
        "--book",
        &b,
        "--json",
    ]);
    (book, oid)
}

/// A running `fad serve`, its stdout kept open (the daemon writes to it again
/// on the way out), and its first line.
struct Daemon {
    child: Child,
    out: BufReader<ChildStdout>,
    serving: String,
}

fn fad(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_fad"))
        .args(args)
        .env_remove("FA_BOOK")
        .output()
        .expect("run fad");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if args.contains(&"--json") {
        checked(&stdout);
    }
    (
        out.status.code().unwrap_or(-1),
        stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn start(book: &Path) -> Daemon {
    start_with_timed_work(book, false)
}

fn start_without_files_root(book: &Path) -> Daemon {
    start_daemon(book, false, None, None)
}

fn start_with_timed_work(book: &Path, bootstrap: bool) -> Daemon {
    let files_root = book.parent().expect("book parent dir");
    start_daemon(book, bootstrap, Some(files_root), None)
}

fn start_daemon(
    book: &Path,
    bootstrap: bool,
    files_root: Option<&Path>,
    fiscal_year: Option<i32>,
) -> Daemon {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fad"));
    command.args(["serve", "--book", &book.display().to_string(), "--json"]);
    if let Some(root) = files_root {
        command.args(["--files-root", &root.display().to_string()]);
    }
    if bootstrap {
        command.arg("--bootstrap-system");
    }
    if let Some(year) = fiscal_year {
        command.args(["--register-fiscal-year", &year.to_string()]);
    }
    let mut child = command
        .env_remove("FA_BOOK")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn fad");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut out = BufReader::new(stdout);
    let mut serving = String::new();
    let _ = out.read_line(&mut serving);
    assert_eq!(
        checked(serving.trim_end()),
        vec!["fad_serving"],
        "fad did not start: {serving}"
    );
    Daemon {
        child,
        out,
        serving,
    }
}

impl Daemon {
    /// Wait for the process to exit; its exit code and the rest of its stdout.
    fn finish(mut self) -> (i32, String) {
        let status = self.child.wait().expect("wait for fad");
        let mut rest = String::new();
        let _ = self.out.read_to_string(&mut rest);
        (status.code().unwrap_or(-1), rest)
    }
}

#[test]
fn short_lived_connections_do_not_exhaust_the_serving_runtime() {
    // A real default-runtime daemon is required: the lab's detached Cx does
    // not exercise the pinned runtime's child-region admission governor.
    // The previous empty per-socket regions failed at connection 1,000 even
    // though each preceding socket and child region had already closed.
    const CONNECTIONS: u64 = 1_105;
    let dir = tmp("connection-lifetime");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let before = ok(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
    let reg = registry().expect("verbs.toml");
    let socket = book.join(&reg.daemon.socket);
    let request = Request {
        op: Op::Status,
        argv: vec!["--json".into()],
        cwd: None,
        stdin: None,
        token: None,
        work_witness: false,
        files: None,
    };
    // start() inherits stderr, so per-connection diagnostics cannot fill an
    // undrained pipe and turn the regression into a logging deadlock.
    let mut daemon = start(&book);
    let pid = daemon.child.id().to_string();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for index in 1..=CONNECTIONS {
            // call() opens and drops a fresh real Unix socket for every ask.
            let response = client::call(&socket, &request, &reg.daemon)
                .unwrap_or_else(|error| panic!("connection {index}: {error}"));
            assert_eq!(
                response.exit, 0,
                "connection {index}: {}{}",
                response.stdout, response.stderr
            );
            assert_eq!(checked(&response.stdout), vec!["fad_status"]);
            assert_eq!(field(&response.stdout, "pid"), Some(pid.as_str()));
            assert_eq!(
                field(&response.stdout, "requests").and_then(|value| value.parse::<u64>().ok()),
                Some(index),
                "each connection must reach the same daemon exactly once"
            );
        }
        let served = ok(&[
            "tb",
            "--period",
            "FY2026-P03",
            "--book",
            &b,
            "--via",
            "fad",
            "--json",
        ]);
        assert_eq!(served, before, "the held book still supplies the same fold");
    }));

    // Release the owned process even when the old lifetime limit reproduces.
    let (stop_code, stopped, stop_error) = fad(&["stop", "--book", &b, "--json"]);
    if stop_code != 0 && daemon.child.try_wait().ok().flatten().is_none() {
        let _ = daemon.child.kill();
    }
    let (exit, rest) = daemon.finish();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    assert_eq!(stop_code, 0, "{stopped}{stop_error}");
    assert_eq!(exit, 0, "{rest}");
    assert_eq!(checked(&rest), vec!["fad_stopped"]);
    assert_eq!(Lease::holder(&book, &reg.daemon.lease), None);
    assert_eq!(
        ok(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]),
        before,
        "clean stop and durable reopen preserve the accounting result"
    );
}

#[test]
fn fiscal_year_launch_maintains_future_created_periods_and_posted_amounts_over_the_real_socket() {
    use fa_cli::json::{self, Json};
    use std::time::{Duration, Instant};
    let dir = tmp("fiscal-cohort");
    let periods = write(
        &dir,
        "calendar.json",
        r#"{"years":[{"fiscal_year":2026,"periods":[{"start":"2026-01-01","end":"2026-01-31"},{"start":"2026-02-01","end":"2026-02-28"},{"start":"2026-03-01","end":"2026-12-31"}]},{"fiscal_year":2027,"periods":[{"start":"2027-01-01","end":"2027-12-31"}]},{"fiscal_year":2028,"periods":[{"start":"2028-01-01","end":"2028-12-31"}]}]}"#,
    );
    let (book, oid) = book_with_options(
        &dir,
        &[
            "--calendar",
            "custom",
            "--periods",
            &periods,
            "--adjustment-periods",
            "0",
        ],
    );
    let b = book.display().to_string();
    let daemon = start_daemon(&book, false, Some(&dir), Some(2027));
    // Always stop the owned process, including after an assertion failure.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let serving = json::parse(daemon.serving.trim()).unwrap();
        let data = serving.get("data").unwrap();
        assert_eq!(data.get("timed_work_enabled"), Some(&Json::Bool(false)));
        assert_eq!(data.get("timed_authority"), Some(&Json::Null));
        let states = data
            .get("register_maintenance")
            .unwrap()
            .get("periods")
            .unwrap()
            .as_arr()
            .unwrap();
        assert_eq!(
            states
                .iter()
                .map(|row| row.get("period").unwrap().as_str().unwrap())
                .collect::<Vec<_>>(),
            ["FY2027-P01", "FY2027-OPEN", "FY2027-CLOSE"]
        );
        assert!(
            states
                .iter()
                .all(|row| row.get("through") == Some(&Json::Null))
        );
        ok(&[
            "period",
            "create",
            "--fiscal-year",
            "2028",
            "--book",
            &b,
            "--json",
        ]);
        ok(&[
            "period",
            "create",
            "--fiscal-year",
            "2027",
            "--book",
            &b,
            "--json",
        ]);
        ok(&["period", "open", "FY2027-P01", "--book", &b, "--json"]);
        let reg = registry().unwrap();
        let posted = client::call(&book.join(&reg.daemon.socket), &Request {
            op: Op::Run,
            argv: ["post", "--intent", "-", "--evidence", &oid, "--book", &b, "--json"].into_iter().map(str::to_owned).collect(),
            cwd: None,
            stdin: Some(br#"{"effective_date":"2027-01-05","idempotency_key":"fiscal-cohort-rent","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#.to_vec()),
            token: None,
            work_witness: false,
            files: None,
        }, &reg.daemon).unwrap();
        assert_eq!(posted.exit, 0, "{}{}", posted.stdout, posted.stderr);
        assert_eq!(checked(&posted.stdout), vec!["posted"]);
        let posted_at: i128 = field(&posted.stdout, "recorded_at")
            .unwrap()
            .parse()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let (code, out, err) = fad(&["status", "--book", &b, "--json"]);
            assert_eq!(code, 0, "{out}{err}");
            let status = json::parse(out.trim()).unwrap();
            let work = status
                .get("data")
                .unwrap()
                .get("register_maintenance")
                .unwrap();
            let state = &work.get("periods").unwrap().as_arr().unwrap()[0];
            if matches!(state.get("through"), Some(Json::Int(at)) if *at >= posted_at) {
                assert_eq!(state.get("error"), Some(&Json::Null));
                break;
            }
            assert!(
                Instant::now() < deadline,
                "P01 did not reach posting prefix {posted_at}: {out}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let verified = ok(&[
            "verify",
            "registers",
            "--period",
            "FY2027-P01",
            "--book",
            &b,
            "--json",
        ]);
        assert!(verified.contains("\"green\":true"), "{verified}");
        let tb = ok(&["tb", "--period", "FY2027-P01", "--book", &b, "--json"]);
        // Stock carries the fixture's 10 USD forward; selected-period activity
        // contains only the new 1 USD posting. Neither may lose prior history.
        assert!(tb.contains("\"debits\":\"11.00 USD\""), "{tb}");
        assert!(tb.contains("\"credits\":\"11.00 USD\""), "{tb}");
        let activity = ok(&[
            "tb",
            "--activity",
            "--period",
            "FY2027-P01",
            "--book",
            &b,
            "--json",
        ]);
        assert!(activity.contains("\"debits\":\"1.00 USD\""), "{activity}");
        assert!(activity.contains("\"credits\":\"1.00 USD\""), "{activity}");
        let other = ok(&[
            "verify",
            "registers",
            "--period",
            "FY2028-P01",
            "--book",
            &b,
            "--json",
        ]);
        assert!(
            other.contains("\"cache_status\":\"uninitialized\""),
            "{other}"
        );
    }));
    let stopped = fad(&["stop", "--book", &b, "--json"]);
    let finished = daemon.finish();
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
    assert_eq!(stopped.0, 0, "{}{}", stopped.1, stopped.2);
    assert_eq!(finished.0, 0, "{}", finished.1);
}

#[test]
fn one_daemon_per_book_and_fa_gets_byte_identical_answers_through_it() {
    let dir = tmp("serve");
    let (book, oid) = book(&dir);
    let b = book.display().to_string();
    let bad = write(
        &dir,
        "bad.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"bad","legs":[{"side":"debit","account":"6000","amount":"5.00 USD"},{"side":"credit","account":"1000","amount":"4.99 USD"}]}"#,
    );
    let expected_package = "a7".repeat(32);
    let asks: Vec<Vec<&str>> = vec![
        vec!["tb", "--period", "FY2026-P03", "--book", &b, "--json"],
        vec!["tb", "--period", "FY2026-P03", "--book", &b],
        vec![
            "explain",
            "balance",
            "1000",
            "--period",
            "FY2026-P03",
            "--book",
            &b,
            "--json",
        ],
        vec!["book", "info", "--book", &b, "--json"],
        vec![
            "post",
            "--intent",
            &bad,
            "--evidence",
            &oid,
            "--book",
            &b,
            "--json",
        ],
        vec!["post", "--intent", &bad, "--evidence", &oid, "--book", &b],
        vec!["entry", "show", "00", "--book", &b, "--json"],
        vec![
            "explain",
            "balance",
            "100",
            "--period",
            "FY2026-P03",
            "--book",
            &b,
            "--json",
        ],
        vec![
            "close",
            "status",
            "--run",
            "missing-issued-statement-package",
            "--package-audience",
            "auditor",
            "--digest",
            &expected_package,
            "--book",
            &b,
            "--json",
        ],
    ];
    let direct: Vec<(u8, String, String)> = asks.iter().map(|a| fa(a)).collect();
    assert_eq!(
        direct[4].0, 3,
        "the unbalanced post is refused: {:?}",
        direct[4]
    );

    let missing_package = direct.last().unwrap();
    assert_eq!(missing_package.0, 3, "{missing_package:?}");
    assert!(
        missing_package.1.contains("FA-REF-215")
            && missing_package.1.contains("this book has no close run"),
        "{missing_package:?}"
    );

    let daemon = start(&book);
    assert_eq!(field(&daemon.serving, "dir"), Some(b.as_str()));
    assert_eq!(field(&daemon.serving, "timed_work_enabled"), Some("false"));
    assert_eq!(field(&daemon.serving, "timed_authority"), Some("null"));
    // A second daemon for the same book is refused: the lease is held.
    let (code, out, err) = fad(&["serve", "--book", &b, "--json"]);
    assert_eq!(code, 6, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-018"), "{out}");
    assert!(Lease::holder(&book, &registry().expect("verbs.toml").daemon.lease).is_some());

    // The same questions through the daemon: the same bytes and exit codes.
    let through: Vec<(u8, String, String)> = asks.iter().map(|a| fa(a)).collect();
    for ((ask, d), t) in asks.iter().zip(&direct).zip(&through) {
        assert_eq!(d, t, "direct vs through fad differ for {ask:?}");
    }
    // Insisting on a direct open while fad holds the lease is a conflict.
    let (code, out, _) = fa(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--via",
        "direct",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 6, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-018"));
    // A write through the daemon.
    let more = write(
        &dir,
        "more.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"more","legs":[{"side":"debit","account":"6000","amount":"2.00 USD"},{"side":"credit","account":"1000","amount":"2.00 USD"}]}"#,
    );
    let posted = ok(&[
        "post",
        "--intent",
        &more,
        "--evidence",
        &oid,
        "--via",
        "fad",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(field(&posted, "event"), Some("posted"), "{posted}");

    let (code, status, _) = fad(&["status", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(field(&status, "serving"), Some("true"), "{status}");
    let answered: u64 = field(&status, "requests")
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!(answered > asks.len() as u64, "{status}");

    let (code, stopped, err) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{stopped}\n{err}");
    assert_eq!(field(&stopped, "event"), Some("fad_stopped"), "{stopped}");
    let (exit, rest) = daemon.finish();
    assert_eq!(exit, 0, "{rest}");
    assert_eq!(checked(&rest), vec!["fad_stopped"], "{rest}");

    // The lease is free again and the daemon's write is in the book.
    assert_eq!(
        Lease::holder(&book, &registry().expect("verbs.toml").daemon.lease),
        None
    );
    let tb = ok(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
    assert!(tb.contains("\"credits\":\"12.00 USD\""), "{tb}");
    let (code, out, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 4, "nothing left to stop: {out}");
}

/// What `fa doctor` and `fa triage` say about the host that answered:
/// (run directly, through fad).
fn host_report(verb: &str) -> Option<(&'static str, &'static str)> {
    match verb {
        "doctor" => Some((
            "held by this command for its duration; no fad serves the book",
            "held by the fad answering this command",
        )),
        "triage" => Some((r#""daemon":"absent""#, r#""daemon":"serving""#)),
        _ => None,
    }
}

#[test]
fn every_registered_verb_and_subcommand_is_served_by_both_hosts() {
    let dir = tmp("parity");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let reg = registry().expect("verbs.toml");
    let mut asks: Vec<Vec<String>> = Vec::new();
    for verb in &reg.verbs {
        let calls: Vec<Vec<String>> = if verb.subcommands.is_empty() {
            vec![vec![verb.name.clone()]]
        } else {
            verb.subcommands
                .iter()
                .map(|sub| vec![verb.name.clone(), sub.clone()])
                .collect()
        };
        for mut call in calls {
            // Both hosts must read one unchanged book. The sweep is the only
            // bare call that writes: it records the host's clock.
            if call == ["schedule", "sweep"] {
                call.push("--no-tick".to_string());
            }
            call.extend(["--book".to_string(), b.clone(), "--json".to_string()]);
            asks.push(call);
        }
    }
    let run = |a: &Vec<String>| {
        let refs: Vec<&str> = a.iter().map(String::as_str).collect();
        fa(&refs)
    };
    let direct: Vec<(u8, String, String)> = asks.iter().map(run).collect();
    let daemon = start(&book);
    let through: Vec<(u8, String, String)> = asks.iter().map(run).collect();
    let mut served = BTreeSet::new();
    for ((ask, d), t) in asks.iter().zip(&direct).zip(&through) {
        assert!(
            t.0 != 5 && !t.1.contains("has no handler"),
            "fad does not serve {ask:?}: {t:?}"
        );
        if ask[..2] == ["book".to_string(), "create".to_string()] {
            // A posture difference: a daemon serves an existing book.
            assert_eq!(t.0, 2, "{t:?}");
            assert!(t.1.contains("a daemon serves an existing one"), "{t:?}");
        } else if let Some((here, there)) = host_report(&ask[0]) {
            // The other: doctor and triage report the host that answered
            // (who holds the lease, whether a daemon serves). Each host
            // says its own; with that one value swapped, the answers match.
            assert!(d.1.contains(here), "direct {ask:?}: {d:?}");
            assert!(t.1.contains(there), "through fad {ask:?}: {t:?}");
            assert_eq!(
                d,
                &(t.0, t.1.replace(there, here), t.2.clone()),
                "direct vs through fad differ for {ask:?}"
            );
        } else {
            assert_eq!(d, t, "direct vs through fad differ for {ask:?}");
        }
        served.insert(ask[0].clone());
    }
    let registered: BTreeSet<String> = reg.verbs.iter().map(|v| v.name.clone()).collect();
    assert_eq!(served, registered);
    let (code, _, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(daemon.finish().0, 0);
}

#[test]
fn bank_layout_follows_the_daemon_files_root_even_with_forwarded_statement_bytes() {
    use fa_cli::cli::{Files, Stdin};
    let dir = tmp("bank-layout");
    let (book, _) = book(&dir);
    let b = book.to_str().unwrap();
    let layout = r#"{"version":1,"name":"rent","headers":["Date","Description","Amount"],"delimiter":";","decimal_separator":",","date_format":"DD/MM/YYYY","booking_date":"Date","reference":"Description","amount":{"column":"Amount","positive":"credit"},"statement":{"instrument_id":"CASH","sequence_number":1,"currency":"USD","statement_date":"2026-03-31","opening_balance":"10,00","closing_balance":"0,00"}}"#;
    let csv = b"Date;Description;Amount\r\n15/03/2026;RENT;-10,00\r\n";
    write(&dir, "rent.json", layout);
    let import = |declaration: &str| {
        let args = [
            "bank",
            "import",
            "-",
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--layout",
            declaration,
            "--via",
            "fad",
            "--book",
            b,
            "--json",
        ]
        .map(str::to_owned);
        fa_cli::entry::fa_with_env_token(
            &args,
            None,
            Files {
                cwd: Some(dir.clone()),
                stdin: Stdin::Forwarded(csv.to_vec()),
            },
            true,
        )
    };
    let daemon = start_without_files_root(&book);
    let (denied, refusal) = import("rent.json");
    let (admitted, inline) = import(layout);
    assert_eq!(fad(&["stop", "--book", b, "--json"]).0, 0);
    assert_eq!(daemon.finish().0, 0);
    assert_eq!(denied, 2, "{refusal:?}");
    assert!(refusal.stdout.contains("--layout"));
    assert!(refusal.stdout.contains("--files-root"));
    assert!(refusal.stdout.contains("inline JSON"));
    assert_eq!(admitted, 0, "{inline:?}");
    assert_eq!(field(&inline.stdout, "already_recorded"), Some("false"));

    let daemon = start(&book);
    let (exit, replay) = import("rent.json");
    assert_eq!(fad(&["stop", "--book", b, "--json"]).0, 0);
    assert_eq!(daemon.finish().0, 0);
    assert_eq!(exit, 0, "{replay:?}");
    assert_eq!(field(&replay.stdout, "already_recorded"), Some("true"));
    assert_eq!(
        field(&replay.stdout, "receipt_hash"),
        field(&inline.stdout, "receipt_hash")
    );
}

#[test]
fn stdin_and_relative_paths_travel_with_the_request() {
    let dir = tmp("files");
    let (book, oid) = book(&dir);
    let b = book
        .canonicalize()
        .unwrap_or(book.clone())
        .display()
        .to_string();
    let reg = registry().expect("verbs.toml");
    let daemon = start(&book);
    let socket = book.join(&reg.daemon.socket);
    let call = |argv: &[&str], cwd: Option<&Path>, stdin: Option<&str>| {
        let request = Request {
            op: Op::Run,
            argv: argv.iter().map(|a| (*a).to_string()).collect(),
            cwd: cwd.map(|c| c.display().to_string()),
            stdin: stdin.map(|s| s.as_bytes().to_vec()),
            token: None,
            work_witness: false,
            files: None,
        };
        assert_eq!(
            reg.check_line(&request.to_json(reg.daemon.protocol).render()),
            Ok("fad_request")
        );
        let response = client::call(&socket, &request, &reg.daemon).expect("fad answers");
        assert_eq!(
            reg.check_line(&response.to_json(reg.daemon.protocol).render()),
            Ok("fad_response")
        );
        response
    };
    let piped = r#"{"effective_date":"2026-03-17","idempotency_key":"piped","legs":[{"side":"debit","account":"6000","amount":"3.00 USD"},{"side":"credit","account":"1000","amount":"3.00 USD"}]}"#;
    let r = call(
        &[
            "post",
            "--intent",
            "-",
            "--evidence",
            &oid,
            "--book",
            &b,
            "--json",
        ],
        None,
        Some(piped),
    );
    assert_eq!(
        (r.exit, field(&r.stdout, "event")),
        (0, Some("posted")),
        "{r:?}"
    );
    // `-` with nothing forwarded is a usage error: the daemon never reads its
    // own stdin on a client's behalf (that would hang the book's one writer).
    let r = call(
        &[
            "post",
            "--intent",
            "-",
            "--evidence",
            &oid,
            "--book",
            &b,
            "--json",
        ],
        None,
        None,
    );
    assert_eq!(r.exit, 2, "{r:?}");
    assert!(r.stdout.contains("no stdin reached the daemon"), "{r:?}");
    write(
        &dir,
        "relative.json",
        r#"{"effective_date":"2026-03-18","idempotency_key":"relative","legs":[{"side":"debit","account":"6000","amount":"4.00 USD"},{"side":"credit","account":"1000","amount":"4.00 USD"}]}"#,
    );
    let r = call(
        &[
            "post",
            "--intent",
            "relative.json",
            "--evidence",
            &oid,
            "--book",
            &b,
            "--json",
        ],
        Some(&dir),
        None,
    );
    assert_eq!(
        (r.exit, field(&r.stdout, "event")),
        (0, Some("posted")),
        "{r:?}"
    );
    // The book is a path in the client's directory too (fa-40l): a relative
    // `--book` resolves against the request's cwd, never the daemon's, and
    // answers exactly as the absolute spelling does. Checked once the daemon
    // has stopped, so a failure leaves no daemon running.
    let nested = dir.join("nested");
    std::fs::create_dir(&nested).expect("nested dir");
    let tb = |spelling: &str, cwd: Option<&Path>| {
        let r = call(
            &["tb", "--period", "FY2026-P03", "--book", spelling, "--json"],
            cwd,
            None,
        );
        (r.exit, r.stdout, r.stderr)
    };
    let absolute = tb(&b, None);
    let spelled: Vec<_> = [
        (dir.as_path(), "book"),
        (dir.as_path(), "./book"),
        (nested.as_path(), "../book"),
    ]
    .into_iter()
    .map(|(cwd, spelling)| (cwd.to_path_buf(), spelling, tb(spelling, Some(cwd))))
    .collect();
    // Without the client's cwd that relative path is in the daemon's own
    // directory, which holds no book.
    let unrooted = tb("book", None);
    // Another book's directory is not this daemon's to serve.
    let other = tmp("other");
    let r = call(
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--book",
            &other.display().to_string(),
            "--json",
        ],
        None,
        None,
    );
    assert_eq!(r.exit, 2, "{r:?}");
    assert!(r.stdout.contains("this fad serves"), "{r:?}");
    let (code, _, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(daemon.finish().0, 0);
    assert_eq!(absolute.0, 0, "{absolute:?}");
    for (cwd, spelling, answer) in spelled {
        assert_eq!(answer, absolute, "cwd={cwd:?} book={spelling}");
    }
    assert_eq!(unrooted.0, 2, "{unrooted:?}");
    assert!(unrooted.1.contains("this fad serves"), "{unrooted:?}");
}

#[test]
fn a_killed_daemon_releases_the_lease_and_the_next_one_replaces_its_socket() {
    let dir = tmp("crash");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let reg = registry().expect("verbs.toml");
    let mut daemon = start(&book);
    daemon.child.kill().expect("SIGKILL fad");
    let _ = daemon.child.wait();
    // The OS released the lock with the process; only a stale socket file remains.
    assert_eq!(Lease::holder(&book, &reg.daemon.lease), None);
    assert!(
        book.join(&reg.daemon.socket).exists(),
        "the crash left its socket"
    );
    let (code, status, _) = fad(&["status", "--book", &b, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(field(&status, "serving"), Some("false"), "{status}");
    // `fa` takes the free lease and opens the book directly.
    let tb = ok(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
    assert!(tb.contains("\"credits\":\"10.00 USD\""), "{tb}");
    // The next daemon proves the socket stale (it holds the lease) and replaces it.
    let again = start(&book);
    let through = ok(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
    assert_eq!(through, tb);
    let (code, _, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(again.finish().0, 0);
    assert!(
        !book.join(&reg.daemon.socket).exists(),
        "a clean stop removes its socket"
    );
}

/// Bare `fa` (plan §15.3; fa-g8em) names the book and whether a fad serves
/// it, from the lease and one status call, without opening the book: the
/// serving daemon keeps its lease and answers the next command.
#[test]
fn bare_fa_reports_whether_a_fad_serves_the_book() {
    let dir = tmp("bare");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let daemon = start(&book);
    let served = ok(&["--book", &b, "--json"]);
    assert_eq!(field(&served, "event"), Some("triage"), "{served}");
    assert_eq!(field(&served, "daemon"), Some("serving"), "{served}");
    assert!(served.contains("a fad serves it"), "{served}");
    // The probe took nothing from the daemon: it still serves.
    let tb = ok(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
    assert!(tb.contains("\"credits\":\"10.00 USD\""), "{tb}");
    let (code, _, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(daemon.finish().0, 0);
    let stopped = ok(&["--book", &b, "--json"]);
    assert_eq!(field(&stopped, "daemon"), Some("absent"), "{stopped}");
}

/// fa-kot3: a fad at work on a long command answers nobody until that one
/// ends. Bare `fa` says so after a short wait of its own, not after a
/// command's five minutes, and does not call that fad dead. Here a listener
/// that takes connections and never answers stands in for the busy fad.
#[test]
fn bare_fa_does_not_wait_for_a_busy_fad() {
    let dir = tmp("busy");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let reg = registry().expect("verbs.toml");
    let lease = Lease::acquire(&book, &reg.daemon.lease, "fad pid=1").expect("the writer lease");
    let listener = std::os::unix::net::UnixListener::bind(book.join(&reg.daemon.socket))
        .expect("listen on the daemon's socket");
    let asked = std::time::Instant::now();
    let busy = ok(&["--book", &b, "--json"]);
    let waited = asked.elapsed();
    let command_limit = std::time::Duration::from_millis(reg.daemon.request_timeout_ms);
    assert!(waited < command_limit / 4, "waited {waited:?}");
    assert_eq!(field(&busy, "daemon"), Some("busy"), "{busy}");
    assert!(busy.contains("at work on another command"), "{busy}");
    // A lease with nobody at the socket is still told apart from that.
    drop(listener);
    let dead = ok(&["--book", &b, "--json"]);
    assert_eq!(field(&dead, "daemon"), Some("not answering"), "{dead}");
    drop(lease);
}

/// fa-ch8m: one `fa` command holds the writer lease until it is done. Bare
/// `fa` does not take it for a fad, and a fad started meanwhile waits for it
/// and then serves the book.
#[test]
fn a_fad_starts_after_the_command_that_is_running() {
    let dir = tmp("after");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let reg = registry().expect("verbs.toml");
    let running = Lease::acquire(&book, &reg.daemon.lease, "fa pid=1").expect("the writer lease");
    let beside = ok(&["--book", &b, "--json"]);
    assert_eq!(field(&beside, "daemon"), Some("absent"), "{beside}");
    let daemon = std::thread::scope(|scope| {
        let started = scope.spawn(|| start(&book));
        std::thread::sleep(std::time::Duration::from_secs(1));
        assert!(!started.is_finished(), "the command still holds the lease");
        drop(running);
        started
            .join()
            .expect("the fad serves once the command is done")
    });
    let tb = ok(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
    assert!(tb.contains("\"credits\":\"10.00 USD\""), "{tb}");
    let (code, _, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(daemon.finish().0, 0);
}

#[test]
fn every_daemon_event_is_emitted_and_fad_refuses_what_it_does_not_know() {
    let dir = tmp("events");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let reg = registry().expect("verbs.toml");
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let (code, out, _) = fad(&["status", "--book", &b, "--json"]);
    assert_eq!(code, 0);
    seen.extend(checked(&out));
    let daemon = start(&book);
    seen.extend(checked(daemon.serving.trim_end()));
    let (code, out, _) = fad(&["status", "--book", &b, "--json"]);
    assert_eq!(code, 0);
    seen.extend(checked(&out));
    let request = Request {
        op: Op::Status,
        argv: vec!["--json".into()],
        cwd: None,
        stdin: None,
        token: None,
        work_witness: false,
        files: None,
    };
    let response =
        client::call(&book.join(&reg.daemon.socket), &request, &reg.daemon).expect("fad answers");
    seen.extend(checked(&request.to_json(reg.daemon.protocol).render()));
    seen.extend(checked(&response.to_json(reg.daemon.protocol).render()));
    // fad's own usage errors follow the same contract.
    let (code, out, _) = fad(&["serv", "--book", &b, "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("did you mean `fad serve`?"), "{out}");
    let (code, out, _) = fad(&["serve", "--json"]);
    assert_eq!(code, 2, "{out}");
    let (code, out, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0);
    seen.extend(checked(&out));
    let (exit, rest) = daemon.finish();
    assert_eq!(exit, 0);
    seen.extend(checked(&rest));
    let daemon_events: BTreeSet<String> = reg.daemon.events.iter().cloned().collect();
    assert!(
        daemon_events.is_subset(&seen),
        "not emitted: {:?}",
        daemon_events.difference(&seen).collect::<Vec<_>>()
    );
    // The schema documents the frames for agents.
    let (code, schema, _) = fa(&["robot-docs", "schema", "fad_request", "--json"]);
    assert_eq!(code, 0);
    assert!(schema.contains("\"name\":\"fad_request\""), "{schema}");
}

#[test]
fn explicit_key_bootstrap_records_ticks_and_clean_stop_releases_the_timed_book() {
    let dir = tmp("timed");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let (code, refusal, _) = fad(&["status", "--book", &b, "--bootstrap-system", "--json"]);
    assert_eq!(code, 2, "{refusal}");
    assert!(refusal.contains("local daemon launch authority"));
    let daemon = start_with_timed_work(&book, true);
    let mut status = String::new();
    // Real process/lifecycle smoke only. Clock-drift and cancellation
    // behavior are deterministic lab scenarios in timed/tests.rs.
    for _ in 0..80 {
        let (_, observed, _) = fad(&["status", "--book", &b, "--json"]);
        status = observed;
        if field(&status, "timed_cycles")
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0)
            >= 2
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let (stopped, stop_output, stop_error) = fad(&["stop", "--book", &b, "--json"]);
    let (exit, remaining) = daemon.finish();
    assert_eq!(stopped, 0, "{stop_output}\n{stop_error}");
    assert_eq!(exit, 0, "{remaining}");
    assert_eq!(
        field(&status, "timed_work_enabled"),
        Some("true"),
        "{status}"
    );
    assert_eq!(
        field(&status, "timed_authority"),
        Some("trusted-local-book-keys"),
        "{status}"
    );
    assert_eq!(
        field(&status, "last_tick_monotonic_ok"),
        Some("true"),
        "{status}"
    );
    assert_eq!(field(&status, "timed_work_error"), Some("null"), "{status}");
    // A corroborated cycle advanced the paged sweep index on the real book.
    assert_eq!(
        field(&status, "sweep_index_current"),
        Some("true"),
        "{status}"
    );
    assert_eq!(
        field(&status, "sweep_index_error"),
        Some("null"),
        "{status}"
    );
    assert!(
        matches!(field(&status, "sweep_index"), Some("rebuilt" | "verified")),
        "{status}"
    );
    let status_json = fa_cli::json::parse(status.trim()).unwrap();
    let reads = status_json
        .get("data")
        .and_then(|data| data.get("expiry_reads"))
        .expect("real daemon status includes expiry discovery work");
    assert_eq!(
        reads.get("used_index"),
        Some(&fa_cli::json::Json::Bool(true))
    );
    assert_eq!(
        reads.get("candidates_read"),
        Some(&fa_cli::json::Json::Int(0))
    );
    assert!(
        matches!(reads.get("substrate_rows_read"), Some(fa_cli::json::Json::Int(n)) if *n > 0),
        "{reads:?}"
    );
    assert_eq!(
        Lease::holder(&book, &registry().unwrap().daemon.lease),
        None
    );
    let reopened = fa::Book::open_dir(
        &book,
        fa::BookKeys::load(&book.join("book.keys")).unwrap(),
        fa::Entropy::deterministic(101),
    )
    .unwrap();
    let reader = fa::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let tick = reopened
        .latest_tick(&reader)
        .unwrap()
        .unwrap()
        .expect("daemon journaled real TimeEvidence");
    let (entry, _) = reopened
        .read_entry(&reader, tick.entry)
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        entry.proposal.control,
        Some(fa_model::ControlPayload::TimeTick {
            source: 0,
            monotonic_ok: true,
            ..
        })
    ));
}

/// Never silent on a panic (fa-y9z): a panicking `fad` exits 5 with exactly
/// one FA-REF-153 error event, never Rust's 101. The panic is the debug
/// build's `FA_TEST_PANIC` trigger; a release build compiles it out.
#[test]
fn a_panicking_daemon_command_is_one_error_event_with_exit_5() {
    let dir = tmp("panic");
    let book = dir.join("book").display().to_string();
    let out = Command::new(env!("CARGO_BIN_EXE_fad"))
        .args(["status", "--book", &book, "--json"])
        .env_remove("FA_BOOK")
        .env("FA_TEST_PANIC", "1")
        .output()
        .expect("run fad");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(5), "{stdout}\n{stderr}");
    assert_eq!(checked(&stdout), vec!["error"], "{stdout}");
    assert!(stdout.contains("\"refusal_id\":\"FA-REF-153\""), "{stdout}");
    assert!(stdout.contains("FA_TEST_PANIC"), "{stdout}");
    assert!(stderr.contains("fad: internal error"), "{stderr}");
}

#[test]
fn concurrent_slow_client_does_not_starve_other_clients_and_unauthorized_stop_is_refused() {
    use fa_cli::wire::encode;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::time::Instant;

    let dir = tmp("concurrent");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let reg = registry().expect("verbs.toml");
    let daemon = start(&book);
    let socket = book.join(&reg.daemon.socket);

    // Directory is 0700 and socket is 0600 (fa-een).
    let dir_mode = std::fs::metadata(&book)
        .expect("book meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        dir_mode, 0o700,
        "book directory must be 0700 (got {dir_mode:o})"
    );
    let sock_mode = std::fs::metadata(&socket)
        .expect("socket meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        sock_mode, 0o600,
        "daemon socket must be 0600 (got {sock_mode:o})"
    );

    // Client A connects and dribbles only 2 bytes of its 4-byte prefix, keeping its
    // connection open without completing a frame.
    let mut slow_client = StdUnixStream::connect(&socket).expect("connect slow client A");
    let req_a = Request {
        op: Op::Status,
        argv: vec!["--json".into()],
        cwd: None,
        stdin: None,
        token: None,
        work_witness: false,
        files: None,
    };
    let frame_a = encode(
        req_a.to_json(reg.daemon.protocol).render().as_bytes(),
        reg.daemon.max_frame_bytes,
    )
    .expect("encode frame A");
    slow_client
        .write_all(&frame_a[..2])
        .expect("write partial prefix");
    slow_client.flush().expect("flush partial prefix");

    // While Client A is stalled mid-frame, Client B runs `fa tb` through fad and
    // completes within its deadline (never waiting for Client A's 30 s idle timeout).
    let start_b = Instant::now();
    let tb_out = ok(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--via",
        "fad",
        "--book",
        &b,
        "--json",
    ]);
    let elapsed_b = start_b.elapsed();
    assert!(
        tb_out.contains("\"credits\":\"10.00 USD\""),
        "Client B got trial balance through fad: {tb_out}"
    );
    assert!(
        elapsed_b < std::time::Duration::from_secs(5),
        "Client B completed in {elapsed_b:?} while Client A was mid-frame"
    );

    // An unauthorized `fad stop` (missing/wrong keys or raw unauthenticated wire stop) is refused.
    let foreign_keys = "0101010101010101010101010101010101010101010101010101010101010101\n0202020202020202020202020202020202020202020202020202020202020202\n0303030303030303030303030303030303030303030303030303030303030303\n";
    // A key file the client cannot load (here, wider than 0600) is reported
    // as itself (FA-REF-155, exit 4), never sent on as a token-less stop.
    let loose_keys = write(&dir, "loose.keys", foreign_keys);
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&loose_keys, std::fs::Permissions::from_mode(0o644))
            .expect("loosen the key file");
    }
    let (code, loose_out, _) = fad(&["stop", "--book", &b, "--keys", &loose_keys, "--json"]);
    assert_eq!(code, 4, "an unloadable key file: {loose_out}");
    assert_eq!(
        field(&loose_out, "refusal_id"),
        Some("FA-REF-155"),
        "{loose_out}"
    );
    // A loadable key file of another book reaches the daemon, which refuses.
    let wrong_keys = write(&dir, "wrong.keys", foreign_keys);
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrong_keys, std::fs::Permissions::from_mode(0o600))
            .expect("restrict the key file");
    }
    let (code, refused_out, _) = fad(&["stop", "--book", &b, "--keys", &wrong_keys, "--json"]);
    assert_eq!(code, 7, "unauthorized fad stop must exit 7: {refused_out}");
    assert_eq!(
        field(&refused_out, "refusal_id"),
        Some("FA-REF-011"),
        "{refused_out}"
    );
    assert!(
        refused_out.contains("stopping the daemon requires owner authority"),
        "{refused_out}"
    );

    let unauth_wire = client::call(
        &socket,
        &Request {
            op: Op::Stop,
            argv: vec!["--json".into()],
            cwd: None,
            stdin: None,
            token: None,
            work_witness: false,
            files: None,
        },
        &reg.daemon,
    )
    .expect("fad answers unauthenticated wire stop with refusal");
    assert_eq!(unauth_wire.exit, 7, "{unauth_wire:?}");
    assert_eq!(
        field(&unauth_wire.stdout, "refusal_id"),
        Some("FA-REF-011"),
        "{}",
        unauth_wire.stdout
    );

    // The daemon is still serving after both refused stops.
    let (code, status, _) = fad(&["status", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(field(&status, "serving"), Some("true"), "{status}");

    // Client A finishes its frame and receives its response.
    slow_client
        .write_all(&frame_a[2..])
        .expect("finish slow client A frame");
    slow_client.flush().expect("flush slow client A");
    let mut prefix = [0u8; 4];
    slow_client
        .read_exact(&mut prefix)
        .expect("read slow client A reply prefix");
    let len = u32::from_be_bytes(prefix) as usize;
    let mut payload = vec![0u8; len];
    slow_client
        .read_exact(&mut payload)
        .expect("read slow client A reply payload");
    let reply_str = String::from_utf8_lossy(&payload);
    let reply_json = fa_cli::json::parse(&reply_str).expect("parse slow client A reply json");
    let reply = fa_cli::wire::Response::from_json(&reply_json, reg.daemon.protocol)
        .expect("decode slow client A reply");
    assert_eq!(reply.exit, 0, "{reply:?}");
    assert!(
        reply.stdout.contains("\"serving\":true"),
        "{}",
        reply.stdout
    );
    drop(slow_client);

    // Through `fad`, `period ... --plan-out` on an existing file (including `book.keys`)
    // refuses with exit 2 and leaves the file byte-identical (fa-n8wm).
    let book_keys = book.join("book.keys");
    let keys_before = std::fs::read(&book_keys).expect("read book.keys before");
    let keys_path = book_keys.display().to_string();
    let (code, plan_err, _) = fa(&[
        "period",
        "close",
        "FY2026-P03",
        "--plan-out",
        &keys_path,
        "--via",
        "fad",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 2, "{plan_err}");
    assert_eq!(field(&plan_err, "class"), Some("usage"), "{plan_err}");
    assert!(
        plan_err.contains(&keys_path),
        "error must name {keys_path}: {plan_err}"
    );
    assert_eq!(
        std::fs::read(&book_keys).expect("read book.keys after"),
        keys_before,
        "book.keys must remain byte-identical through fad"
    );

    // Authorized owner `fad stop` succeeds and releases the lease.
    let (code, stopped, err) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{stopped}\n{err}");
    assert_eq!(field(&stopped, "event"), Some("fad_stopped"), "{stopped}");
    let (exit, rest) = daemon.finish();
    assert_eq!(exit, 0, "{rest}");
}

#[test]
fn fad_confinement_refuses_host_file_paths_without_files_root_and_rejects_escapes_symlinks_and_foreign_cwd()
 {
    let dir = tmp("confinement");
    let (book, _oid) = book(&dir);
    let b = book.display().to_string();
    let reg = registry().expect("verbs.toml");

    let outside_dir = tmp("confinement-outside");
    let secret = write(&outside_dir, "secret.txt", "TOP SECRET HOST FILE");
    let escape_out = outside_dir.join("escaped.out");

    // 1. Without `--files-root`, `fad serve` refuses host file reads and writes over the socket
    //    with a fix hint naming `-` (stdin) and `--files-root` (`fa-udti`).
    let inside_doc = write(&dir, "inside.txt", "INSIDE DOC");
    let daemon_no_root = start_without_files_root(&book);
    let (code, err_out, _) = fa(&[
        "document",
        "add",
        &inside_doc,
        "--kind",
        "Invoice",
        "--via",
        "fad",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 2, "{err_out}");
    assert!(
        err_out.contains("--files-root"),
        "must name --files-root when omitted: {err_out}"
    );
    assert!(
        err_out.contains("stdin with -"),
        "must name stdin (-): {err_out}"
    );
    // A short hex review name is a file the reader would open in fad's
    // directory, so it is refused like any other review path; only the
    // review's complete bytes in hex are not a path.
    for review in ["review.json", "cafe"] {
        let (code, err_out, _) = fa(&[
            "post",
            "--review",
            review,
            "--digest",
            &"0".repeat(64),
            "--approval",
            &"1".repeat(32),
            "--via",
            "fad",
            "--book",
            &b,
            "--json",
        ]);
        assert_eq!(code, 2, "{review}: {err_out}");
        assert!(
            err_out.contains(&format!(
                "--review cannot name a host filesystem path (`{review}`)"
            )),
            "{review}: {err_out}"
        );
    }

    // Non-file commands (and stdin `-`) still succeed without `--files-root`.
    let (code, tb_out, _) = fa(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--via",
        "fad",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 0, "{tb_out}");

    let (code, stopped, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{stopped}");
    let (exit, _) = daemon_no_root.finish();
    assert_eq!(exit, 0);

    // 2. With `--files-root <dir>`, reading `/etc/passwd` (or `secret`), writing `../escape`,
    //    reading/writing through a symlink pointing outside `--files-root`, or sending a
    //    hostile `request.cwd` (`Some("/etc")`) are all refused before touching the target.
    let symlink_in = dir.join("symlink_to_secret.txt");
    std::os::unix::fs::symlink(&secret, &symlink_in).expect("create input symlink");
    let symlink_out_dir = dir.join("symlink_out_dir");
    std::os::unix::fs::symlink(&outside_dir, &symlink_out_dir).expect("create output dir symlink");

    let daemon = start(&book);
    let head_before = ok(&["book", "info", "--via", "fad", "--book", &b, "--json"]);

    // Attempt to read `/etc/passwd` and `secret` outside `--files-root`.
    for outside_target in ["/etc/passwd", secret.as_str()] {
        let (code, out, _) = fa(&[
            "document",
            "add",
            outside_target,
            "--kind",
            "Invoice",
            "--via",
            "fad",
            "--book",
            &b,
            "--json",
        ]);
        assert_eq!(code, 2, "must refuse {outside_target}: {out}");
        assert!(out.contains("--files-root"), "{out}");
    }

    // Every argument that reads a host file is confined, including an
    // account, party, instrument or entity object and a correction pair's
    // replacement intent (fa-ohe). Before, these five read any path the
    // daemon's user could read and were refused only afterwards, if at all.
    let outside_object = write(&outside_dir, "object.json", "{}");
    for argv in [
        vec![
            "chart",
            "open",
            outside_object.as_str(),
            "--opened",
            "2026-03-01",
        ],
        vec!["party", "add", outside_object.as_str()],
        vec!["instrument", "add", outside_object.as_str()],
        vec!["entity", "add", outside_object.as_str()],
        // Flags that read a host file under one verb only.
        vec!["subledger", "detail", "--input", outside_object.as_str()],
        vec![
            "schedule",
            "recurring",
            "create",
            "--template",
            outside_object.as_str(),
        ],
        vec!["case", "rehearse", "--certificate", outside_object.as_str()],
        vec![
            "reverse",
            "00000000000000000000000000000001",
            "--reason",
            "WrongAmount",
            "--replace-with",
            outside_object.as_str(),
        ],
    ] {
        let mut argv = argv;
        argv.extend(["--via", "fad", "--book", b.as_str(), "--json"]);
        let (code, out, _) = fa(&argv);
        assert_eq!(code, 2, "must refuse {argv:?}: {out}");
        assert!(
            out.contains("outside the daemon --files-root"),
            "{argv:?}: {out}"
        );
    }

    // Attempt to write `--certificate-out ../escaped.cert`.
    let (code, out, _) = fa(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--certificate-out",
        "../escaped.cert",
        "--via",
        "fad",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 2, "must refuse ../ traversal: {out}");
    assert!(out.contains(".."), "{out}");
    assert!(!dir.join("../escaped.cert").exists());

    // Attempt to read through a symlink inside `--files-root` pointing outside.
    let (code, out, _) = fa(&[
        "document",
        "add",
        &symlink_in.display().to_string(),
        "--kind",
        "Invoice",
        "--via",
        "fad",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 2, "must refuse symlink input: {out}");
    assert!(out.contains("symlink"), "{out}");

    // Attempt to write through a symlinked directory inside `--files-root` pointing outside.
    let symlink_escape_file = symlink_out_dir.join("pwned.cert");
    let (code, out, _) = fa(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--certificate-out",
        &symlink_escape_file.display().to_string(),
        "--via",
        "fad",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 2, "must refuse symlink dir output: {out}");
    assert!(out.contains("symlink"), "{out}");
    assert!(!escape_out.exists() && !outside_dir.join("pwned.cert").exists());

    // Attempt to pass a hostile `request.cwd` (`Some("/etc")` or `Some(outside_dir)`) over the socket
    // with a relative filename (`secret.txt`).
    use std::io::Write;
    let sock_path = book.join(&reg.daemon.socket);
    let mut raw_client =
        std::os::unix::net::UnixStream::connect(&sock_path).expect("connect raw socket");
    let hostile_req = fa_cli::wire::Request {
        op: fa_cli::wire::Op::Run,
        argv: vec![
            "document".into(),
            "add".into(),
            "secret.txt".into(),
            "--kind".into(),
            "Invoice".into(),
            format!("--book={b}"),
            "--json".into(),
        ],
        cwd: Some(outside_dir.display().to_string()),
        stdin: None,
        token: None,
        work_witness: false,
        files: None,
    };
    let wire_bytes = fa_cli::wire::encode(
        hostile_req.to_json(reg.daemon.protocol).render().as_bytes(),
        reg.daemon.max_frame_bytes,
    )
    .expect("encode hostile request");
    raw_client
        .write_all(&wire_bytes)
        .expect("write hostile request");
    raw_client.flush().expect("flush hostile request");
    let mut prefix = [0u8; 4];
    raw_client
        .read_exact(&mut prefix)
        .expect("read reply prefix");
    let len = u32::from_be_bytes(prefix) as usize;
    let mut payload = vec![0u8; len];
    raw_client
        .read_exact(&mut payload)
        .expect("read reply payload");
    let reply_json = fa_cli::json::parse(&String::from_utf8_lossy(&payload)).expect("parse reply");
    let reply = fa_cli::wire::Response::from_json(&reply_json, reg.daemon.protocol).unwrap();
    assert_eq!(
        reply.exit, 2,
        "hostile request.cwd must be refused: {}",
        reply.stdout
    );
    assert!(reply.stdout.contains("--files-root"), "{}", reply.stdout);
    drop(raw_client);

    // Book frontier is unchanged after all refused escape attempts.
    let head_after = ok(&["book", "info", "--via", "fad", "--book", &b, "--json"]);
    assert_eq!(head_before, head_after, "book state must remain unchanged");

    // Valid file inside `--files-root` succeeds.
    let valid_added = ok(&[
        "document",
        "add",
        &inside_doc,
        "--kind",
        "Invoice",
        "--via",
        "fad",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(field(&valid_added, "event"), Some("document"));

    // A client working in a subdirectory of `--files-root` resolves its
    // relative paths there. The file exists only in sub/, so falling back to
    // the root (as before) refuses it instead of importing it.
    let sub = dir.join("sub");
    std::fs::create_dir_all(&sub).expect("create sub");
    write(&sub, "sub-only.txt", "SUB DOC");
    let sub_req = fa_cli::wire::Request {
        op: fa_cli::wire::Op::Run,
        argv: vec![
            "document".into(),
            "add".into(),
            "sub-only.txt".into(),
            "--kind".into(),
            "Invoice".into(),
            format!("--book={b}"),
            "--json".into(),
        ],
        cwd: Some(sub.display().to_string()),
        stdin: None,
        token: None,
        work_witness: false,
        files: None,
    };
    let mut sub_client =
        std::os::unix::net::UnixStream::connect(&sock_path).expect("connect raw socket");
    sub_client
        .write_all(
            &fa_cli::wire::encode(
                sub_req.to_json(reg.daemon.protocol).render().as_bytes(),
                reg.daemon.max_frame_bytes,
            )
            .expect("encode subdirectory request"),
        )
        .expect("write subdirectory request");
    sub_client.flush().expect("flush subdirectory request");
    let mut prefix = [0u8; 4];
    sub_client
        .read_exact(&mut prefix)
        .expect("read reply prefix");
    let mut payload = vec![0u8; u32::from_be_bytes(prefix) as usize];
    sub_client
        .read_exact(&mut payload)
        .expect("read reply payload");
    let reply = fa_cli::wire::Response::from_json(
        &fa_cli::json::parse(&String::from_utf8_lossy(&payload)).expect("parse reply"),
        reg.daemon.protocol,
    )
    .unwrap();
    assert_eq!(reply.exit, 0, "a subdirectory cwd: {}", reply.stdout);
    assert_eq!(field(&reply.stdout, "event"), Some("document"));
    drop(sub_client);

    let (code, stopped, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{stopped}");
    let (exit, _) = daemon.finish();
    assert_eq!(exit, 0);
}

#[test]
fn token_session_verifies_ads_from_the_daemon_files_root() {
    let dir = tmp("ads-session");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let token = dir.join("auditor.token").display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "ads-auditor",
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
        "--book",
        &b,
        "--json",
    ]);
    let package = dir.join("ads").display().to_string();
    ok(&[
        "export",
        "ads",
        "--as-of",
        "2026-03-31",
        "--out",
        &package,
        "--book",
        &b,
        "--json",
    ]);
    std::fs::create_dir(dir.join("incomplete")).expect("create incomplete package");
    let verify = |package: &str| {
        fa(&[
            "--via", "fad", "--token", &token, "--book", &b, "verify", "export", "ads", package,
            "--json",
        ])
    };

    let daemon = start(&book);
    let accepted = verify("ads");
    let incomplete = verify("incomplete");
    let (code, stopped, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{stopped}");
    assert_eq!(daemon.finish().0, 0);

    let (code, out, err) = accepted;
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("export_verified"), "{out}");
    assert_eq!(field(&out, "principal"), Some("ads-auditor"), "{out}");
    assert_eq!(field(&out, "entries"), Some("1"), "{out}");
    assert_eq!(field(&out, "legs"), Some("2"), "{out}");
    assert_eq!(
        field(&out, "effective_through"),
        Some("2026-03-31"),
        "{out}"
    );

    let (code, out, _) = incomplete;
    assert_eq!(code, 2, "{out}");
    assert_eq!(field(&out, "event"), Some("error"), "{out}");
    assert!(out.contains("incomplete/Chart_of_Accounts.txt"), "{out}");
}

#[test]
fn issued_examiner_checks_the_requested_part370_package_over_fad() {
    let dir = tmp("part370-session");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let token = dir.join("examiner.token").display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "examiner",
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
        "--book",
        &b,
        "--json",
    ]);
    let package = dir.join("commercial").display().to_string();
    let receipt = ok(&[
        "export",
        "part370",
        "--as-of",
        "2026-03-31",
        "--out",
        &package,
        "--book",
        &b,
        "--json",
    ]);
    let seq = field(&receipt, "known_at").expect("export sequence");
    let digest = field(&receipt, "certificate_digest").expect("package digest");
    let verify = |package: &str, count: &str| {
        fa(&[
            "--via",
            "fad",
            "--token",
            &token,
            "--book",
            &b,
            "verify",
            "export",
            "part370",
            package,
            "--expect-as-of",
            "2026-03-31",
            "--expect-known-at",
            seq,
            "--expect-accounts",
            count,
            "--expect-package",
            digest,
            "--json",
        ])
    };
    // Only the last member is missing. Admission must inspect each name
    // below the files root before the verifier sees any package bytes.
    let incomplete = dir.join("incomplete");
    std::fs::create_dir(&incomplete).unwrap();
    for name in [
        "customer.txt",
        "account.txt",
        "account_participant.txt",
        "pending.txt",
    ] {
        std::fs::write(incomplete.join(name), "incomplete").unwrap();
    }
    let daemon = start(&book);
    let accepted = verify("commercial", "0");
    let wrong_population = verify("commercial", "5");
    let missing = verify("incomplete", "0");
    let (code, stopped, _) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{stopped}");
    assert_eq!(daemon.finish().0, 0);
    let (code, out, err) = accepted;
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("export_verified"));
    assert_eq!(field(&out, "principal"), Some("examiner"));
    assert_eq!(field(&out, "known_at"), Some(seq));
    let (code, out, _) = wrong_population;
    assert_eq!(code, 8, "{out}");
    assert_eq!(field(&out, "principal"), Some("examiner"));
    assert_eq!(field(&out, "expectation"), Some("--expect-accounts"));
    let (code, out, _) = missing;
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("incomplete/Part370_Certificate.toml"), "{out}");
    assert!(out.contains("Part 370 package file"), "{out}");
}

/// A session launched without `--files` names no host file through fad: fad
/// rebuilds a token session with its own `--files-root`, so the session's
/// client refuses the path before the request leaves. A retained `C:<oid>` is
/// no path and still reaches fad. A session launched with a root is judged by
/// fad, which opens the file under that root, never under its own
/// (fa-smz9): a root inside fad's `--files-root` resolves every path in it,
/// and one outside is refused.
#[test]
fn a_session_without_files_names_no_host_file_under_fads_root() {
    use fa_cli::authority::{CapabilityToken, LaunchAuthority};
    use fa_cli::json::{self, Json};
    let dir = tmp("unrooted-session");
    let (book, oid) = book(&dir);
    let b = book.display().to_string();
    let certify = || {
        let out = ok(&[
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--certify",
            "--book",
            &b,
            "--json",
        ]);
        let last = json::parse(out.lines().last().unwrap_or_default()).expect("robot line");
        let certificate = last
            .get("data")
            .and_then(|data| data.get("oid"))
            .and_then(Json::as_str)
            .expect("certificate oid");
        format!("C:{certificate}")
    };
    let before = certify();
    let more_rent = write(
        &dir,
        "more-rent.json",
        r#"{"effective_date":"2026-03-20","idempotency_key":"more-rent","legs":[{"side":"debit","account":"6000","amount":"4.00 USD"},{"side":"credit","account":"1000","amount":"4.00 USD"}]}"#,
    );
    ok(&[
        "post",
        "--intent",
        &more_rent,
        "--evidence",
        &oid,
        "--book",
        &b,
        "--json",
    ]);
    let after = certify();
    let token_file = dir.join("agent.token").display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "agent-a",
        "--profile",
        "agent",
        "--op",
        "read",
        "--out",
        &token_file,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--book",
        &b,
        "--json",
    ]);
    let token = CapabilityToken::decode(&std::fs::read(&token_file).expect("token file"))
        .expect("issued token");
    // A file under fad's --files-root (the scratch directory) that a session
    // launched without --files has no right to name.
    write(&dir, "board.cert", "not this session's to read");
    // fa-smz9: each of these exists on one side only, so the answer shows
    // where fad resolved the path of a session rooted below its own root.
    let below = dir.join("session-root");
    std::fs::create_dir(&below).expect("session root");
    write(&dir, "only-in-fad-root.cert", "not a certificate");
    write(&below, "only-in-session-root.cert", "not a certificate");
    let outside = tmp("outside-root");
    let unrooted =
        LaunchAuthority::from_token(book.clone(), None, &token).expect("MCP launch authority");
    let rooted = unrooted
        .clone()
        .with_files(Some(dir.clone()))
        .expect("MCP launch authority with --files");
    let rooted_below = unrooted
        .clone()
        .with_files(Some(below.clone()))
        .expect("a --files root inside fad's");
    let rooted_outside = unrooted
        .clone()
        .with_files(Some(outside.clone()))
        .expect("a --files root outside fad's");
    let diff = |authority: &LaunchAuthority, before: &str, after: &str| {
        let argv: Vec<String> = [
            "statement",
            "diff",
            "--before-certificate",
            before,
            "--after-certificate",
            after,
            "--json",
        ]
        .iter()
        .map(|word| (*word).to_string())
        .collect();
        let (exit, out) =
            fa_cli::entry::fa_with_authority(&argv, fa_cli::cli::Files::default(), authority, true);
        checked(&out.stdout);
        (exit, out.stdout)
    };
    let daemon = start(&book);
    // Always stop the owned process, including after an assertion failure.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for (before, after, argument) in [
            ("board.cert", after.as_str(), "--before-certificate"),
            (before.as_str(), "board.cert", "--after-certificate"),
        ] {
            let (exit, out) = diff(&unrooted, before, after);
            assert_eq!(exit, 2, "{out}");
            assert!(
                out.contains(&format!(
                    "{argument} cannot name a host filesystem path in a launch-bound request"
                )),
                "{out}"
            );
        }
        // Retained certificates are not paths: the request reaches fad.
        let (exit, out) = diff(&unrooted, &before, &after);
        assert_eq!(exit, 0, "{out}");
        // fad judges a rooted session's path and opens it under its root.
        let (exit, out) = diff(&rooted, "board.cert", &after);
        assert_ne!(exit, 0, "{out}");
        assert!(!out.contains("cannot name a host filesystem path"), "{out}");
        // fa-smz9: a session rooted below fad's root names its paths in its
        // own root, and fad resolves them there, not under its own root.
        let (exit, out) = diff(&rooted_below, "only-in-fad-root.cert", &after);
        assert_eq!(exit, 2, "{out}");
        assert!(out.contains("does not exist under"), "{out}");
        let (exit, out) = diff(&rooted_below, "only-in-session-root.cert", &after);
        assert_ne!(exit, 0, "{out}");
        assert!(!out.contains("does not exist under"), "{out}");
        // A root outside fad's cannot be resolved where the session checked
        // it, so fad refuses the request rather than read another file.
        let (exit, out) = diff(&rooted_outside, "board.cert", &after);
        assert_eq!(exit, 2, "{out}");
        assert!(out.contains("outside this daemon's --files-root"), "{out}");
    }));
    let stopped = fad(&["stop", "--book", &b, "--json"]);
    let finished = daemon.finish();
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
    assert_eq!(stopped.0, 0, "{}{}", stopped.1, stopped.2);
    assert_eq!(finished.0, 0, "{}", finished.1);
}

/// fa-r3q: `fa --token <file>` sessions through a running fad. Two holders
/// with their own issued Agent tokens work through one daemon; each request
/// is bound to its token's principal and journaled capability (the envelope
/// says `issued-token`; each draft is its holder's). `--as` beside a token
/// is refused, a tampered token never reaches the book, and a token revoked
/// mid-session is refused at its next write (FA-REF-023).
#[test]
fn token_sessions_through_fad_bind_each_request_to_its_holder() {
    let dir = tmp("token-sessions");
    let (book, oid) = book(&dir);
    let b = book.display().to_string();
    let mut tokens = Vec::new();
    for holder in ["agent-a", "agent-b"] {
        let path = dir.join(format!("{holder}.token")).display().to_string();
        let issued = ok(&[
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            "agent",
            "--op",
            "read",
            "--op",
            "post",
            "--out",
            &path,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "post",
            "--book",
            &b,
            "--json",
        ]);
        let commitment = field(&issued, "commitment").unwrap_or_default().to_string();
        tokens.push((holder, path, commitment));
    }
    let mut prep_tokens = Vec::new();
    for holder in ["prep-a", "prep-b"] {
        let path = dir.join(format!("{holder}.token")).display().to_string();
        ok(&[
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            "preparer",
            "--out",
            &path,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "post",
            "--grant",
            "verify",
            "--book",
            &b,
            "--json",
        ]);
        prep_tokens.push((holder, path));
    }
    let daemon = start(&book);
    // Token sessions name host files relative to the daemon's --files-root.
    write(
        &dir,
        "draft-rent.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"token-rent","legs":[{"side":"debit","account":"6000","amount":"3.00 USD"},{"side":"credit","account":"1000","amount":"3.00 USD"}]}"#,
    );
    for (holder, token, _) in &tokens {
        let draft = format!("{holder}-draft");
        let opened = ok(&[
            "--token", token, "draft", "new", &draft, "--book", &b, "--json",
        ]);
        assert!(opened.contains("\"posture\":\"issued-token\""), "{opened}");
        assert!(
            opened.contains(&format!("\"principal\":\"{holder}\"")),
            "{opened}"
        );
        let planned = ok(&[
            "--token",
            token,
            "post",
            "--intent",
            "draft-rent.json",
            "--evidence",
            &oid,
            "--draft",
            &draft,
            "--book",
            &b,
            "--json",
        ]);
        assert_eq!(field(&planned, "event"), Some("draft_planned"), "{planned}");
        let preview = ok(&[
            "--token", token, "draft", "plan", &draft, "--book", &b, "--json",
        ]);
        assert_eq!(field(&preview, "event"), Some("draft_preview"), "{preview}");
        assert!(preview.contains("\"member_count\":1"), "{preview}");
        assert!(
            preview.contains("\"posture\":\"issued-token\""),
            "{preview}"
        );
        // An Agent token never posts to trunk, through fad or not.
        let (code, out, _) = fa(&[
            "--token",
            token,
            "post",
            "--intent",
            "draft-rent.json",
            "--evidence",
            &oid,
            "--book",
            &b,
            "--json",
        ]);
        assert_eq!(code, 7, "{out}");
        assert!(out.contains("FA-REF-013"), "{out}");
    }
    // Each draft is its holder's: one holder cannot plan into the other's.
    let (code, out, _) = fa(&[
        "--token",
        &tokens[0].1,
        "post",
        "--intent",
        "draft-rent.json",
        "--evidence",
        &oid,
        "--draft",
        "agent-b-draft",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-011"), "{out}");
    // Identity flags beside a token, and a tampered token, are refused.
    let (code, out, _) = fa(&[
        "--token",
        &tokens[0].1,
        "--as",
        "controller",
        "draft",
        "list",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 2, "{out}");
    let mut tampered = std::fs::read(&tokens[0].1).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let bad = dir.join("tampered.token");
    std::fs::write(&bad, &tampered).unwrap();
    let (code, out, _) = fa(&[
        "--token",
        &bad.display().to_string(),
        "draft",
        "list",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 2, "{out}");
    // Revoked mid-session (by the owner, through the same daemon).
    ok(&[
        "capability",
        "revoke",
        "--commitment",
        &tokens[1].2,
        "--grant",
        "issue_capability",
        "--yes",
        "--book",
        &b,
        "--json",
    ]);
    let (code, out, _) = fa(&[
        "--token",
        &tokens[1].1,
        "draft",
        "new",
        "after-revocation",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-023"), "{out}");
    // The owner sees both drafts, each owned by its holder.
    let drafts = ok(&["draft", "list", "--book", &b, "--json"]);
    assert!(
        drafts.contains("agent-a-draft") && drafts.contains("agent-b-draft"),
        "{drafts}"
    );

    // `--as <principal>` on the daemon path without a token is refused with FA-REF-011 (exit 7).
    let (code, out, _) = fa(&[
        "--as",
        "controller",
        "tb",
        "--period",
        "FY2026-P03",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-011"), "{out}");
    assert!(
        out.contains("present a token: fa capability issue --holder <principal> --out <file>"),
        "{out}"
    );

    // Both Preparers post to trunk through fad: prep-a via `--token`, prep-b via `FA_TOKEN` fallback.
    write(
        &dir,
        "prep-a-post.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"prep-a-trunk","legs":[{"side":"debit","account":"6000","amount":"4.00 USD"},{"side":"credit","account":"1000","amount":"4.00 USD"}]}"#,
    );
    write(
        &dir,
        "prep-b-post.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"prep-b-trunk","legs":[{"side":"debit","account":"6000","amount":"5.00 USD"},{"side":"credit","account":"1000","amount":"5.00 USD"}]}"#,
    );
    let posted_a = ok(&[
        "--token",
        &prep_tokens[0].1,
        "post",
        "--intent",
        "prep-a-post.json",
        "--evidence",
        &oid,
        "--book",
        &b,
        "--json",
    ]);
    assert!(posted_a.contains("\"principal\":\"prep-a\""), "{posted_a}");
    let entry_a = field(&posted_a, "vid").unwrap_or_default().to_string();
    let argv_b: Vec<String> = [
        "post",
        "--intent",
        "prep-b-post.json",
        "--evidence",
        &oid,
        "--book",
        &b,
        "--json",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let (code_b, out_b) = fa_cli::entry::fa_with_env_token(
        &argv_b,
        Some(&prep_tokens[1].1),
        fa_cli::cli::Files::default(),
        true,
    );
    assert_eq!(code_b, 0, "{}\n{}", out_b.stdout, out_b.stderr);
    checked(&out_b.stdout);
    assert!(
        out_b.stdout.contains("\"principal\":\"prep-b\""),
        "{}",
        out_b.stdout
    );
    let entry_b = field(&out_b.stdout, "vid").unwrap_or_default().to_string();

    // Provenance & SoD across sessions through fad:
    // 1) agent-a uploads a document through fad -> graded AgentUpload automatically (retrieved_by = agent-a).
    // 2) prep-a attempts to post to trunk citing the unreviewed AgentUpload -> refused (FA-REF-012).
    // 3) operator (a distinct principal from agent-a) reviews agent-a's upload through fad -> succeeds,
    //    whereas operator reviewing its own AgentUpload is refused by SoD (FA-REF-111).
    // 4) prep-a now posts to trunk citing the reviewed document -> succeeds.
    write(&dir, "agent-invoice.txt", "Agent-uploaded invoice 6.00 USD");
    let uploaded = ok(&[
        "--token",
        &tokens[0].1,
        "document",
        "add",
        "agent-invoice.txt",
        "--kind",
        "Invoice",
        "--book",
        &b,
        "--json",
    ]);
    assert!(uploaded.contains("\"grade\":\"AgentUpload\""), "{uploaded}");
    let agent_doc_oid = field(&uploaded, "oid").unwrap_or_default().to_string();
    write(
        &dir,
        "prep-a-agent-doc.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"prep-a-agent-doc","legs":[{"side":"debit","account":"6000","amount":"6.00 USD"},{"side":"credit","account":"1000","amount":"6.00 USD"}]}"#,
    );
    let (code, out, _) = fa(&[
        "--token",
        &prep_tokens[0].1,
        "post",
        "--intent",
        "prep-a-agent-doc.json",
        "--evidence",
        &agent_doc_oid,
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 3, "unreviewed AgentUpload must be refused: {out}");
    assert!(out.contains("FA-REF-086"), "{out}");

    write(&dir, "op-self.txt", "Operator self-uploaded schedule");
    let op_uploaded = ok(&[
        "document",
        "add",
        "op-self.txt",
        "--kind",
        "Invoice",
        "--grade",
        "AgentUpload",
        "--book",
        &b,
        "--json",
    ]);
    let op_doc_oid = field(&op_uploaded, "oid").unwrap_or_default().to_string();
    let (code, out, _) = fa(&[
        "document",
        "attest",
        "review",
        &op_doc_oid,
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 7, "self-review must be refused by SoD: {out}");
    assert!(out.contains("FA-REF-111"), "{out}");

    let reviewed = ok(&[
        "document",
        "attest",
        "review",
        &agent_doc_oid,
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(
        field(&reviewed, "event"),
        Some("attestation_recorded"),
        "{reviewed}"
    );
    let posted_after_review = ok(&[
        "--token",
        &prep_tokens[0].1,
        "post",
        "--intent",
        "prep-a-agent-doc.json",
        "--evidence",
        &agent_doc_oid,
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(
        field(&posted_after_review, "event"),
        Some("posted"),
        "{posted_after_review}"
    );

    // A valid token issued in another book is refused by fad with FA-REF-156 (exit 7).
    let other_dir = tmp("other-book");
    let (other_book, _) = self::book(&other_dir);
    let other_b = other_book.display().to_string();
    let foreign_token = dir.join("foreign.token").display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "prep-a",
        "--profile",
        "preparer",
        "--out",
        &foreign_token,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "post",
        "--grant",
        "verify",
        "--book",
        &other_b,
        "--json",
    ]);
    let (code, out, _) = fa(&[
        "--token",
        &foreign_token,
        "tb",
        "--period",
        "FY2026-P03",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-156"), "{out}");

    // Per-connection session token binding over the live Unix socket:
    // Frame 1 binds prep-a; Frame 2 with token=None inherits prep-a; Frame 3 with prep-b is refused FA-REF-011.
    {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        let reg = registry().expect("verbs.toml");
        let socket = book.join(&reg.daemon.socket);
        let tok_a_bytes = std::fs::read(&prep_tokens[0].1).unwrap();
        let tok_b_bytes = std::fs::read(&prep_tokens[1].1).unwrap();
        let req1 = Request {
            op: Op::Run,
            argv: vec![
                "--period=FY2026-P03".into(),
                "--json".into(),
                "--".into(),
                "tb".into(),
            ],
            cwd: None,
            stdin: None,
            token: Some(tok_a_bytes),
            work_witness: false,
            files: None,
        };
        let req2 = Request {
            op: Op::Run,
            argv: vec![
                "--period=FY2026-P03".into(),
                "--json".into(),
                "--".into(),
                "tb".into(),
            ],
            cwd: None,
            stdin: None,
            token: None,
            work_witness: false,
            files: None,
        };
        let req3 = Request {
            op: Op::Run,
            argv: vec![
                "--period=FY2026-P03".into(),
                "--json".into(),
                "--".into(),
                "tb".into(),
            ],
            cwd: None,
            stdin: None,
            token: Some(tok_b_bytes),
            work_witness: false,
            files: None,
        };
        let mut stream = UnixStream::connect(&socket).expect("connect to fad");
        for req in [&req1, &req2, &req3] {
            let encoded = fa_cli::wire::encode(
                req.to_json(1).render().as_bytes(),
                reg.daemon.max_frame_bytes,
            )
            .unwrap();
            stream.write_all(&encoded).unwrap();
        }
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let mut dec = fa_cli::wire::Decoder::new(reg.daemon.max_frame_bytes);
        dec.push(&raw);
        let mut replies = Vec::new();
        while let Ok(Some(frame)) = dec.next_frame() {
            let v = fa_cli::wire::canonical(&frame).unwrap();
            replies.push(fa_cli::wire::Response::from_json(&v, 1).unwrap());
        }
        assert_eq!(replies.len(), 3);
        assert_eq!(replies[0].exit, 0, "{}", replies[0].stdout);
        assert!(
            replies[0].stdout.contains("\"principal\":\"prep-a\""),
            "{}",
            replies[0].stdout
        );
        assert_eq!(replies[1].exit, 0, "{}", replies[1].stdout);
        assert!(
            replies[1].stdout.contains("\"principal\":\"prep-a\""),
            "subsequent frame on same connection inherits bound token: {}",
            replies[1].stdout
        );
        assert_eq!(replies[2].exit, 7, "{}", replies[2].stdout);
        assert!(
            replies[2].stdout.contains("FA-REF-011"),
            "{}",
            replies[2].stdout
        );
    }

    let (code, stopped, err) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{stopped}\n{err}");
    let (exit, rest) = daemon.finish();
    assert_eq!(exit, 0, "{rest}");

    // Verify journal attribution in the committed entries on disk: each token's holder is recorded as preparer.
    let keys = fa::book::BookKeys::load(&book.join("book.keys")).expect("load keys");
    let reopened =
        fa::book::Book::open_dir(&book, keys, fa::book::Entropy::production()).expect("open book");
    let vid_a = fgdb_types::VId(u128::from_str_radix(&entry_a, 16).expect("entry_a vid"));
    let vid_b = fgdb_types::VId(u128::from_str_radix(&entry_b, 16).expect("entry_b vid"));
    let reader = fa::Capability::embedded(fgdb_types::VId(1), &["read"]).expect("read cap");
    let (committed_a, _) = reopened
        .read_entry(&reader, vid_a)
        .expect("read_entry a")
        .expect("read_entry a admitted")
        .expect("entry a");
    let (committed_b, _) = reopened
        .read_entry(&reader, vid_b)
        .expect("read_entry b")
        .expect("read_entry b admitted")
        .expect("entry b");
    assert_eq!(
        committed_a.proposal.principal_ref,
        fa_model::principal_vid("prep-a")
    );
    assert_eq!(
        committed_b.proposal.principal_ref,
        fa_model::principal_vid("prep-b")
    );
}

/// fa-r3q / fa-yok: the same-uid compatibility route may still use the
/// embedded-owner posture, but a socket caller cannot widen that posture with
/// an unverified per-request grant. Authority elevation goes through an issued
/// token; ordinary untokened reads remain available until token-required
/// handshake compatibility is retired separately.
#[test]
fn untokened_fad_requests_cannot_self_grant_authority() {
    let dir = tmp("untokened-grant");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let daemon = start(&book);

    let (code, out, err) = fa(&[
        "book",
        "info",
        "--grant",
        "privileged",
        "--via",
        "fad",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 7, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-011"), "{out}");
    assert!(
        out.contains("`--grant` is not admitted on the daemon path"),
        "{out}"
    );
    assert!(out.contains("capability token"), "{out}");

    // Only revocation may add a grant here, and only issue_capability
    // (fa-b295): issuing a capability, or revoking with any other op, is
    // still a self-grant.
    let token = dir.join("escalated.token").display().to_string();
    for argv in [
        &[
            "capability",
            "issue",
            "--holder",
            "intruder",
            "--profile",
            "preparer",
            "--out",
            &token,
            "--grant",
            "issue_capability",
        ][..],
        &[
            "capability",
            "revoke",
            "--commitment",
            &"00".repeat(32),
            "--grant",
            "issue_capability",
            "--grant",
            "privileged",
            "--yes",
        ][..],
    ] {
        let mut argv = argv.to_vec();
        argv.extend(["--via", "fad", "--book", &b, "--json"]);
        let (code, out, err) = fa(&argv);
        assert_eq!(code, 7, "{argv:?}\n{out}\n{err}");
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-011"), "{out}");
        assert!(out.contains("`--grant` is not admitted"), "{out}");
    }
    assert!(!dir.join("escalated.token").exists());

    // The refusal is about caller-selected authority, not about disabling the
    // compatibility route wholesale: the same read without a grant still runs.
    let (code, allowed, err) = fa(&["book", "info", "--via", "fad", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{allowed}\n{err}");
    assert_eq!(field(&allowed, "event"), Some("book"), "{allowed}");

    let (code, stopped, err) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{stopped}\n{err}");
    assert_eq!(daemon.finish().0, 0);
}

/// fa-2iu5: a token and clusters bind the MCP session fad hosts on stdio.
/// `--mcp socket` hosts none, so it refuses them instead of ignoring them,
/// and a token that only the environment supplied is named as FA_TOKEN.
#[test]
fn socket_mcp_refuses_stdio_only_flags_naming_the_route() {
    let dir = tmp("mcp-socket");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let absent = dir.join("absent.token").display().to_string();
    for flags in [
        vec!["--token", absent.as_str()],
        vec!["--cluster", "ledger"],
    ] {
        let mut argv = vec!["serve", "--book", &b, "--mcp", "socket"];
        argv.extend(flags.iter().copied());
        argv.push("--json");
        let (code, out, err) = fad(&argv);
        assert_eq!(code, 2, "{argv:?}\n{out}\n{err}");
        assert!(out.contains("`fad serve --mcp socket` hosts none"), "{out}");
        assert!(out.contains("fa-mcp --book <dir> --token <file>"), "{out}");
        assert!(!book.join("fad.sock").exists());
    }
    let from_env = |mode: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fad"));
        command.args(["serve", "--book", &b]);
        if let Some(mode) = mode {
            command.args(["--mcp", mode]);
        }
        let out = command
            .arg("--json")
            .env_remove("FA_BOOK")
            .env("FA_TOKEN", &absent)
            .output()
            .expect("run fad");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        checked(&stdout);
        (out.status.code(), stdout)
    };
    for mode in [None, Some("socket")] {
        let (code, out) = from_env(mode);
        assert_eq!(code, Some(2), "{mode:?}: {out}");
        assert!(out.contains("FA_TOKEN (set in the environment)"), "{out}");
        assert!(!out.contains("--token and --cluster"), "{out}");
        assert!(!book.join("fad.sock").exists());
    }
    // Without them, `--mcp socket` serves the socket and stops cleanly.
    let mut child = Command::new(env!("CARGO_BIN_EXE_fad"))
        .args(["serve", "--book", &b, "--mcp", "socket", "--json"])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn fad");
    let mut out = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut serving = String::new();
    let _ = out.read_line(&mut serving);
    assert_eq!(
        checked(serving.trim_end()),
        vec!["fad_serving"],
        "{serving}"
    );
    let (code, stopped, err) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{stopped}\n{err}");
    assert_eq!(child.wait().expect("wait for fad").code(), Some(0));
}

/// A scoped Agent plans through hosted MCP. A separate reviewer publishes
/// through the daemon socket while the book stays under one writer lease.
#[test]
fn hosted_mcp_keeps_scoped_draft_proposals_off_trunk_until_socket_promotion() {
    let dir = tmp("hosted-draft");
    let (book, evidence) = book(&dir);
    let b = book.to_str().expect("book path");
    let name = "march-rent";
    let info = ok(&["book", "info", "--book", b, "--json"]);
    let id = field(&info, "book_id").expect("book id");
    let book_id = fa_model::Id128(u128::from_str_radix(id, 16).unwrap().to_be_bytes());
    let branch = fa_model::draft_branch(book_id, name).to_hex();
    ok(&["period", "open", "FY2026-P04", "--book", b, "--json"]);
    let agent = dir.join("agent.token");
    let reviewer = dir.join("reviewer.token");
    let agent = agent.to_str().unwrap();
    let reviewer = reviewer.to_str().unwrap();
    for (holder, profile, op, output) in [
        ("hosted-agent", "agent", "post", agent),
        ("hosted-reviewer", "approver", "approve", reviewer),
    ] {
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            profile,
            "--op",
            "read",
            "--op",
            op,
            "--account",
            "1000",
            "--account",
            "6000",
            "--period",
            "FY2026-P03",
            "--out",
            output,
            "--as",
            "steward",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            op,
            "--book",
            b,
            "--json",
        ];
        if profile == "agent" {
            args.extend(["--branch", &branch, "--effective-through", "2026-03-31"]);
        }
        ok(&args);
    }
    with_hosted_mcp(b, "fa.draft", agent, None, |tool| {
        check_scoped_draft(tool, b, name, &evidence, reviewer);
    });
}

type HostedTool<'a> = dyn FnMut(&str, fa_cli::json::Json) -> fa_cli::json::Json + 'a;

fn with_hosted_mcp<T>(
    b: &str,
    cluster: &str,
    token: &str,
    member_access: Option<&str>,
    exercise: impl FnOnce(&mut HostedTool<'_>) -> T,
) -> T {
    use fa_cli::json::{Json, obj, parse, s};
    use std::io::Write;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_fad"))
        .args([
            "serve",
            "--book",
            b,
            "--mcp",
            "stdio",
            "--cluster",
            cluster,
            "--token",
            token,
            "--json",
        ])
        .args(
            member_access
                .into_iter()
                .flat_map(|path| ["--member-access", path]),
        )
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env("FA_MCP_BIN", env!("CARGO_BIN_FILE_FA_MCP"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("launch fad with the actual fa-mcp binary");
    let mut stdin = daemon.stdin.take().expect("MCP stdin");
    let stdout = BufReader::new(daemon.stdout.take().expect("MCP stdout"));
    let (send, recv) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in stdout.lines() {
            if send.send(line).is_err() {
                break;
            }
        }
    });
    let mut id = 0;
    let mut request = |method: &str, params: Vec<(&str, Json)>| {
        id += 1;
        let mut params = params;
        params.push((
            "_meta",
            obj(vec![
                ("io.modelcontextprotocol/protocolVersion", s("2026-07-28")),
                ("io.modelcontextprotocol/clientCapabilities", obj(vec![])),
            ]),
        ));
        let request = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", Json::Int(id)),
            ("method", s(method)),
            ("params", obj(params)),
        ]);
        writeln!(stdin, "{}", request.render()).unwrap();
        stdin.flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let line = recv
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("MCP response")
                .unwrap();
            let reply = parse(&line).expect("JSON-RPC transport contains only JSON");
            if reply.get("id") == Some(&Json::Int(id)) {
                return reply
                    .get("result")
                    .unwrap_or_else(|| panic!("{reply:?}"))
                    .clone();
            }
        }
    };
    let discovery = request("server/discover", vec![]);
    assert_eq!(
        discovery.get("supportedVersions"),
        Some(&Json::Arr(vec![s("2026-07-28")]))
    );
    let mut tool = |name: &str, arguments| {
        request(
            "tools/call",
            vec![("name", s(name)), ("arguments", arguments)],
        )
    };
    let result = exercise(&mut tool);
    drop(stdin);
    assert!(daemon.wait().expect("wait for hosted fad").success());
    reader.join().expect("MCP stdout reader");
    result
}

fn read_content(response: &fa_cli::json::Json) -> fa_cli::json::Json {
    use fa_cli::json::{Json, parse};
    let contents = response
        .get("content")
        .and_then(Json::as_arr)
        .expect("tool content");
    parse(
        contents[0]
            .get("text")
            .and_then(Json::as_str)
            .expect("content text"),
    )
    .unwrap()
}

#[test]
fn hosted_cash_flow_keeps_the_socket_and_mcp_liquidity_paths_identical() {
    use fa_cli::json::{Json, obj, parse, s};

    let dir = tmp("hosted-liquidity");
    let (book, evidence) = book(&dir);
    let b = book.to_str().unwrap();
    let payable = write(
        &dir,
        "payable.json",
        r#"{"code":"2000","name":"Payables","type":"Liability","unit":"USD"}"#,
    );
    ok(&[
        "chart",
        "open",
        &payable,
        "--opened",
        "2026-03-01",
        "--book",
        b,
        "--json",
    ]);
    ok(&["chart", "role", "1000", "cash", "--book", b, "--json"]);
    // The March fixture has a 10.00 overdraft. Booking the payable funds
    // cash by 30.00, leaving 20.00 to meet the two installments.
    let obligation = write(
        &dir,
        "payable-intent.json",
        r#"{"effective_date":"2026-03-21","idempotency_key":"loan","legs":[
        {"side":"debit","account":"1000","amount":"30.00 USD"},
        {"side":"credit","account":"2000","amount":"30.00 USD"}],
        "obligation_maturity":[{"ordinal":1,"status":"contractual","installments":[
        {"due_date":"2026-04-10","amount":"20.00 USD"},
        {"due_date":"2026-04-30","amount":"10.00 USD"}]}]}"#,
    );
    ok(&[
        "post",
        "--intent",
        &obligation,
        "--evidence",
        &evidence,
        "--book",
        b,
        "--json",
    ]);
    let token = dir.join("forensics.token");
    let token = token.to_str().unwrap();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "liquidity-reader",
        "--profile",
        "agent",
        "--op",
        "read",
        "--out",
        token,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--book",
        b,
        "--json",
    ]);
    let cli = || {
        let line = ok(&[
            "procedure",
            "run",
            "solvency.cash_flow_test",
            "--effective-through",
            "2026-03-31",
            "--param",
            "horizon_days=30",
            "--param",
            "same_day_order=2",
            "--book",
            b,
            "--json",
        ]);
        parse(line.trim())
            .unwrap()
            .get("data")
            .unwrap()
            .get("liquidity_envelopes")
            .unwrap()
            .clone()
    };
    let expected = cli();
    let paths = expected.as_arr().unwrap();
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].get("first_breach_date"), Some(&s("2026-04-30")));
    assert_eq!(paths[0].get("peak_deficit_mantissa"), Some(&s("1000")));
    assert_eq!(paths[0].get("point_count"), Some(&Json::Int(3)));
    assert_eq!(paths[0].get("ordering"), Some(&s("end_of_day_net")));
    with_hosted_mcp(b, "fa.forensics", token, None, |tool| {
        let response = tool(
            "fa_forensics_procedure",
            obj(vec![
                ("action", s("run")),
                ("id", s("solvency.cash_flow_test")),
                ("effective_through", s("2026-03-31")),
                (
                    "param",
                    Json::Arr(vec![s("horizon_days=30"), s("same_day_order=2")]),
                ),
            ]),
        );
        assert_ne!(
            response.get("isError"),
            Some(&Json::Bool(true)),
            "{response:?}"
        );
        let hosted = read_content(&response);
        assert_eq!(hosted.get("liquidity_envelopes"), Some(&expected));
        assert_eq!(cli(), expected);
    });
}

#[test]
fn hosted_consolidation_and_socket_replay_the_same_pinned_native_books() {
    use fa_cli::cli::{Files, Stdin};
    use fa_cli::json::{Json, obj, parse, s};

    let dir = tmp("group");
    let path = |name: &str| dir.join(name).display().to_string();
    let group = path("group");
    let parent = path("parent");
    let sub = path("sub");
    let run = |book: &str, args: &[&str]| {
        let mut argv = vec!["--book", book, "--json", "--via", "direct"];
        argv.extend_from_slice(args);
        let output = ok(&argv);
        parse(output.lines().last().unwrap()).unwrap()
    };
    let issue = |book: &str, token: &str| {
        let issued = run(
            book,
            &[
                "capability",
                "issue",
                "--holder",
                "group-reader",
                "--profile",
                "agent",
                "--op",
                "read",
                "--book-scope",
                "--out",
                token,
                "--grant",
                "issue_capability",
                "--grant",
                "read",
            ],
        );
        issued
            .get("data")
            .unwrap()
            .get("commitment")
            .unwrap()
            .clone()
    };
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
        {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
        {"code":"1500","name":"Investment","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
        {"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
        {"code":"3200","name":"NCI","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
        {"code":"5900","name":"NCI income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}
    ]}"#,
    );
    let period = "FY2026-P03";
    run(
        &group,
        &[
            "book",
            "create",
            "--name",
            "Group",
            "--entity",
            "P:Parent",
            "--entity",
            "S:Subsidiary",
        ],
    );
    for member in [&parent, &sub] {
        run(
            member,
            &["book", "create", "--name", "Source", "--entity", "L:Local"],
        );
    }
    for book in [&group, &parent, &sub] {
        run(book, &["chart", "import", &chart]);
        run(book, &["period", "create", "--fiscal-year", "2026"]);
        run(book, &["period", "open", period]);
    }
    run(
        &group,
        &[
            "party",
            "relate",
            "P",
            "S",
            "--kind",
            "owns",
            "--basis",
            "equity_voting",
            "--valid-from",
            "2026-01-01",
            "--pct",
            "8000/10000",
        ],
    );
    let token = path("group.token");
    let commitment = issue(&group, &token);
    let at = |event: &Json| {
        event
            .get("coordinate")
            .unwrap()
            .get("known_at")
            .unwrap()
            .clone()
    };
    let group_at = at(&run(&group, &["book", "info"])).render();
    let mut grants = Vec::new();
    let mut local = Vec::new();
    let mut inline = Vec::new();
    for (entity, book, debit, amount) in [
        ("P", &parent, "1500", "400.00 USD"),
        ("S", &sub, "1000", "500.00 USD"),
    ] {
        let evidence = write(&dir, &format!("{entity}.txt"), "Native member capital");
        let doc = run(
            book,
            &[
                "document",
                "add",
                &evidence,
                "--kind",
                "Invoice",
                "--grade",
                "HumanUpload",
            ],
        );
        let oid = doc
            .get("data")
            .unwrap()
            .get("oid")
            .unwrap()
            .as_str()
            .unwrap();
        let post = write(
            &dir,
            &format!("{entity}.json"),
            &format!(
                r#"{{
            "idempotency_key":"capital-{entity}","effective_date":"2026-03-15","evidence":["{oid}"],
            "legs":[{{"side":"debit","account":"{debit}","entity":"L","amount":"{amount}"}},
                    {{"side":"credit","account":"3000","entity":"L","amount":"{amount}"}}]
        }}"#
            ),
        );
        run(book, &["post", "--intent", &post]);
        let reader = path(&format!("{entity}.token"));
        issue(book, &reader);
        let info = run(book, &["book", "info"]);
        let id = info.get("data").unwrap().get("book_id").unwrap().clone();
        grants.push(obj(vec![
            ("entity", s(entity)),
            ("book_id", id.clone()),
            ("directory", s(book)),
            ("token", s(reader)),
        ]));
        let member = |source| {
            obj(vec![
                ("entity", s(entity)),
                ("book", source),
                ("known_at", at(&info)),
                ("period", s(period)),
                ("mapping_version", Json::Int(1)),
                (
                    "accounts",
                    obj(["1000", "1500", "3000", "3200", "5900"]
                        .map(|code| (code, s(code)))
                        .to_vec()),
                ),
            ])
        };
        local.push(member(s(book)));
        inline.push(member(id));
    }
    let manifest = |members| obj(vec![("members", Json::Arr(members))]);
    let direct = manifest(local);
    let input = write(&dir, "local.json", &direct.render());
    let result = run(
        &group,
        &[
            "consolidate",
            "--period",
            period,
            "--as-known-at",
            &group_at,
            "--input",
            &input,
        ],
    );
    let expected = result.get("data").unwrap().render();
    assert!(expected.contains(r#""non_controlling_interest_equity":"100.00 USD""#));
    let pin = |name| {
        result
            .get("data")
            .unwrap()
            .get(name)
            .unwrap()
            .as_str()
            .unwrap()
    };
    let run_digest = pin("run_digest");
    let input_digest = pin("input_digest");
    let config = obj(vec![
        ("group_capability", commitment),
        ("members", Json::Arr(grants)),
    ]);
    let access = write(&dir, "access.json", &config.render());
    let inline = manifest(inline);
    with_hosted_mcp(&group, "all", &token, Some(&access), |tool| {
        let argv = [
            "consolidate",
            "--period",
            period,
            "--as-known-at",
            &group_at,
            "--input",
            "-",
            "--expect-run",
            run_digest,
            "--expect-input",
            input_digest,
            "--via",
            "fad",
            "--token",
            &token,
            "--book",
            &group,
            "--json",
        ]
        .map(str::to_owned);
        let (code, out) = fa_cli::entry::fa_with_env_token(
            &argv,
            None,
            Files {
                cwd: None,
                stdin: Stdin::Forwarded(inline.render().into_bytes()),
            },
            true,
        );
        assert_eq!(code, 0, "{out:?}");
        checked(&out.stdout);
        let event = parse(out.stdout.lines().last().unwrap()).unwrap();
        assert_eq!(event.get("data").unwrap().render(), expected);
        // A configured reader names no host file: a month listing is refused
        // before anything reads it, as --certificate is.
        let mut listed = argv.to_vec();
        listed.extend(["--month-certificates".to_owned(), "months.json".to_owned()]);
        let (code, out) = fa_cli::entry::fa_with_env_token(
            &listed,
            None,
            Files {
                cwd: None,
                stdin: Stdin::Forwarded(inline.render().into_bytes()),
            },
            true,
        );
        assert_eq!(code, 7, "{out:?}");
        assert!(
            out.stdout.contains("FA-REF-011") || out.stderr.contains("FA-REF-011"),
            "{out:?}"
        );
        // FA-REF-011 is shared by every capability refusal; the member-reader
        // refusal is the one that must answer here.
        let denied =
            "native multi-book consolidation requires an authorized reader for every member";
        assert!(
            out.stdout.contains(denied) || out.stderr.contains(denied),
            "{out:?}"
        );
        let args = |manifest, expected: &str| {
            obj(vec![
                ("period", s(period)),
                ("as_known_at", s(&group_at)),
                ("manifest", manifest),
                ("expect_run", s(expected)),
                ("expect_input", s(input_digest)),
            ])
        };
        let response = tool("fa_close_consolidate", args(inline.clone(), run_digest));
        assert_ne!(
            response.get("isError"),
            Some(&Json::Bool(true)),
            "{response:?}"
        );
        assert_eq!(read_content(&response).render(), expected);
        let mismatch = tool("fa_close_consolidate", args(inline, &"00".repeat(32)));
        assert_eq!(
            mismatch.get("isError"),
            Some(&Json::Bool(true)),
            "{mismatch:?}"
        );
        assert_eq!(read_content(&mismatch).get("exit"), Some(&Json::Int(8)));
        let denied = tool("fa_close_consolidate", args(direct, run_digest));
        assert_eq!(denied.get("isError"), Some(&Json::Bool(true)), "{denied:?}");
        assert_eq!(
            read_content(&denied).get("refusal_id"),
            Some(&s("FA-REF-011"))
        );
        assert!(!denied.render().contains(&parent));
    });
}

fn check_scoped_draft(
    tool: &mut HostedTool<'_>,
    b: &str,
    name: &str,
    evidence: &str,
    reviewer: &str,
) {
    use fa_cli::json::{Json, obj, parse, s};
    let manage = |action, name| obj(vec![("action", s(action)), ("name", s(name))]);
    let refuse = |response: Json, caveat: &str| {
        assert_eq!(
            response.get("isError"),
            Some(&Json::Bool(true)),
            "{response:?}"
        );
        let detail = read_content(&response);
        assert_eq!(
            detail.get("refusal_id").and_then(Json::as_str),
            Some("FA-REF-011"),
            "{detail:?}"
        );
        assert!(
            detail
                .get("message")
                .and_then(Json::as_str)
                .is_some_and(|message| message.contains(caveat)),
            "{detail:?}"
        );
    };
    refuse(
        tool("fa_draft_manage", manage("new", "other-draft")),
        "`branch` caveat",
    );
    let opened = tool("fa_draft_manage", manage("new", name));
    assert_ne!(opened.get("isError"), Some(&Json::Bool(true)), "{opened:?}");

    let intent = |day, key, credit| {
        let leg = |side, account| {
            obj(vec![
                ("side", s(side)),
                ("account", s(account)),
                ("amount", s("125.00 USD")),
            ])
        };
        obj(vec![
            ("draft", s(name)),
            ("evidence", Json::Arr(vec![s(evidence)])),
            (
                "intent",
                obj(vec![
                    ("class", s("Original")),
                    ("effective_date", s(day)),
                    ("idempotency_key", s(key)),
                    (
                        "legs",
                        Json::Arr(vec![leg("debit", "6000"), leg("credit", credit)]),
                    ),
                ]),
            ),
        ])
    };
    refuse(
        tool(
            "fa_post_post",
            intent("2026-03-15", "wrong-account", "4000"),
        ),
        "`accounts` caveat",
    );
    refuse(
        tool("fa_post_post", intent("2026-04-01", "wrong-period", "1000")),
        "`periods` caveat",
    );
    let planned = tool("fa_post_post", intent("2026-03-15", "allowed-rent", "1000"));
    assert_ne!(
        planned.get("isError"),
        Some(&Json::Bool(true)),
        "{planned:?}"
    );
    let entry = read_content(&planned)
        .get("entry")
        .cloned()
        .expect("planned entry");
    let shown = read_content(&tool("fa_draft_manage", manage("show", name)));
    assert_eq!(
        shown.get("intents").and_then(Json::as_arr).map(<[_]>::len),
        Some(1)
    );

    let rent_total = || {
        let out = ok(&[
            "tb",
            "--as-of",
            "2026-03-31",
            "--via",
            "fad",
            "--book",
            b,
            "--json",
        ]);
        let tb = parse(out.trim()).unwrap();
        let rows = tb
            .get("data")
            .and_then(|data| data.get("rows"))
            .and_then(Json::as_arr)
            .unwrap();
        rows.iter()
            .find(|r| r.get("code").and_then(Json::as_str) == Some("6000"))
            .and_then(|r| r.get("debits"))
            .cloned()
            .expect("Rent was posted")
    };
    let before = rent_total();
    let promoted = ok(&[
        "draft", "promote", name, "--yes", "--via", "fad", "--token", reviewer, "--book", b,
        "--json",
    ]);
    let promoted = parse(promoted.trim()).unwrap();
    assert_eq!(
        promoted.get("data").and_then(|data| data.get("entries")),
        Some(&Json::Arr(vec![entry]))
    );
    let after = rent_total();
    assert_eq!(before.as_str(), Some("10.00 USD"));
    assert_eq!(after.as_str(), Some("135.00 USD"));
}

fn operating_bank_book(dir: &Path) -> (PathBuf, String) {
    let (book, evidence) = book(dir);
    let b = book.to_str().unwrap();
    let bank = write(
        dir,
        "party.json",
        r#"{"code":"BANK","kind":"Bank","name":"Bank"}"#,
    );
    ok(&["party", "add", &bank, "--book", b, "--json"]);
    let instrument = write(
        dir,
        "instrument.json",
        r#"{"code":"OPERATING","name":"Cash","kind":"BankAccount","unit":"USD","held_at":"BANK","mirrors":"1000"}"#,
    );
    ok(&["instrument", "add", &instrument, "--book", b, "--json"]);
    (book, evidence)
}

#[test]
fn hosted_agent_seals_march_and_reviewer_reopens_the_same_twenty_lines() {
    use fa_cli::json::{Json, obj, parse, s};
    let dir = tmp("hosted-bank-intake");
    let (book, evidence) = operating_bank_book(&dir);
    let b = book.to_str().unwrap();
    let token = dir.join("bank.token");
    let token = token.to_str().unwrap();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "bank-agent",
        "--profile",
        "agent",
        "--op",
        "read",
        "--op",
        "post",
        "--op",
        "reconcile",
        "--out",
        token,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "post",
        "--grant",
        "reconcile",
        "--book",
        b,
        "--json",
    ]);
    let intent = |i| {
        format!(
            r#"{{"class":"Original","effective_date":"2026-03-19","idempotency_key":"rent-{i}","legs":[{{"side":"debit","account":"6000","amount":"1.00 USD"}},{{"side":"credit","account":"1000","amount":"1.00 USD","memo":"RENT-{i}"}}]}}"#
        )
    };
    let mut xml = String::from(
        r#"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
<BkToCstmrStmt><Stmt><Id>March</Id><ElctrncSeqNb>1</ElctrncSeqNb>
<Acct><Id><IBAN>GB29NWBK60161331926819</IBAN></Id><Ccy>USD</Ccy></Acct>
<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">10.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Dt><Dt>2026-03-16</Dt></Dt></Bal>
<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">30.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Dt><Dt>2026-03-31</Dt></Dt></Bal>"#,
    );
    for i in 1..=20 {
        xml.push_str(&format!(r#"<Ntry><Amt Ccy="USD">1.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-03-19</Dt></BookgDt><ValDt><Dt>2026-03-19</Dt></ValDt><AcctSvcrRef>RENT-{i}</AcctSvcrRef></Ntry>"#));
        if i <= 18 {
            let file = write(&dir, &format!("posted-{i}.json"), &intent(i));
            ok(&[
                "post",
                "--intent",
                &file,
                "--evidence",
                &evidence,
                "--book",
                b,
                "--json",
            ]);
        }
    }
    xml.push_str("</Stmt></BkToCstmrStmt></Document>");
    let balances = || {
        let output = ok(&["tb", "--period", "FY2026-P03", "--book", b, "--json"]);
        parse(output.trim())
            .unwrap()
            .get("data")
            .unwrap()
            .get("rows")
            .unwrap()
            .clone()
    };
    let before = balances();
    let (receipt, entries) = with_hosted_mcp(b, "all", token, None, |tool| {
        let call = |response: Json| {
            assert_ne!(
                response.get("isError"),
                Some(&Json::Bool(true)),
                "{response:?}"
            );
            read_content(&response)
        };
        call(tool(
            "fa_draft_manage",
            obj(vec![("action", s("new")), ("name", s("march"))]),
        ));
        let args = obj(vec![
            ("draft", s("march")),
            ("instrument", s("OPERATING")),
            ("bank_format", s("camt053")),
            ("text", s(&xml)),
        ]);
        let first = call(tool("fa_bank_import", args.clone()));
        assert_eq!(first.get("line_count"), Some(&Json::Int(20)));
        assert_eq!(first.get("already_recorded"), Some(&Json::Bool(false)));
        let mut entries = Vec::new();
        for i in [19, 20] {
            let mut post = |allow_duplicate: Option<String>| {
                let mut args = vec![
                    ("draft", s("march")),
                    ("evidence", Json::Arr(vec![s(&evidence)])),
                    ("intent", parse(&intent(i)).unwrap()),
                ];
                if let Some(reason) = allow_duplicate {
                    args.push(("allow_duplicate", s(reason)));
                }
                tool("fa_post_post", obj(args))
            };
            // Each new line repeats the amount, accounts, date and evidence of
            // the eighteen posted rent lines, so the Agent must explain why it
            // is a distinct event before it can record it (fa-d5un).
            let refused = post(None);
            assert_eq!(
                refused.get("isError"),
                Some(&Json::Bool(true)),
                "{refused:?}"
            );
            assert!(format!("{refused:?}").contains("FA-REF-213"), "{refused:?}");
            let planned = call(post(Some(format!(
                "distinct bank line RENT-{i} on the March statement"
            ))));
            entries.push(planned.get("entry").unwrap().clone());
        }
        let retry = call(tool("fa_bank_import", args));
        assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
        for key in ["control_entry", "manifest_oid", "line_oids", "recorded_at"] {
            assert_eq!(retry.get(key), first.get(key), "{key}");
        }
        (first, entries)
    });
    let selector = format!(
        "draft:{}",
        receipt.get("manifest_oid").unwrap().as_str().unwrap()
    );
    let result = ok(&[
        "bank",
        "match",
        "--draft",
        "march",
        "--instrument",
        "OPERATING",
        "--import",
        &selector,
        "--date-window",
        "0",
        "--grant",
        "privileged",
        "--book",
        b,
        "--json",
    ]);
    let event = parse(result.trim()).unwrap();
    let review = event.get("data").unwrap();
    assert_eq!(review.get("continuity"), Some(&s("draft_only")));
    let source = review.get("draft_source").unwrap();
    assert_eq!(
        source.get("entry_ref").unwrap().get("vid"),
        receipt.get("control_entry")
    );
    assert_eq!(source.get("recorded_at"), receipt.get("recorded_at"));
    assert_eq!(review.get("owner"), receipt.get("owner"));
    let by_name = ok(&[
        "bank",
        "match",
        "--draft",
        "march",
        "--date-window",
        "0",
        "--grant",
        "privileged",
        "--book",
        b,
        "--json",
    ]);
    assert_eq!(parse(by_name.trim()).unwrap().get("data"), Some(review));
    assert_eq!(review.get("closing_difference"), Some(&s("0.00 USD")));
    assert_eq!(
        review.get("unchanged_exact_lines"),
        Some(&Json::Arr((1..=18).map(Json::Int).collect()))
    );
    assert_eq!(
        review.get("added_exact_lines"),
        Some(&Json::Arr(vec![Json::Int(19), Json::Int(20)]))
    );
    let lines = review.get("proposals").unwrap().as_arr().unwrap();
    assert_eq!(lines.len(), 20);
    let ids = receipt.get("line_oids").unwrap().as_arr().unwrap();
    for (i, line) in lines.iter().enumerate() {
        assert_eq!(line.get("line_document_oid"), Some(&ids[i]));
        assert_eq!(line.get("confirmation_command"), Some(&Json::Null));
        if i >= 18 {
            assert_eq!(
                line.get("entry_ref").unwrap().get("vid"),
                Some(&entries[i - 18])
            );
        }
    }
    assert_eq!(balances(), before);

    // Follow the same book across the daemon boundary. The controller may
    // post the certified draft, but only a separate pinned intake supplies
    // native documents for the bank reviewer.
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.extend(["--book", b, "--json"]);
        let out = ok(&argv);
        parse(out.trim()).unwrap().get("data").unwrap().clone()
    };
    let manifest = receipt.get("manifest_oid").unwrap().as_str().unwrap();
    let original = write(&dir, "march.xml", &xml);
    let imported = run(&[
        "bank",
        "import",
        &original,
        "--instrument",
        "OPERATING",
        "--bank-format",
        "camt053",
        "--expect-manifest",
        manifest,
        "--as",
        "statement-importer",
    ]);
    assert_eq!(imported.get("line_oids"), receipt.get("line_oids"));
    let rehearsal = ok(&[
        "close",
        "dry-run",
        "--draft",
        "march",
        "--period",
        "FY2026-P03",
        "--certify",
        "--book",
        b,
        "--json",
    ]);
    let certificate = rehearsal
        .lines()
        .map(|line| parse(line).unwrap())
        .find(|event| event.get("event") == Some(&s("report_certificate")))
        .unwrap();
    let certificate = certificate
        .get("data")
        .unwrap()
        .get("oid")
        .unwrap()
        .as_str()
        .unwrap();
    let tasks = format!(
        r#"[{{"id":"post","certificate":"C:{certificate}"}},{{"id":"bank","depends_on":["post"],"verify_bank_reconciliation":"D:{manifest}"}},{{"id":"finish","depends_on":["bank"],"transition":"soft-close"}}]"#
    );
    let controller = ["--as", "controller", "--grant", "reconcile"];
    let mut start: Vec<&str> = vec![
        "close",
        "start",
        "--run",
        "march-cash",
        "--period",
        "FY2026-P03",
        "--tasks",
        &tasks,
    ];
    start.extend(controller);
    run(&start);
    assert_eq!(balances(), before);
    let step = |task: &'static str| {
        let mut args = vec!["close", "step", "--run", "march-cash", "--task", task];
        args.extend(controller);
        args
    };
    let commit = |mut args: Vec<&str>| {
        args.push("--yes");
        let first = run(&args);
        let retry = run(&args);
        assert_eq!(first.get("already_recorded"), Some(&Json::Bool(false)));
        assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
        assert_eq!(first.get("receipt").unwrap(), retry.get("receipt").unwrap());
        first
    };
    commit(step("post"));
    let posted = balances();
    assert_ne!(posted, before);
    let mut premature = step("bank");
    premature.extend(["--yes", "--book", b, "--json"]);
    let (code, refusal, _) = fa(&premature);
    assert_eq!(code, 6, "{refusal}");
    assert_eq!(field(&refusal, "refusal_id"), Some("FA-REF-034"));

    let native = run(&[
        "bank",
        "match",
        "--import",
        manifest,
        "--date-window",
        "0",
        "--grant",
        "privileged",
    ]);
    let proposals = native.get("proposals").unwrap().as_arr().unwrap();
    assert_eq!(proposals.len(), lines.len());
    let mut decisions = BTreeSet::new();
    for (line, proposal) in lines.iter().zip(proposals) {
        assert_eq!(
            proposal.get("line_document_oid"),
            line.get("line_document_oid")
        );
        assert_eq!(proposal.get("entry_ref"), line.get("entry_ref"));
        assert_ne!(proposal.get("proposal_digest"), line.get("proposal_digest"));
        let command = proposal
            .get("confirmation_command")
            .and_then(Json::as_str)
            .and_then(|s| s.strip_prefix("fa "))
            .unwrap();
        let mut args: Vec<_> = command
            .split_ascii_whitespace()
            .filter(|a| *a != "--json")
            .collect();
        args.extend(["--as", "bank-reviewer"]);
        let confirmed = run(&args);
        assert!(
            decisions.insert(
                confirmed
                    .get("match_vid")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned()
            )
        );
    }
    let status = run(&[
        "bank",
        "status",
        "--import",
        manifest,
        "--grant",
        "privileged",
    ]);
    assert_eq!(status.get("confirmed_lines"), Some(&Json::Int(20)));
    let prefix = status.get("known_at").unwrap().render();
    let close = run(&[
        "bank",
        "reconcile",
        "--import",
        manifest,
        "--source-known-at",
        &prefix,
        "--as",
        "statement-reviewer",
        "--grant",
        "privileged",
        "--yes",
    ]);
    let verified = commit(step("bank"));
    assert_eq!(
        verified.get("receipt").unwrap().get("effect").unwrap(),
        close
            .get("reconciliation")
            .unwrap()
            .get("attestation_vid")
            .unwrap()
    );
    let plan = dir.join("march.plan");
    let plan = plan.to_str().unwrap();
    let mut preview = step("finish");
    preview.extend([
        "--key",
        "close-march",
        "--reason",
        "AuditComplete",
        "--dry-run",
        "--plan-out",
        plan,
    ]);
    run(&preview);
    let mut finish = step("finish");
    finish.extend(["--plan", plan]);
    let done = commit(finish);
    assert_eq!(
        done.get("run").unwrap().get("complete"),
        Some(&Json::Bool(true))
    );
    let state = run(&["explain", "period", "FY2026-P03"]);
    let transitions = state.get("transitions").unwrap().as_arr().unwrap();
    assert_eq!(transitions.len(), 2);
    assert_eq!(transitions[1].get("to"), Some(&s("SoftClosed")));
    assert_eq!(balances(), posted);
    ok(&[
        "verify",
        "registers",
        "--fiscal-year",
        "2026",
        "--book",
        b,
        "--json",
    ]);
}

#[test]
fn hosted_bank_preview_preserves_trunk_and_pins_the_twenty_line_statement() {
    use fa_cli::json::{Json, obj, parse, s};
    let dir = tmp("bank-preview");
    let (book, evidence) = operating_bank_book(&dir);
    let b = book.to_str().unwrap();
    let token = dir.join("review.token");
    let token = token.to_str().unwrap();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "bank-agent",
        "--profile",
        "agent",
        "--op",
        "read",
        "--op",
        "reconcile",
        "--out",
        token,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "reconcile",
        "--book",
        b,
        "--json",
    ]);
    // The fixture's March 15 rent already used 10 USD. The statement
    // starts after that payment and includes two further planned payments.
    let mut csv = String::from(
        "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n",
    );
    for i in 1..=20 {
        csv.push_str(&format!(
            "1,EXT-1,USD,2026-03-31,-10.00,-30.00,2026-03-19,2026-03-19,DBIT,1.00,Owner,RENT-{i}\n"
        ));
    }
    let trial_balance = || {
        let line = ok(&["tb", "--period", "FY2026-P03", "--book", b, "--json"]);
        parse(line.trim())
            .unwrap()
            .get("data")
            .unwrap()
            .get("rows")
            .unwrap()
            .clone()
    };
    let preview = |basis: Option<&Json>| {
        with_hosted_mcp(b, "fa.bank", token, None, |tool| {
            let mut args = vec![
                ("text", s(&csv)),
                ("bank_format", s("csv")),
                ("instrument", s("OPERATING")),
                ("draft", s("march")),
                ("date_window", Json::Int(0)),
            ];
            if let Some(original) = basis {
                args.push(("as_known_at", s(original.get("known_at").unwrap().render())));
                args.push((
                    "expect_manifest",
                    original.get("manifest_oid").unwrap().clone(),
                ));
            }
            let response = tool("fa_bank_match", obj(args));
            assert_ne!(
                response.get("isError"),
                Some(&Json::Bool(true)),
                "{response:?}"
            );
            let review = read_content(&response);
            assert_eq!(review.get("continuity"), Some(&s("unretained_preview")));
            assert_eq!(review.get("draft_source"), Some(&Json::Null));
            assert_eq!(
                review.get("trunk_closing_difference"),
                Some(&s("-2.00 USD"))
            );
            review
        })
    };
    let mut opening = None;
    let mut expected = Vec::new();
    for i in 1..=20 {
        let intent = write(
            &dir,
            &format!("rent-{i}.json"),
            &format!(
                r#"{{"class":"Original","effective_date":"2026-03-19","idempotency_key":"rent-{i}","legs":[{{"side":"debit","account":"6000","amount":"1.00 USD"}},{{"side":"credit","account":"1000","amount":"1.00 USD","memo":"RENT-{i}"}}]}}"#
            ),
        );
        let mut args = vec![
            "post",
            "--intent",
            &intent,
            "--evidence",
            &evidence,
            "--book",
            b,
            "--json",
        ];
        if i == 19 {
            ok(&[
                "draft", "new", "march", "--as", "preparer", "--book", b, "--json",
            ]);
            let before = trial_balance();
            let review = preview(None);
            assert_eq!(trial_balance(), before);
            assert_eq!(review.get("known_at"), review.get("rehearsal_known_at"));
            assert_eq!(review.get("draft_entries"), Some(&Json::Arr(Vec::new())));
            assert_eq!(review.get("closing_difference"), Some(&s("-2.00 USD")));
            assert_eq!(review.get("proposed_count"), Some(&Json::Int(18)));
            assert_eq!(review.get("unmatched_count"), Some(&Json::Int(2)));
            assert_eq!(
                review.get("unchanged_exact_lines"),
                Some(&Json::Arr((1..=18).map(Json::Int).collect()))
            );
            assert_eq!(
                review.get("added_exact_lines"),
                Some(&Json::Arr(Vec::new()))
            );
            assert_eq!(review.get("lost_exact_lines"), Some(&Json::Arr(Vec::new())));
            let lines = review.get("proposals").and_then(Json::as_arr).unwrap();
            assert_eq!(lines.len(), 20);
            for (index, line) in lines.iter().enumerate() {
                assert_eq!(line.get("confirmation_command"), Some(&Json::Null));
                if index < 18 {
                    assert_eq!(
                        line.get("entry_ref").unwrap().get("vid"),
                        Some(&expected[index])
                    );
                } else {
                    assert_eq!(line.get("status"), Some(&s("unmatched")));
                    assert_eq!(line.get("entry_ref"), Some(&Json::Null));
                }
            }
            opening = Some(review);
        }
        if i >= 19 {
            args.extend(["--draft", "march", "--as", "preparer"]);
        }
        let posted = parse(ok(&args).trim()).unwrap();
        expected.push(
            posted
                .get("data")
                .unwrap()
                .get(if i >= 19 { "entry" } else { "vid" })
                .unwrap()
                .clone(),
        );
    }
    let opening = opening.unwrap();
    let before = trial_balance();
    let manifest = {
        let review = preview(None);
        assert_eq!(preview(Some(&opening)), opening);
        assert_eq!(preview(Some(&review)), review);
        assert_eq!(opening.get("manifest_oid"), review.get("manifest_oid"));
        assert_ne!(opening.get("source_digest"), review.get("source_digest"));
        assert_ne!(
            opening.get("proposals").unwrap().as_arr().unwrap()[0].get("proposal_digest"),
            review.get("proposals").unwrap().as_arr().unwrap()[0].get("proposal_digest")
        );
        assert_eq!(review.get("closing_difference"), Some(&s("0.00 USD")));
        assert_eq!(review.get("proposed_count"), Some(&Json::Int(20)));
        assert_eq!(
            review.get("unchanged_exact_lines"),
            opening.get("unchanged_exact_lines")
        );
        assert_eq!(
            review.get("added_exact_lines"),
            Some(&Json::Arr(vec![Json::Int(19), Json::Int(20)]))
        );
        assert_eq!(review.get("lost_exact_lines"), Some(&Json::Arr(Vec::new())));
        let lines = review.get("proposals").and_then(Json::as_arr).unwrap();
        assert_eq!(lines.len(), expected.len());
        for (line, vid) in lines.iter().zip(&expected) {
            assert_eq!(line.get("entry_ref").unwrap().get("vid"), Some(vid));
            assert_eq!(line.get("confirmation_command"), Some(&Json::Null));
            assert_eq!(line.get("ambiguous"), Some(&Json::Bool(false)));
        }
        review
            .get("manifest_oid")
            .and_then(Json::as_str)
            .unwrap()
            .to_owned()
    };
    assert_eq!(trial_balance(), before);
    let file = write(&dir, "march.csv", &csv);
    let import = [
        "bank",
        "import",
        &file,
        "--bank-format",
        "csv",
        "--instrument",
        "OPERATING",
        "--expect-manifest",
        &manifest,
        "--book",
        b,
        "--json",
    ];
    let first = ok(&import);
    assert_eq!(field(&first, "already_recorded"), Some("false"));
    let retry = ok(&import);
    assert_eq!(field(&retry, "already_recorded"), Some("true"));
    assert_eq!(field(&first, "receipt_hash"), field(&retry, "receipt_hash"));
    let native = ok(&[
        "bank",
        "match",
        "--import",
        &manifest,
        "--grant",
        "privileged",
        "--date-window",
        "0",
        "--book",
        b,
        "--json",
    ]);
    assert_eq!(field(&native, "proposed_count"), Some("18"));
    assert_eq!(field(&native, "unmatched_count"), Some("2"));
    assert_eq!(trial_balance(), before);
}

/// fa-2iu5: after an authorized `fad stop`, fad ends the fa-mcp child it
/// hosts. The expected shutdown leaves fad with exit 0 and `fad_stopped`
/// on stderr. Stdout is the MCP transport.
#[test]
fn stopping_an_mcp_hosted_daemon_exits_cleanly() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp("mcp-stop");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let token = dir.join("agent.token").display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "agent-mcp",
        "--profile",
        "agent",
        "--op",
        "read",
        "--out",
        &token,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--book",
        &b,
        "--json",
    ]);
    let stand_in = dir.join("waiting-mcp");
    std::fs::write(&stand_in, "#!/bin/sh\nexec sleep 60\n").unwrap();
    std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_fad"))
        .args([
            "serve", "--book", &b, "--mcp", "stdio", "--token", &token, "--json",
        ])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env("FA_MCP_BIN", &stand_in)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fad");
    let mut diagnostics = BufReader::new(child.stderr.take().expect("piped stderr"));
    let mut serving = String::new();
    let _ = diagnostics.read_line(&mut serving);
    assert_eq!(
        checked(serving.trim_end()),
        vec!["fad_serving"],
        "{serving}"
    );
    let (code, stopped, err) = fad(&["stop", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{stopped}\n{err}");
    let status = child.wait().expect("wait for fad");
    let mut rest = String::new();
    let _ = diagnostics.read_to_string(&mut rest);
    let mut transport = String::new();
    let _ = child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut transport);
    assert_eq!(status.code(), Some(0), "{rest}");
    // stderr also carries fad's plain-text connection diagnostics; its one
    // robot event is the stop report.
    let events: Vec<String> = rest
        .lines()
        .filter(|line| line.starts_with('{'))
        .flat_map(checked)
        .collect();
    assert_eq!(events, vec!["fad_stopped"], "{rest}");
    assert!(
        transport.is_empty(),
        "the MCP transport carries no fad event: {transport}"
    );
}

/// fa-0hs4.6: real `fad` daemon process serves `work_witness = true` requests
/// over the live Unix socket, emitting a schema-validated `work` object with
/// `posture == "fad"`, zero full vertex/edge scans on warm two-leg posts, and
/// `rows_read` independent of book size while leaving unwitnessed envelopes
/// byte-identical without a `work` field.
#[test]
fn fad_emits_bounded_counted_work_witness_over_the_real_socket() {
    use fa_cli::json::{self, Json};
    let dir = tmp("work-witness");
    let (book, oid) = book(&dir);
    let b = book.display().to_string();
    let reg = registry().expect("verbs.toml");
    let socket = book.join(&reg.daemon.socket);
    let daemon = start(&book);

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let call_witnessed = |argv: &[&str], stdin: Option<&str>, work_witness: bool| {
            let req = Request {
                op: Op::Run,
                argv: argv.iter().map(|a| (*a).to_string()).collect(),
                cwd: Some(dir.display().to_string()),
                stdin: stdin.map(|s| s.as_bytes().to_vec()),
                token: None,
                work_witness,
                files: None,
            };
            assert_eq!(
                reg.check_line(&req.to_json(reg.daemon.protocol).render()),
                Ok("fad_request")
            );
            let resp = client::call(&socket, &req, &reg.daemon).expect("fad answers");
            assert_eq!(
                resp.exit, 0,
                "argv={argv:?}\n{}\n{}",
                resp.stdout, resp.stderr
            );
            checked(&resp.stdout);
            json::parse(resp.stdout.lines().last().expect("robot line")).expect("json")
        };

        // Plain request omits `work`; witnessed request carries `work` with identical `data`.
        let plain_tb = call_witnessed(
            &["tb", "--period", "FY2026-P03", "--book", &b, "--json"],
            None,
            false,
        );
        assert!(plain_tb.get("work").is_none());
        let witnessed_tb = call_witnessed(
            &["tb", "--period", "FY2026-P03", "--book", &b, "--json"],
            None,
            true,
        );
        assert_eq!(plain_tb.get("data"), witnessed_tb.get("data"));
        let tb_work = witnessed_tb
            .get("work")
            .expect("work object on witnessed tb");
        assert_eq!(tb_work.get("posture"), Some(&Json::Str("fad".into())));

        // Warm up carried history, then measure a resident two-leg post at small size.
        let post = |key: &str| {
            let body = format!(
                r#"{{"effective_date":"2026-03-18","idempotency_key":"{key}","evidence":["{oid}"],"legs":[{{"side":"debit","account":"6000","amount":"5.00 USD"}},{{"side":"credit","account":"1000","amount":"5.00 USD"}}]}}"#
            );
            call_witnessed(
                &["post", "--intent", "-", "--book", &b, "--json"],
                Some(&body),
                true,
            )
        };
        let _ = post("fad-witness-warmup");
        let small = post("fad-witness-small");

        // Grow book by 60 entries in a batch through the live daemon.
        let mut intents = Vec::with_capacity(60);
        for i in 0..60usize {
            intents.push(format!(
                r#"{{"effective_date":"2026-03-19","idempotency_key":"fad-witness-b-{i}","evidence":["{oid}"],"legs":[{{"side":"debit","account":"6000","amount":"1.{:02} USD"}},{{"side":"credit","account":"1000","amount":"1.{:02} USD"}}]}}"#,
                (i % 90) + 1,
                (i % 90) + 1
            ));
        }
        let batch_body = format!(
            r#"{{"idempotency_key":"fad-witness-batch","intents":[{}]}}"#,
            intents.join(",")
        );
        call_witnessed(
            &["batch", "--intent", "-", "--book", &b, "--json"],
            Some(&batch_body),
            true,
        );

        let large = post("fad-witness-large");
        let counter = |line: &Json, k: &str| -> i128 {
            match line.get("work").and_then(|w| w.get(k)) {
                Some(Json::Int(n)) => *n,
                other => panic!("missing work.{k}: {other:?} in {}", line.render()),
            }
        };
        for line in [&small, &large] {
            assert_eq!(
                line.get("work").and_then(|w| w.get("posture")),
                Some(&Json::Str("fad".into()))
            );
            assert_eq!(counter(line, "vertex_scans"), 0, "{}", line.render());
            assert_eq!(counter(line, "edge_scans"), 0, "{}", line.render());
            assert!(counter(line, "rows_hashed") > 0, "{}", line.render());
            assert!(counter(line, "staged_bytes") > 0, "{}", line.render());
        }
        let small_reads = counter(&small, "rows_read");
        let large_reads = counter(&large, "rows_read");
        assert!(
            large_reads <= small_reads + 4,
            "resident post rows_read grew with book size: small={small_reads}, large={large_reads}"
        );
    }));

    let (stop_code, stopped, stop_err) = fad(&["stop", "--book", &b, "--json"]);
    let (exit, rest) = daemon.finish();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    assert_eq!(stop_code, 0, "{stopped}\n{stop_err}");
    assert_eq!(exit, 0, "{rest}");
}

/// fa-91on: socket requests and the hosted fa-mcp may name every host file
/// under `--files-root` except the book directory and its book.keys. So
/// `fad serve` refuses, before serving anything, a root that is the book
/// directory under any spelling and an explicit `--keys` file under the
/// root. A key file outside the root, or the book's own book.keys named
/// explicitly, still serves.
#[test]
fn fad_refuses_a_files_root_that_reaches_the_book_or_an_explicit_key_file() {
    let dir = tmp("keys-root");
    let (book, _oid) = book(&dir);
    let b = book.display().to_string();
    let root = dir.display().to_string();
    std::fs::create_dir_all(dir.join("keys")).expect("create keys dir");
    let keys = dir.join("keys").join("daemon.keys");
    std::fs::copy(book.join("book.keys"), &keys).expect("copy the book's keys");
    let k = keys.display().to_string();
    let elsewhere = dir.join("documents");
    std::fs::create_dir_all(&elsewhere).expect("create a root without the keys");
    // How `fad serve` ends: Some(exit) when it refuses, None when it served
    // (then it is stopped), and everything it printed.
    let serve = |args: &[&str]| -> (Option<i32>, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fad"))
            .args(args)
            .env_remove("FA_BOOK")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fad");
        let mut out = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut first = String::new();
        let _ = out.read_line(&mut first);
        let served = first.contains("\"fad_serving\"");
        if served {
            let (code, stopped, stop_err) = fad(&["stop", "--book", &b, "--json"]);
            assert_eq!(code, 0, "{stopped}\n{stop_err}");
        }
        let status = child.wait().expect("wait for fad");
        let mut rest = String::new();
        let _ = out.read_to_string(&mut rest);
        let mut err = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_string(&mut err);
        }
        let text = format!("{first}{rest}{err}");
        if served {
            assert_eq!(status.code(), Some(0), "{text}");
            (None, text)
        } else {
            (status.code(), text)
        }
    };

    let (exit, text) = serve(&[
        "serve",
        "--book",
        &b,
        "--keys",
        &k,
        "--files-root",
        &root,
        "--json",
    ]);
    assert_eq!(exit, Some(2), "{text}");
    assert!(text.contains("is inside --files-root"), "{text}");
    let (exit, text) = serve(&["serve", "--book", &b, "--files-root", &b, "--json"]);
    assert_eq!(exit, Some(2), "{text}");
    assert!(
        text.contains("may not be the book directory or inside it"),
        "{text}"
    );
    #[cfg(unix)]
    {
        let folds = std::fs::metadata(dir.join("BOOK")).is_ok();
        eprintln!(
            "fad_refuses_a_files_root_that_reaches_the_book_or_an_explicit_key_file: volume folds case: {folds}"
        );
        if folds {
            let other = dir.join("BOOK").display().to_string();
            let (exit, text) = serve(&["serve", "--book", &b, "--files-root", &other, "--json"]);
            assert_eq!(exit, Some(2), "{text}");
            assert!(
                text.contains("may not be the book directory or inside it"),
                "{text}"
            );
        }
    }
    // fa-1ws6: nor a root inside another book, as a `--files` launch root
    // is refused: every path under it would be refused.
    std::fs::create_dir_all(dir.join("second")).expect("create the second book's dir");
    // `book` names this test's book here, so the helper is `crate::book`.
    let (second, _) = crate::book(&dir.join("second"));
    std::fs::create_dir_all(second.join("attachments")).expect("create attachments");
    let inside_other = second.join("attachments").display().to_string();
    let (exit, text) = serve(&[
        "serve",
        "--book",
        &b,
        "--files-root",
        &inside_other,
        "--json",
    ]);
    assert_eq!(exit, Some(2), "{text}");
    assert!(text.contains("is inside the book directory"), "{text}");

    // Controls: the same key file outside the root serves, and so does the
    // book's own book.keys named explicitly with the book under the root.
    let (exit, text) = serve(&[
        "serve",
        "--book",
        &b,
        "--keys",
        &k,
        "--files-root",
        &elsewhere.display().to_string(),
        "--json",
    ]);
    assert_eq!(exit, None, "{text}");
    let own = book.join("book.keys").display().to_string();
    let (exit, text) = serve(&[
        "serve",
        "--book",
        &b,
        "--keys",
        &own,
        "--files-root",
        &root,
        "--json",
    ]);
    assert_eq!(exit, None, "{text}");
}

/// fa-1ws6: the book's key file stays refused after it is renamed while fad
/// serves. Renamed within the book directory, it is still inside the served
/// book. Moved elsewhere under `--files-root`, it is still in a book key
/// file's format, and that, not its old name, is what is refused. This test
/// covers the served book's default key file only; other books' key files
/// are covered by the fa-cli authority tests. Control: an ordinary document
/// beside it is admitted.
#[test]
fn fad_refuses_a_renamed_key_file_it_protected_at_launch() {
    let dir = tmp("renamed-keys");
    let (book, _oid) = book(&dir);
    let b = book.display().to_string();
    let keys = book.join("book.keys");
    let daemon = start(&book);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let add = |path: &Path| {
            fa(&[
                "document",
                "add",
                &path.display().to_string(),
                "--kind",
                "Invoice",
                "--via",
                "fad",
                "--book",
                &b,
                "--json",
            ])
        };
        let invoice = write(&dir, "invoice.txt", "INVOICE 7");
        let (code, out, err) = add(Path::new(&invoice));
        assert_eq!(code, 0, "{out}\n{err}");
        let head = ok(&["book", "info", "--via", "fad", "--book", &b, "--json"]);
        let (code, out, _) = add(&keys);
        assert_eq!(code, 2, "{out}");

        let inside = book.join("archive.txt");
        std::fs::rename(&keys, &inside).expect("rename the key file in the book");
        let (code, out, _) = add(&inside);
        assert_eq!(code, 2, "{out}");
        // The served book's own check refuses it before any content is read.
        assert!(out.contains("resolves inside book directory"), "{out}");

        let moved = dir.join("notes.txt");
        std::fs::rename(&inside, &moved).expect("move the key file out of the book");
        let (code, out, _) = add(&moved);
        assert_eq!(code, 2, "{out}");
        assert!(out.contains("is a book key file"), "{out}");
        assert_eq!(
            ok(&["book", "info", "--via", "fad", "--book", &b, "--json"]),
            head,
            "a refused key file adds nothing to the book"
        );
    }));
    // Put the key file back wherever a failed assertion left it: `fad stop`
    // loads it, and without it the daemon would never be stopped.
    for left in [book.join("archive.txt"), dir.join("notes.txt")] {
        if left.exists() && !keys.exists() {
            std::fs::rename(&left, &keys).expect("put the key file back");
        }
    }
    let (stop_code, stopped, stop_err) = fad(&["stop", "--book", &b, "--json"]);
    let (exit, rest) = daemon.finish();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    assert_eq!(stop_code, 0, "{stopped}\n{stop_err}");
    assert_eq!(exit, 0, "{rest}");
}
