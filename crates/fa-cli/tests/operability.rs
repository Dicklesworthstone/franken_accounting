//! Real-book operability and counted-work witness tests (bead `fa-0hs4.6`).
//!
//! Verifies:
//! 1. `FA_WORK_WITNESS=1` emits a deterministic, schema-validated `work` object
//!    on robot-mode JSON envelopes (`posture`, `rows_read`, `rows_hashed`,
//!    `staged_bytes`, plus the raw substrate operation census), while leaving
//!    default envelopes (without `FA_WORK_WITNESS=1`) byte-identical.
//! 2. In the resident posture (`fad`-dispatched held `fa::Book` over Unix socket,
//!    auto-routed by `fa` when the writer lease is held), a warm two-leg post's
//!    counted work (`rows_read`, `vertex_scans == 0`, `edge_scans == 0`) is
//!    independent of book size and matches the literal journal fold.
//! 3. A planted O(book) full-scan regression inside the same work-witness scope
//!    fails the exact same work-bound check, proving the witness discriminates.
//! 4. The slow-lane 100,000-entry 12-period operability workflow drives the
//!    complete resident operation suite (`fa batch`, `fa post`, `fa tb`,
//!    `fa explain balance`, `fa verify book`, `fa procedure run jet.round_amounts`,
//!    `fa bundle produce`, and offline `fa-verify`) with per-step structured
//!    logging and refold verification.
//! 5. A company's whole year, by `fa` commands alone, closes, ties to totals
//!    worked out from its papers, and verifies offline (`fa-r8zg.50`). The
//!    five years side by side take about an hour in a test build.
//! 6. From every state the ledger accepts, a required task succeeds, or is
//!    refused with advice that leads to its success (`fa-r8zg.49`).
//! 7. Every command that only prepares a change names the commands that record
//!    it (`fa-qcb8`).
//! 8. Every command on the worked bookkeeping pages runs as printed, and the
//!    pages state the figures the book then shows (`fa-gngq`, `fa-1lnf`).

#[path = "operability/bank_feed.rs"]
mod bank_feed;
#[path = "operability/bookkeeping_pages.rs"]
mod bookkeeping_pages;
#[path = "operability/charity_year.rs"]
mod charity_year;
#[path = "operability/consulting_year.rs"]
mod consulting_year;
#[path = "operability/dead_ends.rs"]
mod dead_ends;
#[path = "operability/firm.rs"]
mod firm;
#[path = "operability/group_year.rs"]
mod group_year;
#[path = "operability/manufacturer_year.rs"]
mod manufacturer_year;
#[path = "operability/shop_year.rs"]
mod shop_year;

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fa::{Book, BookKeys, Entropy};
use fa_cli::cli::{DaemonClock, Stdin, run_for_daemon_with_witness};
use fa_cli::json::{self, Json};
use fa_cli::lease::Lease;
use fa_cli::verbs::registry;
use fa_cli::wire::{Op, PREFIX_BYTES, Request, Response, announced, canonical, encode};

const FA_BIN: &str = env!("CARGO_BIN_EXE_fa");
const FA_VERIFY_BIN: &str = env!("CARGO_BIN_FILE_FA_VERIFY");

/// Registered constant slack on resident two-leg post `rows_read` across book
/// scales (allows small bounded key/index variation while rejecting O(book)
/// growth and forbidding any full vertex/edge scan).
const RESIDENT_POST_ROWS_READ_SLACK: u64 = 4;

/// The same for the entries it decodes or stages (`rows_hashed`). Reads that
/// decode an entry are not all counted as `rows_read` (fa-r6ol).
const RESIDENT_POST_ROWS_HASHED_SLACK: u64 = 4;

/// A folder that is removed, with the book in it, when the test that owns it
/// ends, also by a failure. A large book is hundreds of thousands of files. A
/// run that is killed still leaves its folder behind.
struct Scratch(PathBuf);

impl std::ops::Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            eprintln!("{} is left behind: {error}", self.0.display());
        }
    }
}

fn short_tmp(label: &str) -> Scratch {
    Scratch(kept_tmp(label))
}

/// The same folder for a caller that decides itself whether it is removed.
fn kept_tmp(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        // Keep Unix socket path safely under sockaddr_un's 104-byte limit on
        // remote RCH workers where TMPDIR may already be deeply nested.
        let dir = PathBuf::from("/tmp").join(format!("fa-op-{}-{label}-{n}", std::process::id()));
        if std::fs::create_dir(&dir).is_ok() {
            let dir = dir.canonicalize().unwrap_or(dir);
            assert!(
                dir.join("book/fad.sock")
                    .as_os_str()
                    .as_encoded_bytes()
                    .len()
                    < 104,
                "socket path exceeds portable limit: {}",
                dir.display()
            );
            return dir;
        }
        assert!(n < 1_000, "cannot create scratch directory for {label}");
    }
}

fn write_file(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write fixture file");
    path
}

#[test]
fn consulting_firm_year_closes_ties_and_verifies_offline() {
    consulting_year::keep_the_books();
}

#[test]
fn manufacturer_year_sells_a_machine_and_closes() {
    manufacturer_year::keep_the_books();
}

#[test]
fn shop_year_reconciles_a_real_looking_bank_feed() {
    shop_year::keep_the_books();
}

#[test]
fn charity_year_preserves_funds_and_issues_statements() {
    charity_year::keep_the_books();
}

#[test]
fn group_year_consolidates_a_foreign_subsidiary() {
    group_year::keep_the_books();
}

#[test]
fn required_tasks_succeed_by_following_the_refusals_own_fixes() {
    dead_ends::finish_every_task();
}

#[test]
fn a_planted_dead_end_is_found_and_reduced_to_five_entries() {
    dead_ends::find_what_is_planted();
}

#[test]
fn every_prepared_review_names_the_command_that_completes_it() {
    dead_ends::complete_reviews_from_their_answers();
}

#[test]
fn the_steps_a_prepared_review_names_complete_it() {
    dead_ends::complete_reviews_from_their_files();
}

#[test]
fn the_bookkeeping_pages_run_as_printed() {
    bookkeeping_pages::run_as_printed();
}

#[test]
fn the_page_on_moving_in_runs_as_printed() {
    bookkeeping_pages::move_in_as_printed();
}

#[test]
fn the_page_on_the_year_end_runs_as_printed() {
    bookkeeping_pages::close_the_year_as_printed();
}

#[test]
fn the_correction_page_names_the_approvals_the_registries_ask_for() {
    bookkeeping_pages::table_matches_the_registries();
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WorkWitness {
    posture: String,
    rows_read: u64,
    rows_hashed: u64,
    staged_bytes: u64,
    point_reads: u64,
    witnesses: u64,
    vertex_scans: u64,
    scanned_rows: u64,
    edge_scans: u64,
    scanned_edges: u64,
}

impl WorkWitness {
    fn from_envelope(line: &Json) -> Option<Self> {
        let work = line.get("work")?;
        let u = |k: &str| -> u64 {
            let Some(Json::Int(v)) = work.get(k) else {
                panic!("missing or non-int work.{k}: {}", work.render());
            };
            u64::try_from(*v).expect("non-negative work counter")
        };
        Some(Self {
            posture: work
                .get("posture")
                .and_then(Json::as_str)
                .expect("work.posture string")
                .to_string(),
            rows_read: u("rows_read"),
            rows_hashed: u("rows_hashed"),
            staged_bytes: u("staged_bytes"),
            point_reads: u("point_reads"),
            witnesses: u("witnesses"),
            vertex_scans: u("vertex_scans"),
            scanned_rows: u("scanned_rows"),
            edge_scans: u("edge_scans"),
            scanned_edges: u("scanned_edges"),
        })
    }

    fn from_census(posture: &str, census: fa_journal::op_witness::RawOpCensus) -> Self {
        Self {
            posture: posture.to_string(),
            rows_read: census.rows_read(),
            rows_hashed: census.rows_hashed,
            staged_bytes: census.staged_bytes,
            point_reads: u64::from(census.point_reads),
            witnesses: u64::from(census.witnesses),
            vertex_scans: u64::from(census.vertex_scans),
            scanned_rows: u64::from(census.scanned_rows),
            edge_scans: u64::from(census.edge_scans),
            scanned_edges: u64::from(census.scanned_edges),
        }
    }
}

/// Acceptance work bound for a warm resident two-leg post comparing a smaller
/// book baseline against a larger book: zero full vertex/edge scans, nonzero
/// hashing and staging, and `rows_read` and `rows_hashed` independent of book
/// size within their slack. Warm means that a post has met the entries added
/// before it: a resident book decodes each once.
fn check_resident_post_work_bound(small: &WorkWitness, large: &WorkWitness) -> Result<(), String> {
    if small.posture != "fad" || large.posture != "fad" {
        return Err(format!(
            "expected resident posture 'fad', got small='{}', large='{}'",
            small.posture, large.posture
        ));
    }
    if small.vertex_scans != 0 || large.vertex_scans != 0 {
        return Err(format!(
            "resident post performed full vertex scan: small.vertex_scans={}, large.vertex_scans={} (scanned_rows: {} -> {})",
            small.vertex_scans, large.vertex_scans, small.scanned_rows, large.scanned_rows
        ));
    }
    if small.edge_scans != 0 || large.edge_scans != 0 {
        return Err(format!(
            "resident post performed full edge scan: small.edge_scans={}, large.edge_scans={} (scanned_edges: {} -> {})",
            small.edge_scans, large.edge_scans, small.scanned_edges, large.scanned_edges
        ));
    }
    if small.rows_hashed == 0 || large.rows_hashed == 0 {
        return Err(format!(
            "resident post must report positive rows_hashed: small={}, large={}",
            small.rows_hashed, large.rows_hashed
        ));
    }
    if small.staged_bytes == 0 || large.staged_bytes == 0 {
        return Err(format!(
            "resident post must report positive staged_bytes: small={}, large={}",
            small.staged_bytes, large.staged_bytes
        ));
    }
    let upper = small
        .rows_read
        .saturating_add(RESIDENT_POST_ROWS_READ_SLACK);
    if large.rows_read > upper {
        return Err(format!(
            "resident post rows_read grew with book size: small={}, large={}, bound={} (delta={})",
            small.rows_read,
            large.rows_read,
            upper,
            large.rows_read.saturating_sub(small.rows_read)
        ));
    }
    let upper = small
        .rows_hashed
        .saturating_add(RESIDENT_POST_ROWS_HASHED_SLACK);
    if large.rows_hashed > upper {
        return Err(format!(
            "resident post rows_hashed grew with book size: small={}, large={}, bound={upper}",
            small.rows_hashed, large.rows_hashed,
        ));
    }
    Ok(())
}

struct StepResult {
    stdout: String,
    lines: Vec<Json>,
}

impl StepResult {
    fn last(&self) -> &Json {
        self.lines.last().expect("at least one robot JSON line")
    }

    fn work(&self) -> Option<WorkWitness> {
        WorkWitness::from_envelope(self.last())
    }
}

/// Run the real `fa` binary, validate every robot JSON line against
/// `registries/verbs.toml`, log the exact step summary (`argv`, `exit`,
/// `event`, `refusal_id`, `coordinate.known_at`, `work`), and assert `exit == 0`.
fn run_fa(step: &str, args: &[&str], with_witness: bool) -> StepResult {
    let started = Instant::now();
    let mut cmd = Command::new(FA_BIN);
    cmd.args(args).env_remove("FA_BOOK").env_remove("FA_TOKEN");
    if with_witness {
        cmd.env("FA_WORK_WITNESS", "1");
    } else {
        cmd.env_remove("FA_WORK_WITNESS");
    }
    let output = cmd.output().expect("spawn fa binary");
    let elapsed = started.elapsed();
    let exit = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    let reg = registry().expect("verbs.toml");
    let mut lines = Vec::new();
    for line in stdout.lines() {
        let checked = reg.check_line(line);
        assert!(
            checked.is_ok(),
            "step={step} argv={args:?} schema violation: {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            checked.err().unwrap_or_default()
        );
        lines.push(json::parse(line).expect("valid robot JSON"));
    }

    let event = lines
        .last()
        .and_then(|v| v.get("event"))
        .and_then(Json::as_str)
        .unwrap_or("<none>");
    let refusal = lines
        .last()
        .and_then(|v| v.get("data"))
        .and_then(|d| d.get("refusal_id"))
        .and_then(Json::as_str)
        .unwrap_or("-");
    let known_at = lines
        .last()
        .and_then(|v| v.get("coordinate"))
        .and_then(|c| c.get("known_at"))
        .map(Json::render)
        .unwrap_or_else(|| "null".to_string());
    let work_summary = lines
        .last()
        .and_then(WorkWitness::from_envelope)
        .map(|w| {
            format!(
                "posture={} rows_read={} rows_hashed={} staged_bytes={} vscans={} escans={}",
                w.posture, w.rows_read, w.rows_hashed, w.staged_bytes, w.vertex_scans, w.edge_scans
            )
        })
        .unwrap_or_else(|| "none".to_string());

    eprintln!(
        "[operability] step={step} argv={args:?} exit={exit} event={event} refusal={refusal} known_at={known_at} work=({work_summary}) elapsed_ms={}",
        elapsed.as_millis()
    );
    assert_eq!(
        exit, 0,
        "step={step} argv={args:?} failed (exit={exit})\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    StepResult { stdout, lines }
}

/// Serve a real persisted `fa::Book` in resident posture over its book-local
/// `fad.sock` while holding the book's writer `Lease`, dispatching every wire
/// `Request` through `fa_cli::cli::run_for_daemon_with_witness` — the exact
/// execution path `fad` uses. Runs inside `std::thread::scope` so the server
/// thread is always cleanly joined (never detached).
fn serve_resident_book<R>(book_dir: &Path, files_root: &Path, body: impl FnOnce() -> R) -> R {
    let reg = registry().expect("verbs.toml");
    let daemon_cfg = reg.daemon.clone();
    let lease = Lease::acquire(
        book_dir,
        &daemon_cfg.lease,
        &format!("fad pid={}", std::process::id()),
    )
    .expect("acquire writer lease");
    let keys = BookKeys::load(&book_dir.join("book.keys")).expect("load book.keys");
    let mut book =
        Book::open_dir(book_dir, keys, Entropy::deterministic(46)).expect("open resident book");
    let socket_path = book_dir.join(&daemon_cfg.socket);
    let listener = UnixListener::bind(&socket_path).expect("bind resident fad.sock");
    let root = files_root
        .canonicalize()
        .unwrap_or_else(|_| files_root.to_path_buf());
    let book_dir_owned = book_dir.to_path_buf();
    let socket_for_stop = socket_path.clone();
    let cfg_for_stop = daemon_cfg.clone();

    let result = std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            let _held_lease = lease;
            for incoming in listener.incoming() {
                let mut stream = incoming.expect("accept client socket");
                let mut prefix = [0u8; PREFIX_BYTES];
                if stream.read_exact(&mut prefix).is_err() {
                    continue;
                }
                let len = announced(prefix, daemon_cfg.max_frame_bytes).expect("frame length");
                let mut payload = vec![0u8; len];
                stream.read_exact(&mut payload).expect("frame payload");
                let req = Request::from_json(
                    &canonical(&payload).expect("canonical request"),
                    daemon_cfg.protocol,
                )
                .expect("decode request");
                let (resp, stop) = match req.op {
                    Op::Stop => (
                        Response {
                            op: Op::Stop,
                            exit: 0,
                            stdout: String::new(),
                            stderr: String::new(),
                        },
                        true,
                    ),
                    Op::Status => (
                        Response {
                            op: Op::Status,
                            exit: 0,
                            stdout: String::new(),
                            stderr: String::new(),
                        },
                        false,
                    ),
                    Op::Run => {
                        let stdin = match req.stdin {
                            Some(bytes) => Stdin::Forwarded(bytes),
                            None => Stdin::Missing,
                        };
                        let (exit, captured) = run_for_daemon_with_witness(
                            &req.argv,
                            &mut book,
                            book_dir_owned.clone(),
                            Some(root.clone()),
                            req.cwd.map(PathBuf::from),
                            stdin,
                            DaemonClock::Off,
                            req.work_witness,
                            true,
                        );
                        (
                            Response {
                                op: Op::Run,
                                exit,
                                stdout: captured.stdout,
                                stderr: captured.stderr,
                            },
                            false,
                        )
                    }
                };
                let frame = encode(
                    resp.to_json(daemon_cfg.protocol).render().as_bytes(),
                    daemon_cfg.max_frame_bytes,
                )
                .expect("encode response frame");
                stream.write_all(&frame).expect("write response frame");
                stream.flush().expect("flush response frame");
                if stop {
                    break;
                }
            }
        });

        let body_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
        let stop_req = Request {
            op: Op::Stop,
            argv: vec!["--json".into()],
            cwd: None,
            stdin: None,
            token: None,
            work_witness: false,
            files: None,
        };
        let _ = fa_cli::client::call(&socket_for_stop, &stop_req, &cfg_for_stop);
        server.join().expect("join resident server thread");
        body_result
    });

    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

fn setup_book(dir: &Path, periods_to_open: &[&str]) -> (PathBuf, String) {
    let book_dir = dir.join("book");
    let b = book_dir.display().to_string();
    run_fa(
        "book_create",
        &[
            "book",
            "create",
            "--book",
            &b,
            "--name",
            "Operability Co",
            "--json",
        ],
        false,
    );
    let chart = write_file(
        dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1200","name":"Accounts Receivable","type":"Asset","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Operating Expense","type":"Expense","unit":"USD"},
            {"code":"6100","name":"Travel Expense","type":"Expense","unit":"USD"}
        ]}"#,
    );
    run_fa(
        "chart_import",
        &[
            "chart",
            "import",
            chart.to_str().unwrap(),
            "--book",
            &b,
            "--json",
        ],
        false,
    );
    run_fa(
        "period_create",
        &[
            "period",
            "create",
            "--fiscal-year",
            "2026",
            "--book",
            &b,
            "--json",
        ],
        false,
    );
    for period in periods_to_open {
        run_fa(
            &format!("period_open_{period}"),
            &["period", "open", period, "--book", &b, "--json"],
            false,
        );
    }
    let doc_path = write_file(dir, "invoice.txt", "OPERABILITY SOURCE DOCUMENT");
    let added = run_fa(
        "document_add",
        &[
            "document",
            "add",
            doc_path.to_str().unwrap(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--book",
            &b,
            "--json",
        ],
        false,
    );
    let oid = added
        .last()
        .get("data")
        .and_then(|d| d.get("oid"))
        .and_then(Json::as_str)
        .expect("document oid")
        .to_string();
    (book_dir, oid)
}

fn build_batch_json(
    batch_key: &str,
    start_idx: usize,
    count: usize,
    oid: &str,
    multi_period: bool,
) -> String {
    let mut intents = Vec::with_capacity(count);
    for offset in 0..count {
        let i = start_idx + offset;
        let (month, day) = if multi_period {
            ((i % 12) + 1, ((i / 12) % 28) + 1)
        } else {
            (3, (i % 28) + 1)
        };
        let date = format!("2026-{month:02}-{day:02}");
        // Include both round-dollar entries (so jet.round_amounts finds real
        // targets) and varied 2-to-4-leg entries.
        let entry = if i.is_multiple_of(50) {
            format!(
                r#"{{"effective_date":"{date}","idempotency_key":"op-entry-{i}","evidence":["{oid}"],"legs":[{{"side":"debit","account":"6000","amount":"1000.00 USD"}},{{"side":"credit","account":"1000","amount":"1000.00 USD"}}]}}"#
            )
        } else if i.is_multiple_of(5) {
            let a = (i % 90) + 11;
            let b = (i % 40) + 7;
            let total = a + b;
            format!(
                r#"{{"effective_date":"{date}","idempotency_key":"op-entry-{i}","evidence":["{oid}"],"legs":[{{"side":"debit","account":"6000","amount":"{a}.13 USD"}},{{"side":"debit","account":"6100","amount":"{b}.24 USD"}},{{"side":"credit","account":"1000","amount":"{total}.37 USD"}}]}}"#
            )
        } else {
            let dollars = (i % 250) + 1;
            let cents = (i % 97) + 1;
            format!(
                r#"{{"effective_date":"{date}","idempotency_key":"op-entry-{i}","evidence":["{oid}"],"legs":[{{"side":"debit","account":"6000","amount":"{dollars}.{cents:02} USD"}},{{"side":"credit","account":"1000","amount":"{dollars}.{cents:02} USD"}}]}}"#
            )
        };
        intents.push(entry);
    }
    format!(
        r#"{{"idempotency_key":"{batch_key}","intents":[{}]}}"#,
        intents.join(",")
    )
}

/// Post one two-leg entry of `amount` under a key named after `step`, and
/// return the work it counted.
fn post_two_legs(
    dir: &Path,
    book: &str,
    oid: &str,
    step: &str,
    date: &str,
    amount: &str,
) -> WorkWitness {
    let intent = write_file(
        dir,
        &format!("{step}.json"),
        &format!(
            r#"{{"effective_date":"{date}","idempotency_key":"op-{step}","evidence":["{oid}"],"legs":[{{"side":"debit","account":"6000","amount":"{amount} USD"}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#
        ),
    );
    let intent = intent.to_str().unwrap();
    run_fa(
        step,
        &["post", "--intent", intent, "--book", book, "--json"],
        true,
    )
    .work()
    .expect("a post must emit its work witness")
}

/// The balances shown beside an explanation come from advanced registers and
/// the entries after them, also in a process that has just opened the book
/// (fa-nud8). Only the explanation itself reads the journal.
#[test]
fn explaining_a_balance_is_served_from_advanced_registers() {
    let dir = short_tmp("explain-served");
    let (book_dir, oid) = setup_book(&dir, &["FY2026-P03"]);
    let b = book_dir.display().to_string();
    let batch = write_file(
        &dir,
        "batch.json",
        &build_batch_json("explain-served", 0, 20, &oid, false),
    );
    let batch = batch.to_str().unwrap();
    run_fa(
        "seed",
        &["batch", "--intent", batch, "--book", &b, "--json"],
        false,
    );
    let explain = |step: &str, known_at: &str| {
        let argv = [
            "explain",
            "balance",
            "1000",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            known_at,
            "--book",
            &b,
            "--json",
        ];
        let answer = run_fa(step, &argv, true);
        let data = answer.last().get("data").unwrap().clone();
        (data, answer.work().unwrap().rows_hashed)
    };
    let (_, from_the_journal) = explain("explain_before", "HEAD");

    // The whole year, because the opening period begins in January as well, and
    // the journal is read to know that a period never advanced is empty.
    run_fa(
        "advance",
        &[
            "registers",
            "advance",
            "--fiscal-year",
            "2026",
            "--book",
            &b,
            "--json",
        ],
        false,
    );
    post_two_legs(&dir, &b, &oid, "after-advance", "2026-03-20", "12.34");
    let (served, work) = explain("explain_served", "HEAD");
    assert!(
        work * 2 < from_the_journal,
        "served={work}, from the journal={from_the_journal}"
    );
    // A read at a named sequence folds the journal, and agrees.
    let head = served.get("known_at").unwrap().render();
    let (folded, _) = explain("explain_folded", &head);
    assert_eq!(served, folded);
}

/// Advancing registers gives the check more prefixes to prove, one for every
/// cursor and retained checkpoint. A process that has just opened the book
/// still reads the journal once for all of them (fa-v2jx).
#[test]
fn verifying_registers_costs_no_more_after_they_are_advanced() {
    let dir = short_tmp("verify-advanced");
    let (book_dir, oid) = setup_book(&dir, &["FY2026-P03", "FY2026-P04"]);
    let b = book_dir.display().to_string();
    let advance = |step: &str, period: &str| {
        let argv = [
            "registers",
            "advance",
            "--period",
            period,
            "--book",
            &b,
            "--json",
        ];
        run_fa(step, &argv, false);
    };
    let verify = |step: &str| {
        let argv = [
            "verify",
            "registers",
            "--fiscal-year",
            "2026",
            "--book",
            &b,
            "--json",
        ];
        run_fa(step, &argv, true).work().unwrap()
    };
    post_two_legs(&dir, &b, &oid, "verify-march-1", "2026-03-10", "10.01");
    advance("advance_march_1", "FY2026-P03");
    post_two_legs(&dir, &b, &oid, "verify-march-2", "2026-03-11", "10.02");
    post_two_legs(&dir, &b, &oid, "verify-april-1", "2026-04-10", "10.03");
    let before = verify("verify_before");
    assert!(before.rows_hashed > 0);

    // No entry is posted after this point: only the registers move.
    advance("advance_march_2", "FY2026-P03");
    advance("advance_april_1", "FY2026-P04");
    let after = verify("verify_after");
    assert_eq!(after.rows_hashed, before.rows_hashed);
    assert!(
        after.vertex_scans <= before.vertex_scans,
        "before={before:?}, after={after:?}"
    );
}

/// The commands an agent runs first and most often. Each check in them reads
/// the journal for itself, but none of them reads it twice for one answer;
/// only the asset tie-out authenticates the history first (fa-1tod).
#[test]
fn a_survey_decodes_no_entry_more_often_than_its_checks_need() {
    const FURTHER: u64 = 3;
    let dir = short_tmp("survey-reads");
    let (book_dir, oid) = setup_book(&dir, &["FY2026-P03"]);
    let b = book_dir.display().to_string();
    let commands: [(&[&str], u64); 4] = [
        (&["triage"], 7),
        (&["next"], 7),
        (&["doctor"], 4),
        (&["verify", "projections"], 1),
    ];
    let decoded = |step: &str| {
        commands.map(|(words, _)| {
            let argv = [words, &["--book", &b, "--json"][..]].concat();
            let step = format!("{step}_{}", words.join("_"));
            run_fa(&step, &argv, true).work().unwrap().rows_hashed
        })
    };
    let before = decoded("before");
    for (number, amount) in (0..FURTHER).zip(["10.01", "10.02", "10.03"]) {
        let step = format!("further-{number}");
        post_two_legs(&dir, &b, &oid, &step, "2026-03-10", amount);
    }
    let after = decoded("after");
    for (((words, most), before), after) in commands.iter().zip(before).zip(after) {
        let more = after - before;
        assert!(more >= FURTHER, "{words:?} must read the new entries");
        assert!(
            more <= most * FURTHER,
            "{words:?} decoded {more} times for {FURTHER} further entries, at most {most} each"
        );
    }
}

/// An agent starts independent commands at the same moment. Each takes the
/// book's one writer lease for itself, so they run one after another, and none
/// is sent away because another one is running (fa-ch8m).
#[test]
fn commands_started_at_once_each_get_their_turn() {
    let dir = short_tmp("at-once");
    let (book_dir, oid) = setup_book(&dir, &["FY2026-P03"]);
    let b = book_dir.display().to_string();
    let posts = ["10.01", "10.02"];
    let reads: [&[&str]; 2] = [&["tb", "--period", "FY2026-P03"], &["triage"]];
    let together = std::sync::Barrier::new(posts.len() + reads.len());
    std::thread::scope(|scope| {
        let (dir, b, oid, together) = (&dir, &b, &oid, &together);
        for (number, amount) in posts.into_iter().enumerate() {
            scope.spawn(move || {
                together.wait();
                let step = format!("at-once-{number}");
                post_two_legs(dir, b, oid, &step, "2026-03-10", amount);
            });
        }
        for words in reads {
            scope.spawn(move || {
                together.wait();
                let argv = [words, &["--book", b, "--json"][..]].concat();
                run_fa(&format!("at-once-{}", words[0]), &argv, false);
            });
        }
    });
    let argv = ["tb", "--period", "FY2026-P03", "--book", &b, "--json"];
    let tb = run_fa("after_all", &argv, false).stdout;
    assert!(tb.contains(r#""credits":"20.03 USD""#), "{tb}");
}

/// The large books filled a build machine's /tmp (fa-y0f9).
#[test]
fn a_test_folder_goes_with_its_test_also_when_it_fails() {
    fn failing(seen: &mut PathBuf) {
        let dir = short_tmp("goes");
        write_file(&dir, "book", "a file in it");
        *seen = dir.to_path_buf();
        std::panic::resume_unwind(Box::new("a failing test"));
    }
    let mut seen = PathBuf::new();
    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| failing(&mut seen)));
    assert!(ended.is_err());
    assert!(seen.is_absolute() && !seen.exists(), "{}", seen.display());
}

#[test]
fn resident_post_work_is_independent_of_book_size() {
    let dir = short_tmp("resident-indep");
    let (book_dir, oid) = setup_book(&dir, &["FY2026-P03"]);
    let b = book_dir.display().to_string();

    // 1. Direct posture (no daemon): verify FA_WORK_WITNESS=1 emits `work` with
    //    `posture == "direct"`, while default invocation omits `work` and
    //    returns byte-identical `data`.
    let direct_plain = run_fa(
        "direct_tb_plain",
        &["tb", "--period", "FY2026-P03", "--book", &b, "--json"],
        false,
    );
    assert!(
        direct_plain.work().is_none(),
        "default envelope must omit work when FA_WORK_WITNESS is unset"
    );
    let direct_witnessed = run_fa(
        "direct_tb_witnessed",
        &["tb", "--period", "FY2026-P03", "--book", &b, "--json"],
        true,
    );
    let direct_work = direct_witnessed
        .work()
        .expect("FA_WORK_WITNESS=1 must emit work object");
    assert_eq!(direct_work.posture, "direct");
    assert_eq!(
        direct_plain.last().get("data"),
        direct_witnessed.last().get("data"),
        "FA_WORK_WITNESS=1 must not perturb report data"
    );

    // 2. Resident posture: hold the real book + lease over fad.sock.
    //    Notice `fa` is called WITHOUT `--via fad` — auto-routing must select
    //    the resident server and report `posture == "fad"`.
    serve_resident_book(&book_dir, &dir, || {
        // Seed baseline (20 entries) via `fa batch`.
        let small_batch = write_file(
            &dir,
            "batch_small.json",
            &build_batch_json("batch-small", 0, 20, &oid, false),
        );
        run_fa(
            "seed_small_batch",
            &[
                "batch",
                "--intent",
                small_batch.to_str().unwrap(),
                "--book",
                &b,
                "--json",
            ],
            true,
        );

        // One warm-up single post so the resident book's carried memos are hot.
        post_two_legs(&dir, &b, &oid, "warmup-small", "2026-03-10", "12.34");

        // Measure steady-state resident single two-leg post at small book size (21 entries).
        let small_work = post_two_legs(&dir, &b, &oid, "probe-small", "2026-03-11", "25.00");
        assert_eq!(small_work.posture, "fad");

        // Grow book by 10x (+200 entries via `fa batch`).
        let large_batch = write_file(
            &dir,
            "batch_large.json",
            &build_batch_json("batch-large", 100, 200, &oid, false),
        );
        run_fa(
            "seed_large_batch",
            &[
                "batch",
                "--intent",
                large_batch.to_str().unwrap(),
                "--book",
                &b,
                "--json",
            ],
            true,
        );

        // Measure steady-state resident single two-leg post at 10x larger book
        // size (223 entries), after a post that meets those of the batch.
        post_two_legs(&dir, &b, &oid, "warmup-large", "2026-03-10", "12.56");
        let large_work = post_two_legs(&dir, &b, &oid, "probe-large", "2026-03-12", "25.00");
        check_resident_post_work_bound(&small_work, &large_work).unwrap_or_else(|err| {
            panic!(
                "resident post work bound failed: {err}\nsmall={small_work:?}\nlarge={large_work:?}"
            )
        });

        // Also verify default (no FA_WORK_WITNESS) through resident server omits `work`.
        let plain_tb = run_fa(
            "resident_tb_plain",
            &["tb", "--period", "FY2026-P03", "--book", &b, "--json"],
            false,
        );
        assert!(plain_tb.work().is_none());

        // Materialize registers through the resident daemon and verify they
        // match the literal journal fold (FA-INV-04) with zero lag or drift.
        run_fa(
            "resident_advance_registers",
            &[
                "registers",
                "advance",
                "--period",
                "FY2026-P03",
                "--book",
                &b,
                "--json",
            ],
            true,
        );
        let verified = run_fa(
            "resident_verify_registers",
            &[
                "verify",
                "registers",
                "--period",
                "FY2026-P03",
                "--book",
                &b,
                "--json",
            ],
            true,
        );
        let periods = verified
            .last()
            .get("data")
            .and_then(|d| d.get("periods"))
            .and_then(Json::as_arr)
            .unwrap_or_else(|| panic!("missing registers_verified periods: {}", verified.stdout));
        let p03 = periods
            .iter()
            .find(|p| p.get("period").and_then(Json::as_str) == Some("FY2026-P03"))
            .unwrap_or_else(|| panic!("missing FY2026-P03 verification row: {}", verified.stdout));
        assert_eq!(
            p03.get("green"),
            Some(&Json::Bool(true)),
            "register verification must be green: {}",
            verified.stdout
        );
        assert_eq!(
            p03.get("cache_status").and_then(Json::as_str),
            Some("verified"),
            "advanced register cache must be verified: {}",
            verified.stdout
        );
        assert_eq!(
            p03.get("lag_entries"),
            Some(&Json::Int(0)),
            "advanced register cache must have zero lag: {}",
            verified.stdout
        );
        assert!(
            p03.get("drift")
                .and_then(Json::as_arr)
                .is_some_and(|rows| rows.is_empty()),
            "register verification must have zero drift: {}",
            verified.stdout
        );
    });
}

#[test]
fn planted_full_scan_regression_fails_the_work_bound() {
    let dir = short_tmp("planted-scan");
    let (book_dir, oid) = setup_book(&dir, &["FY2026-P03"]);
    let b = book_dir.display().to_string();

    // Seed small book (20 entries) and measure clean resident post vs planted full scan.
    let small_batch = write_file(
        &dir,
        "small_batch.json",
        &build_batch_json("planted-small", 0, 20, &oid, false),
    );
    run_fa(
        "planted_seed_small",
        &[
            "batch",
            "--intent",
            small_batch.to_str().unwrap(),
            "--book",
            &b,
            "--json",
        ],
        false,
    );

    let keys = BookKeys::load(&book_dir.join("book.keys")).expect("load keys");
    let mut book =
        Book::open_dir(&book_dir, keys, Entropy::deterministic(47)).expect("open resident book");

    // Each post has an amount of its own, so that none finds a possible
    // duplicate, which it would read.
    let mut cents = 0;
    let mut run_post = |book: &mut Book, key: &str, plant_full_scan: bool| -> WorkWitness {
        cents += 1;
        let intent = write_file(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-14","idempotency_key":"{key}","evidence":["{oid}"],"legs":[{{"side":"debit","account":"6000","amount":"19.{cents:02} USD"}},{{"side":"credit","account":"1000","amount":"19.{cents:02} USD"}}]}}"#
            ),
        );
        let argv = vec![
            "post".into(),
            "--intent".into(),
            intent.to_str().unwrap().into(),
            "--book".into(),
            b.clone(),
            "--json".into(),
        ];
        if !plant_full_scan {
            let (exit, captured) = run_for_daemon_with_witness(
                &argv,
                book,
                book_dir.clone(),
                Some(dir.to_path_buf()),
                Some(dir.to_path_buf()),
                Stdin::Missing,
                DaemonClock::Off,
                true,
                true,
            );
            assert_eq!(exit, 0, "{}{}", captured.stdout, captured.stderr);
            let parsed = json::parse(captured.stdout.lines().last().unwrap()).unwrap();
            WorkWitness::from_envelope(&parsed).expect("work witness present")
        } else {
            // Planted O(book) regression: re-enable a full-book capacity scan
            // (`book.verify_availability(&read_cap)`, which executes `op_witness::vertices_at`)
            // inside the exact same post witness scope.
            let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"])
                .expect("read capability");
            let guard = fa_journal::op_witness::begin();
            let _ = book
                .verify_availability(&read_cap)
                .expect("planted full-book capacity scan")
                .expect("planted full-book capacity scan admitted");
            let (exit, captured) = run_for_daemon_with_witness(
                &argv,
                book,
                book_dir.clone(),
                Some(dir.to_path_buf()),
                Some(dir.to_path_buf()),
                Stdin::Missing,
                DaemonClock::Off,
                false,
                true,
            );
            assert_eq!(exit, 0, "{}{}", captured.stdout, captured.stderr);
            // Note: `run_for_daemon_with_witness(..., false, ...)` does not open a
            // nested op_witness scope, so the outer guard captures both the planted
            // full scan and the post's exact kernel operations.
            WorkWitness::from_census("fad", guard.finish())
        }
    };

    // Warm up carried memos at N=20.
    let _ = run_post(&mut book, "planted-warmup", false);
    let small_clean = run_post(&mut book, "planted-small-clean", false);
    let small_planted = run_post(&mut book, "planted-small-scan", true);

    // Grow book by +200 entries in-process through the same resident handle.
    let large_batch = write_file(
        &dir,
        "large_batch.json",
        &build_batch_json("planted-large", 200, 200, &oid, false),
    );
    let (exit, out) = run_for_daemon_with_witness(
        &[
            "batch".into(),
            "--intent".into(),
            large_batch.to_str().unwrap().into(),
            "--book".into(),
            b.clone(),
            "--json".into(),
        ],
        &mut book,
        book_dir.clone(),
        Some(dir.to_path_buf()),
        Some(dir.to_path_buf()),
        Stdin::Missing,
        DaemonClock::Off,
        false,
        true,
    );
    assert_eq!(exit, 0, "{}{}", out.stdout, out.stderr);

    // The first post after the batch meets its entries.
    let _ = run_post(&mut book, "planted-large-warmup", false);
    let large_clean = run_post(&mut book, "planted-large-clean", false);
    let large_planted = run_post(&mut book, "planted-large-scan", true);

    // Positive control: unmutated resident post passes the exact bound.
    check_resident_post_work_bound(&small_clean, &large_clean).unwrap_or_else(|err| {
        panic!("clean resident post must pass bound: {err}\nsmall={small_clean:?}\nlarge={large_clean:?}")
    });

    // Negative control: planted full-book scan MUST fail the exact same bound
    // and show O(N) linear growth in scanned rows.
    let failure = check_resident_post_work_bound(&small_planted, &large_planted)
        .expect_err("planted full-book scan must fail the work bound");
    assert!(
        failure.contains("full vertex scan"),
        "expected full vertex scan refusal, got: {failure}"
    );
    assert!(
        large_planted.vertex_scans > 0 && small_planted.vertex_scans > 0,
        "planted scan must be counted: small={small_planted:?} large={large_planted:?}"
    );
    assert!(
        large_planted
            .rows_read
            .saturating_sub(small_planted.rows_read)
            >= 200,
        "planted O(book) scan must scale linearly with added entries: small={} large={}",
        small_planted.rows_read,
        large_planted.rows_read
    );

    // Negative control for decoding: a book opened anew remembers nothing and
    // decodes every entry of the month, as each post did before fa-r6ol. The
    // same post with that count alone must fail the bound.
    drop(book);
    let keys = BookKeys::load(&book_dir.join("book.keys")).expect("load keys");
    let mut book =
        Book::open_dir(&book_dir, keys, Entropy::deterministic(48)).expect("reopen the book");
    let cold = run_post(&mut book, "planted-cold", false);
    let forgetful = WorkWitness {
        rows_hashed: cold.rows_hashed,
        ..large_clean
    };
    let failure = check_resident_post_work_bound(&small_clean, &forgetful)
        .expect_err("decoding the whole month at every post must fail the work bound");
    assert!(
        failure.contains("rows_hashed grew"),
        "expected the growth of rows_hashed, got: {failure}"
    );
}

#[test]
#[ignore = "fa-0hs4.6 slow-lane: 100,000-entry 12-period real-book operability test; run with --ignored in release/slow-lane"]
fn hundred_thousand_entry_book_operates_through_fad() {
    const TOTAL_ENTRIES: usize = 100_000;
    const CHUNK_SIZE: usize = 1_000;
    const PERIODS: [&str; 12] = [
        "FY2026-P01",
        "FY2026-P02",
        "FY2026-P03",
        "FY2026-P04",
        "FY2026-P05",
        "FY2026-P06",
        "FY2026-P07",
        "FY2026-P08",
        "FY2026-P09",
        "FY2026-P10",
        "FY2026-P11",
        "FY2026-P12",
    ];

    let dir = short_tmp("100k-book");
    let (book_dir, oid) = setup_book(&dir, &PERIODS);
    let b = book_dir.display().to_string();

    serve_resident_book(&book_dir, &dir, || {
        // Post chunk 0 (1,000 entries), warm up, and record the 1,000-entry baseline work.
        let chunk0 = write_file(
            &dir,
            "chunk_000.json",
            &build_batch_json("chunk-000", 0, CHUNK_SIZE, &oid, true),
        );
        run_fa(
            "batch_chunk_000",
            &[
                "batch",
                "--intent",
                chunk0.to_str().unwrap(),
                "--book",
                &b,
                "--json",
            ],
            true,
        );

        post_two_legs(&dir, &b, &oid, "1k-warmup", "2026-12-15", "50.00");
        let work_1k = post_two_legs(&dir, &b, &oid, "1k-probe", "2026-12-16", "75.00");

        // Post remaining 99 chunks of 1,000 entries (= 100,000 batch entries total).
        for chunk in 1..(TOTAL_ENTRIES / CHUNK_SIZE) {
            let file = write_file(
                &dir,
                &format!("chunk_{chunk:03}.json"),
                &build_batch_json(
                    &format!("chunk-{chunk:03}"),
                    chunk * CHUNK_SIZE,
                    CHUNK_SIZE,
                    &oid,
                    true,
                ),
            );
            run_fa(
                &format!("batch_chunk_{chunk:03}"),
                &[
                    "batch",
                    "--intent",
                    file.to_str().unwrap(),
                    "--book",
                    &b,
                    "--json",
                ],
                true,
            );
        }

        // Single two-leg post at 100,000 entries: counted work must stay O(1) vs 1,000 entries.
        post_two_legs(&dir, &b, &oid, "100k-warmup", "2026-12-15", "50.50");
        let work_100k = post_two_legs(&dir, &b, &oid, "100k-probe", "2026-12-17", "75.00");
        check_resident_post_work_bound(&work_1k, &work_100k).unwrap_or_else(|err| {
            panic!(
                "100k resident post work bound failed: {err}\n1k={work_1k:?}\n100k={work_100k:?}"
            )
        });

        // Certified trial balance, explain balance, verify registers, verify book,
        // forensic procedure, checkpoint + bundle produce + offline fa-verify.
        let cert_path = dir.join("tb_p12.cert");
        let tb = run_fa(
            "tb_p12",
            &[
                "tb",
                "--period",
                "FY2026-P12",
                "--certificate-out",
                cert_path.to_str().unwrap(),
                "--book",
                &b,
                "--json",
            ],
            true,
        );
        let retained_cert = tb
            .last()
            .get("certificate")
            .and_then(Json::as_str)
            .expect("retained tb certificate")
            .to_string();

        run_fa(
            "explain_balance_1000",
            &[
                "explain",
                "balance",
                "1000",
                "--period",
                "FY2026-P12",
                "--book",
                &b,
                "--json",
            ],
            true,
        );

        let verified_regs = run_fa(
            "verify_registers_p12",
            &[
                "verify",
                "registers",
                "--period",
                "FY2026-P12",
                "--book",
                &b,
                "--json",
            ],
            true,
        );
        let p12 = verified_regs
            .last()
            .get("data")
            .and_then(|d| d.get("periods"))
            .and_then(Json::as_arr)
            .and_then(|periods| {
                periods
                    .iter()
                    .find(|p| p.get("period").and_then(Json::as_str) == Some("FY2026-P12"))
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing FY2026-P12 verification row: {}",
                    verified_regs.stdout
                )
            });
        assert_eq!(
            p12.get("green"),
            Some(&Json::Bool(true)),
            "FY2026-P12 register verification must be green: {}",
            verified_regs.stdout
        );

        run_fa(
            "verify_book",
            &["verify", "book", "--book", &b, "--json"],
            true,
        );

        let proc_out = run_fa(
            "procedure_jet_round_amounts",
            &[
                "procedure",
                "run",
                "jet.round_amounts",
                "--budget",
                "1000000",
                "--book",
                &b,
                "--json",
            ],
            true,
        );
        assert!(
            proc_out
                .last()
                .get("data")
                .and_then(|d| d.get("finding_count"))
                .and_then(|v| match v {
                    Json::Int(n) => Some(*n),
                    _ => None,
                })
                .unwrap_or(0)
                > 0,
            "jet.round_amounts must surface planted round-dollar entries"
        );

        let cp = run_fa(
            "checkpoint_create",
            &[
                "checkpoint",
                "create",
                "--grant",
                "witness",
                "--book",
                &b,
                "--json",
            ],
            true,
        );
        let cp_oid = cp
            .last()
            .get("data")
            .and_then(|d| d.get("oid"))
            .and_then(Json::as_str)
            .expect("checkpoint oid")
            .to_string();
        let signed = run_fa(
            "proof_signed_checkpoint",
            &[
                "proof",
                "signed-checkpoint",
                "--state",
                &cp_oid,
                "--book",
                &b,
                "--json",
            ],
            true,
        );
        let pubkey_hex = signed
            .last()
            .get("data")
            .and_then(|d| d.get("checkpoint_public_key"))
            .and_then(Json::as_str)
            .expect("checkpoint public key")
            .to_string();

        let bundle_path = dir.join("tb_p12.fab");
        let receipt_path = dir.join("tb_p12.receipt");
        run_fa(
            "bundle_produce",
            &[
                "bundle",
                "produce",
                "--certificate",
                &retained_cert,
                "--out",
                bundle_path.to_str().unwrap(),
                "--receipt-out",
                receipt_path.to_str().unwrap(),
                "--book",
                &b,
                "--json",
            ],
            true,
        );

        let verify_out = Command::new(FA_VERIFY_BIN)
            .args([
                "report",
                bundle_path.to_str().unwrap(),
                "--key",
                &pubkey_hex,
                "--receipt",
                receipt_path.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run fa-verify binary");
        assert!(
            verify_out.status.success(),
            "fa-verify bundle failed: {}\n{}",
            String::from_utf8_lossy(&verify_out.stdout),
            String::from_utf8_lossy(&verify_out.stderr)
        );
    });
}
