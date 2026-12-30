//! The Polish Bar regression suite (plan §15.1, §15.3, Appendix D; bead
//! fa-nmk4): the named agent-ergonomics checks, each driving the real `fa`
//! binary over a small posted book. Every case logs one JSON line
//! `{case, argv, exit, events, stdout_digest}` to the test's stdout.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

/// One run of the binary: exit code, stdout, stderr.
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn fa_env(book: Option<&Path>, args: &[&str], env: &[(&str, &str)]) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fa"));
    if let Some(dir) = book {
        cmd.arg("--book").arg(dir);
    }
    cmd.args(args)
        .env_remove("FA_BOOK")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        cmd.env(key, value);
    }
    let out = cmd.output().expect("run fa");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn fa(book: Option<&Path>, args: &[&str]) -> Run {
    fa_env(book, args, &[])
}

fn digest(text: &str) -> String {
    // FNV-1a over the bytes: a stable fingerprint for the log line only.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

fn events(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| json::parse(l).ok())
        .filter_map(|j| j.get("event").and_then(Json::as_str).map(str::to_string))
        .collect()
}

fn log(case: &str, args: &[&str], run: &Run) {
    let argv = args
        .iter()
        .map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(",");
    let events = events(&run.stdout)
        .iter()
        .map(|e| format!("\"{e}\""))
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "{{\"case\":\"{case}\",\"argv\":[{argv}],\"exit\":{},\"events\":[{events}],\"stdout_digest\":\"{}\"}}",
        run.code,
        digest(&run.stdout)
    );
}

fn tmp(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("fa-polish-{}-{name}-{n}", std::process::id()));
        match std::fs::create_dir(&d) {
            Ok(()) => return d,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("create fixture dir {}: {e}", d.display()),
        }
    }
}

fn write(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, text).expect("write fixture");
    p.display().to_string()
}

/// A book with a two-account chart, FY2026 created, FY2026-P03 open and one
/// posted rent entry with its evidence.
fn posted_book(name: &str) -> (PathBuf, PathBuf) {
    let dir = tmp(name);
    let book = dir.join("book");
    let ok = |args: &[&str]| {
        let run = fa(Some(&book), args);
        assert_eq!(run.code, 0, "{args:?}\n{}\n{}", run.stdout, run.stderr);
        run.stdout
    };
    ok(&["book", "create", "--name", "Polish Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let source = write(&dir, "source.txt", "INVOICE (polish bar fixture)");
    let added = ok(&[
        "document",
        "add",
        &source,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
        "--json",
    ]);
    let oid = json::parse(added.lines().last().unwrap_or_default())
        .ok()
        .and_then(|j| {
            j.get("data")
                .and_then(|d| d.get("oid"))
                .and_then(Json::as_str)
                .map(str::to_string)
        })
        .expect("document oid");
    let rent = write(
        &dir,
        "rent.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"rent","legs":[{"side":"debit","account":"6000","amount":"12.50 USD"},{"side":"credit","account":"1000","amount":"12.50 USD"}]}"#,
    );
    ok(&["post", "--intent", &rent, "--evidence", &oid, "--json"]);
    // Advance March's register cache so `verify registers` checks stored
    // cells (a never-advanced cache is uninitialized lag, fa-0hs4.5).
    ok(&["registers", "advance", "--period", "FY2026-P03", "--json"]);
    (dir, book)
}

/// The read commands the suite judges, with `--json`.
const READS: &[&[&str]] = &[
    &["tb", "--period", "FY2026-P03", "--json"],
    &[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
        "--json",
    ],
    &[
        "gl",
        "detail",
        "--account",
        "6000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--json",
    ],
    &["period", "list", "--json"],
    &["chart", "list", "--json"],
    &["book", "info", "--json"],
    &["verify", "registers", "--period", "FY2026-P03", "--json"],
    &["capabilities", "--json"],
    &["law", "list", "--json"],
    // G1 names triage and doctor at the Polish Bar beside tb and explain.
    &["triage", "--json"],
    &["doctor", "--json"],
];

/// Plan Appendix D `verify-determinism`: every read twice, in separate
/// processes, under SOURCE_DATE_EPOCH, prints byte-identical stdout.
#[test]
fn verify_determinism() {
    let (_dir, book) = posted_book("determinism");
    for args in READS {
        let env = [("SOURCE_DATE_EPOCH", "1767225600")];
        let first = fa_env(Some(&book), args, &env);
        let second = fa_env(Some(&book), args, &env);
        log("determinism", args, &first);
        assert_eq!(
            first.code, 0,
            "{args:?}\n{}\n{}",
            first.stdout, first.stderr
        );
        assert_eq!(
            first.stdout, second.stdout,
            "{args:?} is not byte-deterministic"
        );
    }
}

/// G1's Polish Bar for `fa post`: a dry run writes nothing (its plan seals
/// the description under a fresh nonce, so plan bytes are not repeatable by
/// design; reads are, see verify_determinism); the post prints exactly one
/// `posted` envelope, and its exact retry names the same entry (the idempotency key
/// is the identity), so an agent that retries after a lost reply never
/// double-posts.
#[test]
fn post_meets_the_polish_bar() {
    let (dir, book) = posted_book("post");
    let fee = write(
        &dir,
        "fee.json",
        r#"{"effective_date":"2026-03-18","idempotency_key":"fee","description":"bank fee","legs":[{"side":"debit","account":"6000","amount":"3.00 USD"},{"side":"credit","account":"1000","amount":"3.00 USD"}]}"#,
    );
    let source = write(&dir, "fee.txt", "BANK FEE NOTICE (polish bar fixture)");
    let added = fa(
        Some(&book),
        &[
            "document",
            "add",
            &source,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    let oid = json::parse(added.stdout.lines().last().unwrap_or_default())
        .ok()
        .and_then(|j| {
            j.get("data")
                .and_then(|d| d.get("oid"))
                .and_then(Json::as_str)
                .map(str::to_string)
        })
        .expect("document oid");
    let env = [("SOURCE_DATE_EPOCH", "1767225600")];
    let dry = [
        "post",
        "--intent",
        fee.as_str(),
        "--evidence",
        oid.as_str(),
        "--dry-run",
        "--json",
    ];
    let tb = ["tb", "--period", "FY2026-P03", "--json"];
    let before = fa_env(Some(&book), &tb, &env);
    let first = fa_env(Some(&book), &dry, &env);
    log("post-dry-run", &dry, &first);
    assert_eq!(first.code, 0, "{}\n{}", first.stdout, first.stderr);
    let after = fa_env(Some(&book), &tb, &env);
    assert_eq!(before.stdout, after.stdout, "a dry run wrote to the book");

    let post = [
        "post",
        "--intent",
        fee.as_str(),
        "--evidence",
        oid.as_str(),
        "--json",
    ];
    let posted = fa(Some(&book), &post);
    log("post", &post, &posted);
    assert_eq!(posted.code, 0, "{}\n{}", posted.stdout, posted.stderr);
    assert_eq!(
        events(&posted.stdout)
            .iter()
            .filter(|e| e.as_str() == "posted")
            .count(),
        1,
        "{}",
        posted.stdout
    );
    let vid = |run: &Run| {
        json::parse(run.stdout.lines().last().unwrap_or_default())
            .ok()
            .and_then(|j| {
                j.get("data")
                    .and_then(|d| d.get("vid"))
                    .and_then(Json::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default()
    };
    let retried = fa(Some(&book), &post);
    log("post-retry", &post, &retried);
    assert_eq!(retried.code, 0, "{}\n{}", retried.stdout, retried.stderr);
    assert!(!vid(&posted).is_empty(), "{}", posted.stdout);
    assert_eq!(
        vid(&retried),
        vid(&posted),
        "an exact retry named another entry"
    );
}

/// Plan Appendix D `verify-stdout-stderr-split`: in robot mode stdout holds
/// only envelopes (one JSON object per line, each with `v` and `event`),
/// on success and failure alike; diagnostics never reach stdout.
#[test]
fn verify_stdout_stderr_split() {
    let (dir, book) = posted_book("split");
    let unbalanced = write(
        &dir,
        "unbalanced.json",
        r#"{"effective_date":"2026-03-17","idempotency_key":"bad","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"2.00 USD"}]}"#,
    );
    let cases: Vec<Vec<&str>> = READS
        .iter()
        .map(|a| a.to_vec())
        .chain([
            vec!["post", "--intent", unbalanced.as_str(), "--json"],
            vec!["tb", "--period", "FY2099-P01", "--json"],
            vec!["nosuchverb", "--json"],
        ])
        .collect();
    for args in &cases {
        let run = fa(Some(&book), args);
        log("split", args, &run);
        assert_eq!(split_violation(&run), None, "{args:?}");
    }
    // Planted (fa-nmk4): the check must catch a stray line on either stream.
    // A human-mode trial balance's text on stdout is the shape a stray
    // print would leave there, and an envelope moved onto stderr is the
    // other way round.
    let human = fa(Some(&book), &["tb", "--period", "FY2026-P03"]);
    assert_eq!(human.code, 0, "{}", human.stderr);
    assert!(
        split_violation(&human).is_some_and(|why| why.contains("not JSON")),
        "a human-mode stdout line must be flagged: {}",
        human.stdout
    );
    let robot = fa(Some(&book), READS[0]);
    let swapped = Run {
        code: robot.code,
        stdout: robot.stdout.clone(),
        stderr: robot.stdout,
    };
    assert!(
        split_violation(&swapped).is_some_and(|why| why.contains("stderr")),
        "an envelope on stderr must be flagged"
    );
}

/// The first way a run breaks the stdout/stderr split: stdout empty, a
/// stdout line that is not a JSON envelope, or an envelope on stderr.
fn split_violation(run: &Run) -> Option<String> {
    if run.stdout.is_empty() {
        return Some("printed nothing".into());
    }
    for line in run.stdout.lines() {
        let Ok(envelope) = json::parse(line) else {
            return Some(format!("a stdout line is not JSON: {line}"));
        };
        if envelope.get("v").is_none() || envelope.get("event").is_none() {
            return Some(format!("a stdout line is not an envelope: {line}"));
        }
    }
    run.stderr
        .lines()
        .find(|line| {
            json::parse(line)
                .ok()
                .and_then(|j| j.get("event").cloned())
                .is_some()
        })
        .map(|line| format!("an envelope reached stderr: {line}"))
}

/// Plan Appendix D `verify-non-tty-discipline`: with NO_COLOR, CI=true or
/// TERM=dumb, and stdout not a terminal, human output carries no ANSI
/// styling, and nothing prompts: a command that needs confirmation refuses
/// instead of waiting for input on a closed stdin.
#[test]
fn verify_non_tty_discipline() {
    let (_dir, book) = posted_book("non-tty");
    let envs: [&[(&str, &str)]; 4] = [
        &[],
        &[("NO_COLOR", "1")],
        &[("CI", "true")],
        &[("TERM", "dumb")],
    ];
    let human: &[&[&str]] = &[
        &["tb", "--period", "FY2026-P03"],
        &["explain", "balance", "1000", "--period", "FY2026-P03"],
        &["period", "list"],
        &["nosuchverb"],
        &[],
    ];
    for env in envs {
        for args in human {
            let run = fa_env(Some(&book), args, env);
            log("non-tty", args, &run);
            assert!(
                !run.stdout.contains('\u{1b}') && !run.stderr.contains('\u{1b}'),
                "{args:?} under {env:?} printed ANSI escapes"
            );
        }
    }
    // A dangerous operation without --yes refuses (exit 7); it never prompts.
    let lock = ["period", "lock", "FY2026-P03"];
    let run = fa(Some(&book), &lock);
    log("non-tty", &lock, &run);
    assert_eq!(run.code, 7, "{}\n{}", run.stdout, run.stderr);
}

/// Plan §15.3 intent inference: the spellings agents try first.
#[test]
fn first_try_spellings_matrix() {
    let (dir, book) = posted_book("first-try");
    let canonical = fa(Some(&book), &["tb", "--period", "FY2026-P03", "--json"]);
    assert_eq!(canonical.code, 0, "{}", canonical.stderr);
    let tb_data = |stdout: &str| {
        stdout
            .lines()
            .filter_map(|l| json::parse(l).ok())
            .find(|j| j.get("event").and_then(Json::as_str) == Some("trial_balance"))
            .and_then(|j| j.get("data").cloned())
    };
    let expected = tb_data(&canonical.stdout).expect("trial_balance");
    // Registered synonyms run exactly as the canonical spelling.
    let same: &[&[&str]] = &[
        &["--robot", "tb", "--period", "FY2026-P03"],
        &["tb", "--robot", "--period", "FY2026-P03"],
        &["tb", "--for-period", "FY2026-P03", "--json"],
        &["trial-balance", "--period", "FY2026-P03", "--json"],
    ];
    for args in same {
        let run = fa(Some(&book), args);
        log("first-try", args, &run);
        assert_eq!(run.code, 0, "{args:?}\n{}\n{}", run.stdout, run.stderr);
        assert_eq!(tb_data(&run.stdout).as_ref(), Some(&expected), "{args:?}");
    }
    let run = fa(
        Some(&book),
        &["tb", "--effective-at", "2026-03-31", "--json"],
    );
    log("first-try", &["tb", "--effective-at"], &run);
    assert_eq!(run.code, 0, "{}\n{}", run.stdout, run.stderr);
    assert!(tb_data(&run.stdout).is_some(), "{}", run.stdout);
    // `fa gl` is `fa gl detail`; `fa balance` is `fa explain balance`.
    for (args, event) in [
        (
            &[
                "gl",
                "--account",
                "6000",
                "--from",
                "2026-03-01",
                "--to",
                "2026-03-31",
                "--json",
            ][..],
            "general_ledger",
        ),
        (
            &["balance", "1000", "--period", "FY2026-P03", "--json"][..],
            "balance_explained",
        ),
    ] {
        let run = fa(Some(&book), args);
        log("first-try", args, &run);
        assert_eq!(run.code, 0, "{args:?}\n{}\n{}", run.stdout, run.stderr);
        assert!(events(&run.stdout).iter().any(|e| e == event), "{args:?}");
    }
    // A one-edit flag typo on a read runs corrected, with a warning naming
    // the correction.
    let typo = ["tb", "--period", "FY2026-P03", "--jsno"];
    let run = fa(Some(&book), &typo);
    log("first-try", &typo, &run);
    assert_eq!(run.code, 0, "{}\n{}", run.stdout, run.stderr);
    assert_eq!(tb_data(&run.stdout).as_ref(), Some(&expected));
    assert!(
        run.stdout
            .contains("`--jsno` is not a flag; ran as `--json`"),
        "{}",
        run.stdout
    );
    // The same typo on a writing command never runs: usage, naming the fix.
    let rent = write(
        &dir,
        "more.json",
        r#"{"effective_date":"2026-03-18","idempotency_key":"more","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let write_typo = ["post", "--intnt", rent.as_str(), "--json"];
    let run = fa(Some(&book), &write_typo);
    log("first-try", &write_typo, &run);
    assert_eq!(run.code, 2, "{}\n{}", run.stdout, run.stderr);
    assert!(run.stdout.contains("--intent"), "{}", run.stdout);
    // A misspelled verb is suggested, never run.
    let verb_typo = ["psot", "--intent", rent.as_str(), "--json"];
    let run = fa(Some(&book), &verb_typo);
    log("first-try", &verb_typo, &run);
    assert_eq!(run.code, 2, "{}\n{}", run.stdout, run.stderr);
    assert!(run.stdout.contains("fa post"), "{}", run.stdout);
}

#[test]
fn book_open_reports_the_selected_book_and_refuses_a_missing_one() {
    let (dir, book) = posted_book("book-open");
    let open = ["book", "open", "--json"];
    let opened = fa(Some(&book), &open);
    log("book-open", &open, &opened);
    assert_eq!(opened.code, 0, "{}", opened.stderr);
    let identity = json::parse(opened.stdout.trim()).unwrap();
    assert_eq!(identity.get("event").and_then(Json::as_str), Some("book"));
    let book_id = identity.get("data").unwrap().get("book_id").unwrap();
    assert_eq!(identity.get("book"), Some(book_id));
    let info = fa(Some(&book), &["book", "info", "--json"]);
    assert_eq!(info.code, 0, "{}", info.stderr);
    assert_eq!(opened.stdout, info.stdout);

    let caps = fa(None, &["capabilities", "--json"]);
    assert_eq!(caps.code, 0, "{}", caps.stderr);
    let caps = json::parse(caps.stdout.trim()).unwrap();
    let aliases = caps
        .get("data")
        .unwrap()
        .get("aliases")
        .unwrap()
        .as_arr()
        .unwrap();
    assert!(
        aliases.iter().any(
            |alias| alias.get("name").and_then(Json::as_str) == Some("book open")
                && alias.get("expands").and_then(Json::as_str) == Some("book info")
        )
    );

    let missing = dir.join("missing-book");
    let refused = fa(Some(&missing), &open);
    log("missing-book-open", &open, &refused);
    assert_eq!(refused.code, 4, "{}", refused.stdout);
    assert_eq!(events(&refused.stdout), ["error"]);
    assert!(!missing.exists());
}

/// The value `key` of the last event of `run`.
fn field(run: &Run, key: &str) -> Option<String> {
    json::parse(run.stdout.lines().last()?)
        .ok()?
        .get("data")?
        .get(key)?
        .as_str()
        .map(str::to_string)
}

/// fa-r8zg.48: the first words people and agents type are answered with the
/// command that does it, not with the nearest spelling (`fa init` used to
/// suggest `fa unit`). Every `[[first_guess]]` row of `verbs.toml` is checked
/// twice: each of its phrases is refused as usage with exactly its command,
/// and that command, its placeholders filled in, does the job on a book.
#[test]
fn obvious_first_commands_are_answered_with_the_command_that_does_it() {
    let (dir, book) = posted_book("first-guess");
    let reg = fa_cli::verbs::registry().expect("verbs.toml");
    let unregistered = book.with_file_name("never-created");
    for guess in &reg.first_guesses {
        for phrase in guess.words.iter().filter(|w| *w != "version") {
            let mut args: Vec<&str> = phrase.split(' ').collect();
            args.push("--json");
            // A directory that is no book: the answer needs none, and nothing
            // is created there.
            let run = fa(Some(&unregistered), &args);
            log("first-guess", &args, &run);
            assert_eq!(run.code, 2, "{phrase}\n{}\n{}", run.stdout, run.stderr);
            assert_eq!(events(&run.stdout), ["error"], "{phrase}");
            assert_eq!(field(&run, "fix"), Some(guess.command.clone()), "{phrase}");
            assert!(!unregistered.exists(), "`fa {phrase}` created a book");
        }
    }
    // The bead's own cases, by name: a row that lost its word would otherwise
    // shorten the loop above in silence.
    for (phrase, expected) in [
        ("init", "fa book create"),
        ("status", "fa triage"),
        ("accounts", "fa chart list"),
        ("list accounts", "fa chart list"),
        ("ledger", "fa gl detail"),
        ("balance-sheet", "fa statement balance-sheet"),
        ("income-statement", "fa statement income-statement"),
        // `fa ap aging` used to get "did you mean `fa cap`?".
        ("ap aging", "fa gl aging ap"),
        ("ar aging", "fa gl aging ar"),
        ("documents", "fa document list"),
        ("show 1f", "fa entry show"),
        ("opening balances", "fa robot-docs bookkeeping move"),
        ("migrate quickbooks", "fa robot-docs bookkeeping move"),
        ("year-end", "fa robot-docs bookkeeping year"),
        ("retained earnings", "fa robot-docs bookkeeping year"),
    ] {
        let named = reg.first_guess(&phrase.split(' ').collect::<Vec<_>>());
        assert!(
            named.is_some_and(|c| c.starts_with(expected)),
            "{phrase}: {named:?}"
        );
    }
    // `fa version` answers itself, exactly as `fa --version`, with and
    // without a book; `fa help <word>` gives the same command.
    for book in [None, Some(book.as_path())] {
        for json in [&["--json"][..], &[]] {
            let word = fa(book, &[&["version"][..], json].concat());
            let switch = fa(book, &[&["--version"][..], json].concat());
            assert_eq!(word.code, 0, "{}\n{}", word.stdout, word.stderr);
            assert_eq!(word.stdout, switch.stdout);
        }
    }
    let extra = fa(None, &["version", "extra", "--json"]);
    assert_eq!(extra.code, 2, "{}", extra.stdout);
    let help = fa(None, &["help", "status", "--json"]);
    assert_eq!(help.code, 2, "{}", help.stdout);
    assert_eq!(field(&help, "fix").as_deref(), Some("fa triage"));
    // A misspelling with no meaning of its own still gets the nearest verb.
    let near = fa(None, &["triag", "--json"]);
    assert_eq!(near.code, 2, "{}", near.stdout);
    assert_eq!(
        field(&near, "fix").as_deref(),
        Some("did you mean `fa triage`?")
    );

    let entry = |key: &str, amount: &str| {
        write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-17","idempotency_key":"{key}","description":"{key} rent","legs":[{{"side":"debit","account":"6000","amount":"{amount}"}},{{"side":"credit","account":"1000","amount":"{amount}"}}]}}"#
            ),
        )
    };
    let source = write(&dir, "guess.txt", "INVOICE (first guess fixture)");
    let added = fa(
        Some(&book),
        &[
            "document",
            "add",
            &source,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    let oid = field(&added, "oid").expect("document oid");
    let posted = |key: &str| {
        let run = fa(
            Some(&book),
            &[
                "post",
                "--intent",
                &entry(key, "4.00 USD"),
                "--evidence",
                &oid,
                "--json",
            ],
        );
        assert_eq!(run.code, 0, "{key}\n{}\n{}", run.stdout, run.stderr);
        field(&run, "vid").expect("entry vid")
    };
    let (wrong, corrected) = (posted("wrong"), posted("corrected"));
    let receipt = write(&dir, "receipt.txt", "RECEIPT (first guess fixture)");
    let created = dir.join("created").display().to_string();
    let supplies = write(
        &dir,
        "supplies.json",
        r#"{"code":"6100","name":"Office supplies","type":"Expense","unit":"USD"}"#,
    );
    let (fresh, right) = (entry("fresh", "5.00 USD"), entry("right", "3.50 USD"));
    // `fa gl aging ar|ap` find their account by its role.
    for account in [
        r#"{"code":"1200","name":"Debtors","type":"Asset","unit":"USD","roles":["receivable"]}"#,
        r#"{"code":"2000","name":"Creditors","type":"Liability","unit":"USD","roles":["payable"]}"#,
    ] {
        let spec = write(&dir, "role.json", account);
        let run = fa(
            Some(&book),
            &["chart", "open", &spec, "--opened", "2026-01-01", "--json"],
        );
        assert_eq!(run.code, 0, "{}\n{}", run.stdout, run.stderr);
    }
    let word = |text: &str| -> String {
        // Placeholders by the command that uses them; anything else in angle
        // brackets has no value here and fails the row below.
        match text {
            "<dir>" => created.clone(),
            "\"My" => "My Co".into(),
            "<account.json>" => supplies.clone(),
            "<entry.json>" => fresh.clone(),
            "<corrected.json>" => right.clone(),
            "<document>" => oid.clone(),
            "<file>" => receipt.clone(),
            "<words>" => "rent".into(),
            "<period>" => "FY2026-P03".into(),
            other => other.into(),
        }
    };
    for guess in &reg.first_guesses {
        let command = guess.command.as_str();
        let mut args: Vec<String> = Vec::new();
        for text in command.split(' ').skip(1).filter(|t| *t != "Co\"") {
            let after = args.last().map_or("", String::as_str);
            let value = match (text, after) {
                ("<code>", "--account") => "6000".into(),
                ("<code>", "--period") => "FY2026-P03".into(),
                ("<code>", "--reason") if command.starts_with("fa reverse") => "Duplicate".into(),
                ("<code>", "--reason") => "WrongAmount".into(),
                ("<entry>", "reverse" | "show") => wrong.clone(),
                ("<entry>", "replace") => corrected.clone(),
                ("<YYYY-MM-DD>", "--to") => "2026-03-31".into(),
                ("<YYYY-MM-DD>", _) => "2026-03-01".into(),
                _ => word(text),
            };
            args.push(value);
        }
        assert!(
            !args.iter().any(|a| a.starts_with('<')),
            "{command}: give the new placeholder a value here: {args:?}"
        );
        if !args.iter().any(|a| a == "--json") {
            args.push("--json".into());
        }
        // Registers change as entries are added above; `verify book` checks
        // the stored cells, so bring them up to date first.
        if command.starts_with("fa verify") {
            let run = fa(
                Some(&book),
                &["registers", "advance", "--period", "FY2026-P03", "--json"],
            );
            assert_eq!(run.code, 0, "{}\n{}", run.stdout, run.stderr);
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let own_book = args.contains(&"--book");
        let run = fa((!own_book).then_some(book.as_path()), &args);
        log("first-guess-command", &args, &run);
        assert_eq!(run.code, 0, "{command}\n{}\n{}", run.stdout, run.stderr);
    }
}

/// A period, day or account typed without its flag (`fa tb FY2026-P03`) is
/// refused with the caller's own command, the flag in its place, and that
/// command runs. Planted: a word that is none of these, a flag that is given
/// already and two words at once get the usage line, never a guess.
#[test]
fn a_word_without_its_flag_is_answered_with_the_whole_command() {
    let (_dir, book) = posted_book("stray-word");
    let answer = |typed: &str| {
        let args: Vec<&str> = typed.split(' ').chain(["--json"]).collect();
        let run = fa(Some(&book), &args);
        log("stray-word", &args, &run);
        assert_eq!(run.code, 2, "{typed}\n{}\n{}", run.stdout, run.stderr);
        assert_eq!(events(&run.stdout), ["error"], "{typed}");
        field(&run, "fix").expect("a fix")
    };
    for (typed, fix) in [
        ("tb FY2026-P03", "fa tb --period FY2026-P03"),
        (
            "tb --activity FY2026-P03",
            "fa tb --period FY2026-P03 --activity",
        ),
        ("tb 2026", "fa tb --fiscal-year 2026"),
        ("tb 2026-03-31", "fa tb --as-of 2026-03-31"),
        (
            "gl detail 6000 --period FY2026-P03",
            "fa gl detail --account 6000 --period FY2026-P03",
        ),
        (
            "gl detail 6000",
            "fa gl detail --account 6000 --period <code>",
        ),
        (
            "gl-detail FY2026-P03 --account 6000",
            "fa gl-detail --period FY2026-P03 --account 6000",
        ),
        ("gl 6000", "fa gl detail --account 6000 --period <code>"),
        (
            "gl roll-forward 6000 --period FY2026-P03",
            "fa gl roll-forward --account 6000 --period FY2026-P03",
        ),
        ("aging 1000", "fa aging --account 1000 --as-of <YYYY-MM-DD>"),
        (
            "aging 2026-03-31 --account 1000",
            "fa aging --as-of 2026-03-31 --account 1000",
        ),
        ("open-items 1000", "fa open-items --account 1000"),
        (
            "statement balance-sheet FY2026-P03",
            "fa statement balance-sheet --for FY2026-P03",
        ),
        ("explain 6000", "fa explain balance 6000 --period <code>"),
    ] {
        assert_eq!(answer(typed), fix, "{typed}");
        let args: Vec<&str> = fix
            .split(' ')
            .skip(1)
            .map(|word| match word {
                "<code>" => "FY2026-P03",
                "<YYYY-MM-DD>" => "2026-03-31",
                word => word,
            })
            .chain(["--json"])
            .collect();
        let run = fa(Some(&book), &args);
        log("stray-word-fix", &args, &run);
        assert_eq!(run.code, 0, "{fix}\n{}\n{}", run.stdout, run.stderr);
    }
    assert_eq!(
        answer("explain 00000000000000000000000000000001"),
        "fa explain entry 00000000000000000000000000000001"
    );
    for typed in ["tb cash", "tb FY2026-P03 --period FY2026-P02"] {
        assert_eq!(answer(typed), "fa tb --help", "{typed}");
    }
    let two = answer("gl detail 1000 6000");
    assert!(two.starts_with("fa gl detail --account <code> ("), "{two}");
    // `aging ar` finds its account by role and refuses --account.
    let role = answer("aging ar 1200 --as-of 2026-03-31");
    assert!(!role.contains("1200"), "{role}");

    // `--month` is `--period`.
    let month = fa(Some(&book), &["tb", "--month", "FY2026-P03", "--json"]);
    let period = fa(Some(&book), &["tb", "--period", "FY2026-P03", "--json"]);
    assert_eq!(month.code, 0, "{}\n{}", month.stdout, month.stderr);
    assert_eq!(month.stdout, period.stdout);
}

/// Plan §15.3 spells some verbs shorter than the registry names them (`fa
/// cap`, `fa doc`, `fa revalue`) or verb-first (`fa book verify`, `fa chart
/// open-account`, `fa export csv`, `fa sample random`); each is a
/// registered alias that runs exactly as its verb. Planted: a two-word
/// spelling that is not registered is refused, never guessed.
#[test]
fn plan_spellings_run_as_their_registered_verbs() {
    let (dir, book) = posted_book("plan-spellings");
    // Reads: the same bytes as the registered spelling.
    for (plan, registered) in [
        (
            &["cap", "list", "--json"][..],
            &["capability", "list", "--json"][..],
        ),
        (
            &["doc", "list", "--json"][..],
            &["document", "list", "--json"][..],
        ),
        (
            &["export", "csv", "--period", "FY2026-P03", "--json"][..],
            &["export", "csv-gl", "--period", "FY2026-P03", "--json"][..],
        ),
        (
            &[
                "sample",
                "random",
                "--account",
                "6000",
                "--seed",
                "7",
                "--size",
                "1",
                "--json",
            ][..],
            &[
                "sample",
                "uniform",
                "--account",
                "6000",
                "--seed",
                "7",
                "--size",
                "1",
                "--json",
            ][..],
        ),
    ] {
        let a = fa(Some(&book), plan);
        log("plan-spellings", plan, &a);
        let b = fa(Some(&book), registered);
        assert_eq!(a.code, 0, "{plan:?}\n{}\n{}", a.stdout, a.stderr);
        assert_eq!(b.code, 0, "{registered:?}\n{}\n{}", b.stdout, b.stderr);
        assert_eq!(a.stdout, b.stdout, "{plan:?} vs {registered:?}");
    }
    // A verification and a refusal: the same exit and the same events. The
    // registers target needs March's cells advanced first.
    let advanced = fa(
        Some(&book),
        &["registers", "advance", "--period", "FY2026-P03", "--json"],
    );
    assert_eq!(advanced.code, 0, "{}\n{}", advanced.stdout, advanced.stderr);
    for (plan, registered) in [
        (
            &["book", "verify", "--json"][..],
            &["verify", "book", "--json"][..],
        ),
        (&["revalue", "--json"][..], &["fx", "revalue", "--json"][..]),
    ] {
        let a = fa(Some(&book), plan);
        log("plan-spellings", plan, &a);
        let b = fa(Some(&book), registered);
        assert_eq!(a.code, b.code, "{plan:?}\n{}\n{}", a.stdout, b.stdout);
        assert_eq!(events(&a.stdout), events(&b.stdout), "{plan:?}");
    }
    let verified = fa(Some(&book), &["book", "verify", "--json"]);
    assert_eq!(verified.code, 0, "{}\n{}", verified.stdout, verified.stderr);
    assert!(
        events(&verified.stdout)
            .iter()
            .any(|e| e == "book_verification"),
        "{}",
        verified.stdout
    );
    // Writes run as the registered verb, with its events.
    let supplies = write(
        &dir,
        "supplies.json",
        r#"{"code":"6100","name":"Office supplies","type":"Expense","unit":"USD"}"#,
    );
    for (args, event) in [
        (
            &["book", "checkpoint", "--grant", "witness", "--json"][..],
            "checkpoint_created",
        ),
        (
            &[
                "chart",
                "open-account",
                supplies.as_str(),
                "--opened",
                "2026-03-01",
                "--json",
            ][..],
            "account_lifecycle",
        ),
        (
            &[
                "chart",
                "close-account",
                "6100",
                "--on",
                "2026-03-20",
                "--json",
            ][..],
            "account_lifecycle",
        ),
    ] {
        let run = fa(Some(&book), args);
        log("plan-spellings", args, &run);
        assert_eq!(run.code, 0, "{args:?}\n{}\n{}", run.stdout, run.stderr);
        assert!(
            events(&run.stdout).iter().any(|e| e == event),
            "{args:?}\n{}",
            run.stdout
        );
    }
    let listed = fa(Some(&book), &["checkpoint", "list", "--json"]);
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    assert!(
        listed.stdout.contains("\"checkpoints\""),
        "{}",
        listed.stdout
    );
    // An unregistered two-word spelling is a usage error naming the verb's
    // subcommands; it never runs.
    let wrong = ["book", "verify-all", "--json"];
    let run = fa(Some(&book), &wrong);
    log("plan-spellings", &wrong, &run);
    assert_eq!(run.code, 2, "{}\n{}", run.stdout, run.stderr);
    assert!(run.stdout.contains("create"), "{}", run.stdout);
}

/// Plan Appendix D: every non-zero exit emits exactly one `error` event
/// carrying `refusal_id`, `exit` and `class`, and its `exit` is the
/// process's exit code; `1` is never an exit code.
#[test]
fn exactly_one_error_event_per_nonzero_exit() {
    let (dir, book) = posted_book("errors");
    let unbalanced = write(
        &dir,
        "unbalanced.json",
        r#"{"effective_date":"2026-03-17","idempotency_key":"bad","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"2.00 USD"}]}"#,
    );
    let missing = dir.join("absent");
    let cases: Vec<(Option<&Path>, Vec<&str>)> = vec![
        (Some(&book), vec!["nosuchverb", "--json"]),
        (Some(&book), vec!["tb", "--json"]),
        (
            Some(&book),
            vec!["post", "--intent", unbalanced.as_str(), "--json"],
        ),
        (Some(&book), vec!["tb", "--period", "FY2099-P01", "--json"]),
        (Some(&book), vec!["period", "lock", "FY2026-P03", "--json"]),
        (
            Some(missing.as_path()),
            vec!["tb", "--period", "FY2026-P03", "--json"],
        ),
    ];
    let mut exits = std::collections::BTreeSet::new();
    for (where_, args) in &cases {
        let run = fa(*where_, args);
        log("errors", args, &run);
        assert_ne!(run.code, 0, "{args:?} succeeded:\n{}", run.stdout);
        assert_ne!(run.code, 1, "{args:?} exited 1");
        let errors: Vec<Json> = run
            .stdout
            .lines()
            .filter_map(|l| json::parse(l).ok())
            .filter(|j| j.get("event").and_then(Json::as_str) == Some("error"))
            .collect();
        assert_eq!(errors.len(), 1, "{args:?}:\n{}", run.stdout);
        let data = errors[0].get("data").cloned().unwrap_or(Json::Null);
        for key in ["refusal_id", "exit", "class"] {
            assert!(
                data.get(key).is_some(),
                "{args:?}: no {key}: {}",
                run.stdout
            );
        }
        let exit = match data.get("exit") {
            Some(Json::Int(n)) => Some(*n),
            _ => None,
        };
        assert_eq!(exit, Some(i128::from(run.code)), "{args:?}: {}", run.stdout);
        exits.insert(run.code);
    }
    assert!(
        exits.len() >= 3,
        "the cases reach several exit classes: {exits:?}"
    );
}

/// Plan §15.3: bare `fa` prints triage and exits 0; it never opens a TUI.
#[test]
fn bare_fa_prints_triage_and_exits_zero() {
    for args in [&[][..], &["--json"][..]] {
        let run = fa(None, args);
        log("bare", args, &run);
        assert_eq!(run.code, 0, "{}\n{}", run.stdout, run.stderr);
        assert!(!run.stdout.is_empty());
        assert!(!run.stdout.contains('\u{1b}'));
    }
    let run = fa(None, &["--json"]);
    assert_eq!(events(&run.stdout), ["triage"], "{}", run.stdout);
}

/// fa-waow: every `fa …` and `fad …` leaf of plan §15.3's verb taxonomy runs
/// as a registered verb, subcommand or alias, or is listed in `PENDING` with
/// the bead that owns it. A listed leaf that now resolves must leave the
/// list, so the list is exactly the plan surface still missing.
#[test]
fn every_plan_leaf_present_or_registered() {
    const PENDING: &[(&str, &str)] = &[
        (
            "fa bundle show",
            "fa-waow: the standalone fa-verify reads a .fab (fa-cli is surface, and workspace_topology.toml admits no normal edge into fa-verify's verification layer)",
        ),
        (
            "fa finding dismiss",
            "fa-waow: today fa finding review --action dismiss; fa.findings is at its 7-tool cluster cap and MCP parity admits only host-only exclusions, so a CLI-only subcommand cannot land",
        ),
        ("fa gen book", "fa-ykbp"),
        (
            "fa verify bundle",
            "fa-waow: the standalone fa-verify verifies a bundle (fa-cli is surface, and workspace_topology.toml admits no normal edge into fa-verify's verification layer)",
        ),
    ];
    let plan = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md"
    ))
    .expect("the plan");
    let start = plan.find("**Verb taxonomy (1.0).**").expect("the taxonomy");
    let end = start + plan[start..].find("**Robot mode.**").expect("its end");
    let reg = fa_cli::verbs::registry().expect("verbs.toml");
    let registered = |argv: &[&str]| {
        let expanded = reg.expand_alias(argv);
        let Some((name, tail)) = expanded.split_first() else {
            return false;
        };
        reg.verb(name).is_some_and(|verb| match tail {
            [] => true,
            [sub] => verb.subcommands.is_empty() || verb.subcommands.contains(sub),
            [sub, child] => verb.has_nested_subcommand(sub, child),
            _ => false,
        })
    };
    for unknown in [["import", "unknown-format"], ["hold", "unknown-action"]] {
        assert!(!registered(&unknown), "unsupported alias tail: {unknown:?}");
    }
    let mut unresolved = std::collections::BTreeSet::new();
    let mut leaves = 0;
    for span in plan[start..end].split('`').skip(1).step_by(2) {
        let words: Vec<&str> = span.split_whitespace().collect();
        let [binary @ ("fa" | "fad"), first, rest @ ..] = words.as_slice() else {
            continue;
        };
        let second = rest
            .first()
            .filter(|w| !w.starts_with(['-', '<', '"', '…']));
        for verb in first.split('|') {
            let subs: Vec<Option<&str>> = match second {
                Some(s) => s.split('|').map(Some).collect(),
                None => vec![None],
            };
            for sub in subs {
                leaves += 1;
                let leaf = [Some(*binary), Some(verb), sub]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ");
                let resolved = if *binary == "fad" {
                    reg.daemon.verbs.iter().any(|v| v == verb)
                } else {
                    let mut argv = vec![verb];
                    argv.extend(sub);
                    registered(&argv)
                };
                if !resolved {
                    unresolved.insert(leaf);
                }
            }
        }
    }
    assert!(leaves >= 140, "{leaves}: the taxonomy's leaves parsed");
    let pending: std::collections::BTreeSet<String> = PENDING
        .iter()
        .map(|(leaf, _)| (*leaf).to_string())
        .collect();
    assert_eq!(
        unresolved, pending,
        "a plan leaf the binary lacks is listed with its bead, and a listed leaf that now resolves leaves the list"
    );
}
