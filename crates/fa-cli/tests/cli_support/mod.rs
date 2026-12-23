#![allow(dead_code, unused_imports)]

mod signing_key;

pub use signing_key::signing_key;

pub use std::collections::BTreeSet;
pub use std::path::{Path, PathBuf};
pub use std::process::Command;
pub use std::sync::atomic::{AtomicU64, Ordering};

pub use fa_cli::json::{self, Json};
pub use fa_cli::verbs::registry;

/// The one event a non-zero exit emits (plan Appendix D).
pub const ERROR_EVENTS: &[&str] = &["error"];

/// An exit code's class: its name in exit_codes.toml.
pub fn exit_class(code: i32) -> String {
    let exits = fa_registry::ExitCodes::embedded().expect("exit_codes.toml");
    let row = exits.rows.iter().find(|row| i32::from(row.code) == code);
    assert!(row.is_some(), "exit {code} is not in exit_codes.toml");
    row.map(|row| row.name.clone()).unwrap_or_default()
}

/// The robot-mode contract over one call's stdout; returns its event names.
pub fn check_robot_output(args: &[&str], code: i32, stdout: &str) -> Vec<String> {
    let reg = registry().expect("verbs.toml");
    let mut events = Vec::new();
    for line in stdout.lines() {
        let checked = reg.check_line(line);
        assert!(
            checked.is_ok(),
            "args={args:?}\n{}",
            checked.clone().err().unwrap_or_default()
        );
        events.push(checked.unwrap_or_default().to_string());
    }
    assert!(
        !events.is_empty(),
        "robot mode is never silent: args={args:?}"
    );
    let errors: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| ERROR_EVENTS.contains(&e.as_str()))
        .map(|(i, _)| i)
        .collect();
    if code == 0 {
        assert!(
            errors.is_empty(),
            "exit 0 with an error event: args={args:?}\n{stdout}"
        );
    } else {
        assert_eq!(
            errors,
            vec![events.len() - 1],
            "a failure emits exactly one error event, last: args={args:?}\n{stdout}"
        );
        // The error event's own fields, parsed: canonical key order puts a
        // `detail` (which may carry a nested refusal's `exit`) before them.
        let last = json::parse(stdout.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
        let data = last.get("data");
        assert_eq!(
            data.and_then(|data| data.get("exit")),
            Some(&Json::Int(i128::from(code))),
            "the error event names the exit code: args={args:?}\n{stdout}"
        );
        assert_eq!(
            data.and_then(|data| data.get("class"))
                .and_then(Json::as_str),
            Some(exit_class(code).as_str()),
            "the error event names the exit's class: args={args:?}\n{stdout}"
        );
    }
    events
}

pub fn fa(dir: Option<&Path>, args: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fa"));
    if let Some(d) = dir {
        cmd.arg("--book").arg(d);
    }
    cmd.args(args);
    cmd.env_remove("FA_BOOK");
    let out = cmd.output().expect("run fa");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if args.contains(&"--json") {
        check_robot_output(args, code, &stdout);
    }
    (
        code,
        stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

pub fn tmp(name: &str) -> std::io::Result<PathBuf> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("fa-cli-{}-{name}-{n}", std::process::id()));
        match std::fs::create_dir(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("create retained CLI fixture {}: {e}", d.display()),
                ));
            }
        }
    }
}

pub fn write(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p.display().to_string()
}

/// Record one source document in `book` and return its oid: the evidence an
/// Original, Pending, or Adjusting entry cites (`--evidence <oid>`).
pub fn source_doc(dir: &Path, book: &Path) -> String {
    let f = write(dir, "source.txt", "INVOICE (cli fixture source document)");
    let (code, out, err) = fa(
        Some(book),
        &[
            "document",
            "add",
            &f,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let oid = field(&out, "oid").unwrap_or_default().to_string();
    assert_eq!(oid.len(), 64, "{out}");
    oid
}

pub fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":");
    let i = line.find(&pat)? + pat.len();
    let rest = &line[i..];
    if let Some(r) = rest.strip_prefix('"') {
        r.split('"').next()
    } else {
        rest.split([',', '}']).next()
    }
}

pub fn report(book: &Path, args: &[&str]) -> String {
    let (code, out, err) = fa(Some(book), args);
    assert_eq!(code, 0, "args={args:?}\nstdout={out}\nstderr={err}");
    assert!(err.is_empty(), "args={args:?}\nstderr={err}");
    assert_eq!(field(&out, "event"), Some("trial_balance"), "{out}");
    out
}

/// A trial balance line without its `served` disclosure (fa-715): how a
/// head read was answered is not part of the fold it answers, and a
/// historical read of the same coordinate always folds the journal.
pub fn without_served(out: &str) -> Json {
    let mut line = json::parse(out.trim()).expect("one robot line");
    if let Json::Obj(fields) = &mut line
        && let Some((_, Json::Obj(data))) = fields.iter_mut().find(|(key, _)| key == "data")
    {
        data.retain(|(key, _)| key != "served");
    }
    line
}

pub fn assert_cash_credits(out: &str, expected: &str) {
    let cash = out
        .split('{')
        .find(|row| field(row, "code") == Some("1000"))
        .expect("cash row in trial balance");
    assert_eq!(field(cash, "debits"), Some("0.00 USD"), "{out}");
    assert_eq!(field(cash, "credits"), Some(expected), "{out}");
    assert_eq!(field(cash, "debits_pending"), Some("0.00 USD"), "{out}");
    assert_eq!(field(cash, "credits_pending"), Some("0.00 USD"), "{out}");
    assert_eq!(
        field(cash, "net"),
        Some(format!("-{expected}").as_str()),
        "{out}"
    );
    assert_eq!(field(out, "balanced"), Some("true"), "{out}");
}

pub fn hex_of(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The last stdout line's event fields (its `data`; robot mode prints one
/// result line here).
pub fn doc(out: &str) -> Json {
    let parsed = json::parse(out.lines().last().unwrap_or_default());
    assert!(parsed.is_ok(), "not JSON: {out}");
    let line = parsed.unwrap_or(Json::Null);
    let data = line.get("data").cloned();
    assert!(data.is_some(), "no data: {out}");
    data.unwrap_or(Json::Null)
}

pub fn arr<'a>(j: &'a Json, key: &str) -> &'a [Json] {
    j.get(key).and_then(Json::as_arr).unwrap_or_default()
}

pub fn text<'a>(j: &'a Json, key: &str) -> &'a str {
    j.get(key).and_then(Json::as_str).unwrap_or_default()
}

pub fn int(j: &Json, key: &str) -> Option<i128> {
    match j.get(key) {
        Some(Json::Int(n)) => Some(*n),
        _ => None,
    }
}

pub fn names(items: &[Json]) -> Vec<&str> {
    items.iter().map(|i| text(i, "name")).collect()
}

/// The whole last stdout line, parsed (envelope and data).
pub fn robot_line(out: &str) -> Json {
    let parsed = json::parse(out.lines().last().unwrap_or_default());
    assert!(parsed.is_ok(), "not JSON: {out}");
    parsed.unwrap_or(Json::Null)
}

/// Run the first `next_actions` command of the robot line in `out` against
/// `book`, with its `<code>` placeholder bound to `period`: a suggested next
/// step must run as written once its placeholders are filled (the Polish
/// Bar's first-try rule; CobaltGull 3990).
pub fn follow_next_action(book: &Path, out: &str, period: &str) -> (i32, String, String) {
    let line = robot_line(out);
    let first = arr(&line, "next_actions").first().cloned();
    assert!(first.is_some(), "no next action: {out}");
    let command = text(&first.unwrap_or(Json::Null), "command").replace("<code>", period);
    assert!(!command.contains('<'), "an unfilled placeholder: {command}");
    let args: Vec<&str> = command.split_whitespace().collect();
    assert_eq!(args.first(), Some(&"fa"), "{command}");
    fa(Some(book), &args[1..])
}

/// `fa` with extra environment variables (robot output checked as `fa`).
pub fn fa_env(dir: Option<&Path>, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fa"));
    if let Some(d) = dir {
        cmd.arg("--book").arg(d);
    }
    cmd.args(args);
    cmd.env_remove("FA_BOOK");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run fa");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if args.contains(&"--json") {
        check_robot_output(args, code, &stdout);
    }
    (
        code,
        stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A book with a chart (Cash, Rent), FY2026 created and March open, plus one
/// source document; returns the book, the document's oid, and the fixture
/// directory.
pub fn envelope_book(name: &str) -> std::io::Result<(PathBuf, String, PathBuf)> {
    let dir = tmp(name)?;
    let book = dir.join("book");
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
    };
    ok(&["book", "create", "--name", "Envelope Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);
    Ok((book, ev, dir))
}

/// The `fa doctor` checks in one report: (name, status).
pub fn doctor_checks(out: &str) -> Vec<(String, String)> {
    let line = out
        .lines()
        .find(|l| l.contains(r#""event":"doctor""#))
        .unwrap_or_default();
    let parsed = json::parse(line).unwrap_or(Json::Null);
    let data = parsed.get("data").cloned().unwrap_or(Json::Null);
    arr(&data, "checks")
        .iter()
        .map(|c| (text(c, "name").to_string(), text(c, "status").to_string()))
        .collect()
}

/// The string field `key` of the last line's data.
pub fn text_of(out: &str, key: &str) -> String {
    text(&doc(out), key).to_string()
}
