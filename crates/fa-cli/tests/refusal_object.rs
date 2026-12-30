//! The plan Appendix D refusal object on the real `fa` binary (bead
//! fa-6his): a catalog refusal's `error` event carries `refusal` with the
//! instance id, `where`, `why`, a structured `fix` and the docs command, and
//! every `fa …` command the refusal catalog's fixes name parses against
//! `verbs.toml`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use fa_cli::json::{self, Json};
use fa_cli::verbs::registry;

#[path = "cli_support/refusal_cases.rs"]
mod refusal_cases;

fn tmp(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "fa-refusal-object-{}-{name}-{n}",
            std::process::id()
        ));
        match std::fs::create_dir(&d) {
            Ok(()) => return d,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("create {}: {e}", d.display()),
        }
    }
}

/// Run `fa --book <book> <args>`; robot lines are checked against the
/// registry's schema.
fn fa(book: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .env_remove("FA_BOOK")
        .output()
        .expect("run fa");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if args.contains(&"--json") {
        let reg = registry().expect("verbs.toml");
        for line in stdout.lines() {
            if let Err(e) = reg.check_line(line) {
                panic!("args={args:?}: {e}");
            }
        }
    }
    (out.status.code().unwrap_or(-1), stdout)
}

fn write(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, text).expect("write fixture");
    p.display().to_string()
}

/// A book with a summary `100` over three cash-like leaves, a EUR cash
/// leaf, a USD expense and an any-currency expense, FY2026 created, March
/// open, and one source document to cite.
fn book(name: &str) -> (PathBuf, PathBuf, String) {
    let dir = tmp(name);
    let book = dir.join("book");
    assert_eq!(fa(&book, &["book", "create", "--name", "Refusal Co"]).0, 0);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"100","name":"Cash and equivalents","type":"Asset","leaf":false,"unit":"USD"},
            {"code":"1100","name":"Money market fund","type":"Asset","leaf":true,"unit":"USD","parent":"100"},
            {"code":"1010","name":"Petty cash","type":"Asset","leaf":true,"unit":"USD","parent":"100"},
            {"code":"1000","name":"Operating cash","type":"Asset","leaf":true,"unit":"USD","parent":"100"},
            {"code":"1300","name":"Euro cash","type":"Asset","leaf":true,"unit":"EUR"},
            {"code":"6000","name":"Rent","type":"Expense","unit":"USD"},
            {"code":"6050","name":"Rent abroad","type":"Expense","unit":"any-currency"}]}"#,
    );
    assert_eq!(fa(&book, &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(&book, &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(&book, &["period", "open", "FY2026-P03"]).0, 0);
    let source = write(&dir, "source.txt", "INVOICE (refusal object fixture)");
    let (code, out) = fa(
        &book,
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
    assert_eq!(code, 0, "{out}");
    let doc = json::parse(out.lines().last().expect("a line")).expect("robot JSON");
    let oid = doc
        .get("data")
        .and_then(|d| d.get("oid"))
        .and_then(Json::as_str)
        .expect("document oid")
        .to_string();
    (dir, book, oid)
}

/// Post `legs` on `date` and return the exit and the `error` event's data.
fn refused_post(
    dir: &Path,
    book: &Path,
    ev: &str,
    key: &str,
    date: &str,
    legs: &str,
) -> (i32, Json) {
    let intent = write(
        dir,
        &format!("{key}.json"),
        &format!(
            r#"{{"effective_date":"{date}","description":"{key}","idempotency_key":"{key}","legs":{legs}}}"#
        ),
    );
    let (code, out) = fa(
        book,
        &["post", "--intent", &intent, "--evidence", ev, "--json"],
    );
    let line = out
        .lines()
        .map(|l| json::parse(l).expect("robot JSON"))
        .find(|l| l.get("event").and_then(Json::as_str) == Some("error"))
        .unwrap_or_else(|| panic!("no error event: {out}"));
    println!("{key}: {}", line.render());
    (code, line.get("data").cloned().expect("data"))
}

fn text<'a>(v: &'a Json, path: &[&str]) -> &'a str {
    let mut at = v;
    for k in path {
        at = at
            .get(k)
            .unwrap_or_else(|| panic!("missing {path:?} in {}", v.render()));
    }
    at.as_str()
        .unwrap_or_else(|| panic!("{path:?} is not a string in {}", v.render()))
}

fn strings(v: &Json, path: &[&str]) -> Vec<String> {
    let mut at = v;
    for k in path {
        at = at
            .get(k)
            .unwrap_or_else(|| panic!("missing {path:?} in {}", v.render()));
    }
    at.as_arr()
        .unwrap_or_else(|| panic!("{path:?} is not an array in {}", v.render()))
        .iter()
        .map(|s| s.as_str().expect("string").to_string())
        .collect()
}

/// The instance id is the code, `:`, and 16 lowercase hex digits.
fn assert_instance(refusal: &Json, code: &str) -> String {
    let id = text(refusal, &["id"]);
    let hex = id
        .strip_prefix(&format!("{code}:"))
        .unwrap_or_else(|| panic!("{id} does not carry {code}"));
    assert_eq!(hex.len(), 16, "{id}");
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "{id}"
    );
    assert_eq!(text(refusal, &["code"]), code);
    assert_eq!(
        text(refusal, &["docs"]),
        format!("fa explain refusal {code}")
    );
    id.to_string()
}

#[test]
fn unbalanced_has_structured_where_why_fix() {
    let (dir, book, ev) = book("unbalanced");
    let (code, data) = refused_post(
        &dir,
        &book,
        &ev,
        "unbalanced",
        "2026-03-10",
        r#"[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"9.00 USD"}]"#,
    );
    assert_eq!(code, 3);
    assert_eq!(
        text(&data, &["refusal_id"]),
        "FA-REF-001",
        "the flat code stays"
    );
    let refusal = data.get("refusal").expect("refusal");
    assert_instance(refusal, "FA-REF-001");
    assert_eq!(text(refusal, &["where", "unit"]), "USD");
    assert_eq!(text(refusal, &["where", "debits"]), "10.00 USD");
    assert_eq!(text(refusal, &["where", "credits"]), "9.00 USD");
    assert_eq!(text(refusal, &["where", "short_side"]), "credit");
    assert_eq!(text(refusal, &["where", "gap"]), "1.00 USD");
    assert_eq!(text(refusal, &["why", "law"]), "FA-INV-01.per-unit");
    assert!(
        text(refusal, &["fix", "text"]).contains("add a credit leg of 1.00 USD"),
        "{}",
        refusal.render()
    );
    assert!(
        text(refusal, &["what_failed"]).contains("debits 10.00 USD ≠ credits 9.00 USD"),
        "amounts render at the unit's scale: {}",
        refusal.render()
    );
    // The kernel names the gap; it never posts a balancing leg.
    let (code, tb) = fa(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    assert_eq!(code, 0, "{tb}");
    assert!(!tb.contains("\"6000\""), "nothing posted: {tb}");
}

#[test]
fn summary_account_names_the_nearest_leaf_and_the_field_to_change() {
    let (dir, book, ev) = book("summary");
    let (code, data) = refused_post(
        &dir,
        &book,
        &ev,
        "to-summary",
        "2026-03-10",
        r#"[{"side":"debit","account":"6000","amount":"5.00 USD"},{"side":"credit","account":"100","amount":"5.00 USD"}]"#,
    );
    assert_eq!(code, 3);
    let refusal = data.get("refusal").expect("refusal");
    let id = assert_instance(refusal, "FA-REF-002");
    assert_eq!(
        refusal.get("where").and_then(|w| w.get("leg")),
        Some(&Json::Int(1)),
        "{}",
        refusal.render()
    );
    assert_eq!(text(refusal, &["where", "account"]), "100");
    assert_eq!(text(refusal, &["why", "law"]), "FA-INV-01.leaf-only");
    assert_eq!(
        text(refusal, &["fix", "or_field_change", "field"]),
        "legs[1].account"
    );
    // Nearest by name: the leaves sharing "cash" with the summary's name
    // first (in code order), then the rest.
    assert_eq!(
        strings(refusal, &["fix", "or_field_change", "one_of"]),
        ["1000", "1010", "1100"]
    );
    assert!(
        text(refusal, &["fix", "text"]).contains("`1000` is the nearest by name"),
        "{}",
        refusal.render()
    );
    assert_eq!(
        text(refusal, &["fix", "command"]),
        "fa chart list --json",
        "{}",
        refusal.render()
    );
    assert_eq!(
        strings(refusal, &["fix", "argv"]),
        ["chart", "list", "--json"]
    );

    // The instance id expands its code from the catalog and is echoed back.
    let (code, out) = fa(&book, &["explain", "refusal", &id, "--json"]);
    assert_eq!(code, 0, "{out}");
    let explained = json::parse(out.lines().last().expect("a line")).expect("robot JSON");
    let explained = explained.get("data").expect("data");
    assert_eq!(text(explained, &["id"]), "FA-REF-002");
    assert_eq!(text(explained, &["instance"]), id);
    let (code, out) = fa(
        &book,
        &["explain", "refusal", "FA-REF-002:nothex", "--json"],
    );
    assert_eq!(code, 2, "a malformed instance id is a usage error: {out}");
}

#[test]
fn closed_period_cites_the_matrix_cell() {
    let (dir, book, ev) = book("closed");
    let march = "FY2026-P03";
    assert_eq!(fa(&book, &["period", "soft-close", march]).0, 0);
    let (code, out) = fa(
        &book,
        &[
            "period",
            "close",
            march,
            "--reason",
            "Scheduled",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, data) = refused_post(
        &dir,
        &book,
        &ev,
        "late",
        "2026-03-21",
        r#"[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]"#,
    );
    assert_eq!(code, 7);
    let refusal = data.get("refusal").expect("refusal");
    assert_instance(refusal, "FA-REF-010");
    assert_eq!(text(refusal, &["where", "period"]), march);
    assert_eq!(text(refusal, &["where", "effective_date"]), "2026-03-21");
    assert_eq!(text(refusal, &["why", "matrix", "state"]), "Closed");
    assert_eq!(text(refusal, &["why", "matrix", "class"]), "Original");
    assert_eq!(
        text(refusal, &["fix", "command"]),
        "fa period list --json",
        "{}",
        refusal.render()
    );
}

#[test]
fn a_unit_the_account_refuses_names_the_admitted_unit() {
    let (dir, book, ev) = book("unit-policy");
    let (code, data) = refused_post(
        &dir,
        &book,
        &ev,
        "in-euros",
        "2026-03-10",
        r#"[{"side":"debit","account":"6000","amount":"5.00 EUR"},{"side":"credit","account":"1300","amount":"5.00 EUR"}]"#,
    );
    assert_eq!(code, 3);
    let refusal = data.get("refusal").expect("refusal");
    assert_instance(refusal, "FA-REF-003");
    assert_eq!(
        refusal.get("where").and_then(|w| w.get("leg")),
        Some(&Json::Int(0)),
        "{}",
        refusal.render()
    );
    assert_eq!(text(refusal, &["where", "account"]), "6000");
    assert_eq!(text(refusal, &["where", "unit"]), "EUR");
    assert_eq!(text(refusal, &["why", "law"]), "FA-INV-01.unit-policy");
    // Changing one leg's unit would unbalance the entry: the field to change
    // is the account, and the leaves that admit EUR are named, the refused
    // account's type (Expense) first.
    assert_eq!(
        text(refusal, &["fix", "or_field_change", "field"]),
        "legs[0].account"
    );
    assert_eq!(
        strings(refusal, &["fix", "or_field_change", "one_of"]),
        ["6050", "1300"]
    );
    assert!(
        text(refusal, &["fix", "text"]).contains("post in the account's unit (USD)"),
        "the policy is named, not debug-printed: {}",
        refusal.render()
    );
}

/// A failure that is not a catalog refusal carries `refusal: null`.
#[test]
fn a_usage_error_has_no_refusal_object() {
    let dir = tmp("usage");
    let (code, out) = fa(&dir.join("book"), &["tb", "--no-such-flag", "--json"]);
    assert_eq!(code, 2, "{out}");
    let line = json::parse(out.lines().last().expect("a line")).expect("robot JSON");
    assert_eq!(
        line.get("data").and_then(|d| d.get("refusal")),
        Some(&Json::Null)
    );
}

/// Every command a refusal catalog fix names in backticks is a real `fa`
/// command: its verb (or alias), subcommand and flags parse against
/// `verbs.toml`. A placeholder slot (`<FY>`, `{account}`) is a template and
/// is skipped, so this binds only the concrete spellings agents copy.
#[test]
fn fix_argv_parses_against_verbs() {
    let catalog = fa_registry::refusal_catalog::RefusalCatalog::embedded().expect("catalog");
    let reg = registry().expect("verbs.toml");
    let mut checked = 0;
    let mut bad = Vec::new();
    for row in &catalog.rows {
        for span in row.fix.split('`').skip(1).step_by(2) {
            if !span.starts_with("fa ") || span.contains(['<', '>', '{', '}', '…', '[', ']', '|'])
            {
                continue;
            }
            checked += 1;
            if let Err(why) = parses(reg, span) {
                bad.push(format!("{}: `{span}`: {why}", row.code));
            }
        }
    }
    println!("checked {checked} concrete fix commands");
    assert!(checked > 0, "the catalog names concrete commands");
    assert!(
        bad.is_empty(),
        "catalog fixes that do not parse:\n{}",
        bad.join("\n")
    );
    // Planted negatives: the same check refuses an unknown verb, an unknown
    // subcommand and a flag the verb does not take.
    for planted in [
        "fa amalgamate --all",
        "fa chart frobnicate",
        "fa tb --not-a-flag",
    ] {
        assert!(parses(reg, planted).is_err(), "{planted}");
    }
}

/// Whether `line` parses as one `fa` command against the registry.
fn parses(reg: &fa_cli::verbs::Registry, line: &str) -> Result<(), String> {
    let tokens: Vec<String> = line.split_whitespace().map(str::to_string).collect();
    let rest = &tokens[1..];
    let parsed =
        fa_cli::args::parse(rest, &reg.value_flags(), &reg.switches()).map_err(|e| e.message)?;
    let positional = reg.expand_alias(&parsed.positional);
    let word = positional.first().ok_or("no verb")?;
    let verb = reg
        .verb(word)
        .ok_or_else(|| format!("unknown verb {word}"))?;
    if !verb.subcommands.is_empty() {
        match positional.get(1) {
            Some(sub) if verb.subcommands.contains(sub) => {}
            None if verb.default_subcommand.is_some() => {}
            other => return Err(format!("`{}` has no subcommand {other:?}", verb.name)),
        }
    }
    for flag in parsed.flags.keys().chain(&parsed.switches) {
        let global = reg.global.flags.contains(flag) || reg.global.switches.contains(flag);
        if !global && !verb.takes(positional.get(1).map(String::as_str), flag) {
            return Err(format!("`{line}` does not take {flag}"));
        }
    }
    Ok(())
}

/// `line` run on `book` as robot output: the exit and the last event's data.
/// A `+` in a word stands for a space (`1.00+USD`).
fn run(book: &Path, line: &str) -> (i32, Json) {
    let words: Vec<String> = line
        .split_whitespace()
        .map(|w| w.replace('+', " "))
        .collect();
    let mut args: Vec<&str> = words.iter().map(String::as_str).collect();
    args.push("--json");
    let (code, out) = fa(book, &args);
    println!("fa {line} -> exit {code} {out}");
    let last = json::parse(out.lines().last().expect("a line")).expect("robot JSON");
    (code, last.get("data").cloned().expect("data"))
}

/// The book's last recorded sequence.
fn head(book: &Path) -> Json {
    let (code, out) = fa(book, &["period", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    json::parse(out.lines().last().expect("a line"))
        .expect("robot JSON")
        .get("coordinate")
        .and_then(|at| at.get("known_at"))
        .cloned()
        .expect("known_at")
}

/// The words of `text`: runs of letters, digits, `.` and `_`.
fn words(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_'))
        .map(|w| w.trim_matches('.'))
        .filter(|w| !w.is_empty())
        .collect()
}

/// What a refusal's text says that its reader can't use: a hash, an amount as
/// its stored integer, or a unit by its number. `typed` is everything the
/// caller wrote and `offered` the commands the refusal gives; a hash or a
/// number from either is the caller's to use, and comes back in the second
/// list with that reason.
fn unreadable(said: &str, typed: &str, offered: &str) -> (Vec<String>, Vec<String>) {
    let digits = |w: &str| w.bytes().all(|b| b.is_ascii_digit());
    let known = words(typed);
    // `501.00 USD` is stored as 50100, or as 5010000 at a finer scale.
    let amounts: Vec<String> = known
        .windows(2)
        .filter(|w| w[1].len() == 3 && w[1].bytes().all(|b| b.is_ascii_uppercase()))
        .filter_map(|w| w[0].split_once('.'))
        .filter(|(whole, fraction)| digits(whole) && digits(fraction))
        .map(|(whole, fraction)| {
            format!("{whole}{fraction}")
                .trim_start_matches('0')
                .to_string()
        })
        .filter(|stored| stored.len() >= 3)
        .collect();
    let (mut bad, mut allowed) = (Vec::new(), Vec::new());
    let all = words(said);
    for (i, word) in all.iter().enumerate() {
        let hash = matches!(word.len(), 32 | 64) && word.bytes().all(|b| b.is_ascii_hexdigit());
        let year = word.len() == 4 && (word.starts_with("19") || word.starts_with("20"));
        let what = if hash {
            "hash"
        } else if *word == "mantissa" {
            "stored integer"
        } else if !digits(word) {
            continue;
        } else if i > 0 && all[i - 1] == "unit" {
            "unit number"
        } else if (word.len() >= 4 && !year)
            || amounts.iter().any(|stored| {
                word.strip_prefix(stored.as_str())
                    .is_some_and(|rest| rest.bytes().all(|b| b == b'0'))
            })
        {
            "stored integer"
        } else {
            continue;
        };
        if known.contains(word) && what != "unit number" {
            allowed.push(format!("{what} {word}: the caller typed it"));
        } else if words(offered).contains(word) && what != "unit number" {
            allowed.push(format!("{what} {word}: a command it offers takes it"));
        } else {
            bad.push(format!("{what} {word}"));
        }
    }
    (bad, allowed)
}

/// The messages fa-r8zg.48 quotes are what the check must find, and the same
/// facts said in units and codes are what it must let through.
#[test]
fn the_text_check_finds_hashes_and_stored_integers() {
    let id = "89204885e19a2d6dba919cfa9a2a4ed7";
    let typed = r#"reclass --amount "10.00 USD" {"amount":"6.00 USD"} {"amount":"501.00 USD"}"#;
    for (said, found) in [
        (
            format!("amount moved out of account {id} (0) exceeds target amount (1000 > 600)"),
            vec![
                format!("hash {id}"),
                "stored integer 1000".into(),
                "stored integer 600".into(),
            ],
        ),
        (
            "requested 14000000, but only 13000000 is open".into(),
            vec![
                "stored integer 14000000".into(),
                "stored integer 13000000".into(),
            ],
        ),
        (
            "leg 0 mantissa 50100 in unit 0 exceeds the ceiling 50000".into(),
            vec![
                "stored integer mantissa".into(),
                "stored integer 50100".into(),
                "unit number 0".into(),
                "stored integer 50000".into(),
            ],
        ),
    ] {
        assert_eq!(unreadable(&said, typed, "").0, found, "{said}");
    }
    let (bad, allowed) = unreadable(
        "leg 0 is 501.00 USD, above this capability's ceiling of 500.00 USD on 2026-03-10",
        typed,
        "",
    );
    assert!(bad.is_empty() && allowed.is_empty(), "{bad:?} {allowed:?}");
    // A hash the caller typed, or copies into the next command, is theirs.
    let said = format!("no entry {id} in this book");
    for (typed, offered) in [
        (format!("explain entry {id}"), String::new()),
        (String::new(), format!("fa explain entry {id}")),
    ] {
        let (bad, allowed) = unreadable(&said, &typed, &offered);
        assert!(bad.is_empty() && allowed.len() == 1, "{bad:?} {allowed:?}");
    }
}

/// fa-r8zg.48: every refusal the shared cases trigger, and each one its fix
/// leads to, is said in the caller's codes, amounts and units.
#[test]
fn no_triggerable_refusal_prints_a_hash_or_an_unscaled_amount() {
    use refusal_cases::{CASES, CHART, MORE_CASES, execute};

    let cases: Vec<_> = CASES.iter().chain(MORE_CASES).collect();
    let next = AtomicUsize::new(0);
    // Each refusal's code, its log entry, and whether it is unreadable.
    let read: Vec<(String, String, bool)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    let mut read = Vec::new();
                    while let Some(case) = cases.get(next.fetch_add(1, Ordering::Relaxed)) {
                        // What the caller told the book before the request.
                        let mut told = CHART.to_string();
                        for step in case.setup {
                            told.push(' ');
                            told.push_str(&step.join(" "));
                        }
                        if let Some(base) = case.base {
                            told.push_str(&base().render());
                        }
                        execute(case, &mut |request, refusal| {
                            let code = text(refusal, &["code"]);
                            let failed = text(refusal, &["what_failed"]);
                            let fix = text(refusal, &["fix", "text"]);
                            let argv = refusal.get("fix").and_then(|fix| fix.get("argv"));
                            let offered = format!(
                                "{} {}",
                                argv.expect("argv").render(),
                                refusal.get("alternatives").expect("alternatives").render()
                            );
                            let (bad, allowed) = unreadable(
                                &format!("{failed} {fix}"),
                                &format!("{told} {request}"),
                                &offered,
                            );
                            let log = format!(
                                "{code} {}: {request}\n    says: {failed}\n    fix: {fix}\n    unreadable: {bad:?}\n    allowed: {allowed:?}",
                                case.name
                            );
                            read.push((code.to_string(), log, !bad.is_empty()));
                        });
                    }
                    read
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("every case refuses as expected"))
            .collect()
    });
    for (_, log, _) in &read {
        println!("{log}");
    }
    let catalog = fa_registry::refusal_catalog::RefusalCatalog::embedded().expect("catalog");
    let silent: Vec<&str> = catalog
        .rows
        .iter()
        .map(|row| row.code.as_str())
        .filter(|code| !read.iter().any(|(seen, ..)| seen == code))
        .collect();
    println!(
        "{} refusals read; {} of {} catalog codes have no case here, so their texts are not checked: {}",
        read.len(),
        silent.len(),
        catalog.rows.len(),
        silent.join(", ")
    );
    assert!(read.len() >= cases.len(), "every case is refused");
    let bad: Vec<&str> = read
        .iter()
        .filter(|(.., bad)| *bad)
        .map(|(_, log, _)| log.as_str())
        .collect();
    assert!(
        bad.is_empty(),
        "refusals a person can't read:\n{}",
        bad.join("\n")
    );
}

/// fa-r8zg.48: a code the book lacks is quoted back as typed, with the
/// nearest codes the book has, and with none when none is near.
#[test]
fn unknown_codes_are_quoted_back_with_near_matches() {
    let (dir, book, ev) = book("typed-codes");
    let (code, _) = run(&book, "dimension add cost_center CC10 --name Sales");
    assert_eq!(code, 0);
    let legs = |first: &str| {
        format!(
            r#"[{{"side":"debit",{first},"amount":"5.00 USD"}},{{"side":"credit","account":"1000","amount":"5.00 USD"}}]"#
        )
    };
    for (key, first, says, suggests, field, instead) in [
        (
            "near-code",
            r#""account":"6001""#,
            "leg 0 names account `6001`, which this book does not have",
            "did you mean 6000 Rent? ",
            "legs[0].account",
            vec!["6000"],
        ),
        (
            "by-name",
            r#""account":"rent""#,
            "leg 0 names account `rent`, which this book does not have",
            "did you mean 6000 Rent or 6050 Rent abroad? ",
            "legs[0].account",
            vec!["6000", "6050"],
        ),
        (
            "nothing-near",
            r#""account":"9999""#,
            "leg 0 names account `9999`, which this book does not have",
            "",
            "",
            vec![],
        ),
        (
            "party",
            r#""account":"6000","party":"ACME""#,
            "leg 0 names party `ACME`, which does not exist in this book",
            "",
            "",
            vec![],
        ),
        (
            "dimension",
            r#""account":"6000","dimensions":{"cost_center":"CC11"}"#,
            "leg 0 names cost center `CC11`, which does not exist in this book",
            "did you mean CC10 Sales? ",
            "legs[0].dimensions.cost_center",
            vec!["CC10"],
        ),
    ] {
        let (_, data) = refused_post(&dir, &book, &ev, key, "2026-03-10", &legs(first));
        let refusal = data.get("refusal").expect("refusal");
        assert_eq!(text(refusal, &["what_failed"]), says);
        let fix = text(refusal, &["fix", "text"]);
        if suggests.is_empty() {
            assert!(!fix.contains("did you mean"), "{key}: {fix}");
            let change = refusal.get("fix").and_then(|f| f.get("or_field_change"));
            assert_eq!(change, Some(&Json::Null), "{key}");
        } else {
            assert!(fix.starts_with(suggests), "{key}: {fix}");
            assert_eq!(text(refusal, &["fix", "or_field_change", "field"]), field);
            assert_eq!(
                strings(refusal, &["fix", "or_field_change", "one_of"]),
                instead
            );
        }
    }
    for (line, says, suggests) in [
        (
            "gl lots --account 6001",
            "this book has no account `6001` as known at ",
            "did you mean 6000 Rent? ",
        ),
        (
            "tb --period FY2026-P99",
            "this book has no period `FY2026-P99` as known at ",
            "did you mean FY2026-P09? ",
        ),
    ] {
        let (_, data) = run(&book, line);
        let refusal = data.get("refusal").expect("refusal");
        assert!(text(refusal, &["what_failed"]).starts_with(says), "{line}");
        assert!(
            text(refusal, &["fix", "text"]).starts_with(suggests),
            "{line}"
        );
    }
    // The caller wrote a day, not a period's code: FY2026-P03 is one edit away
    // from the period that day falls in, and still not what they meant.
    let rent = legs(r#""account":"6000""#);
    let (code, data) = refused_post(&dir, &book, &ev, "next-year", "2027-03-10", &rent);
    assert_eq!(code, 7);
    assert_eq!(text(&data, &["refusal_id"]), "FA-REF-021");
    let refusal = data.get("refusal").expect("refusal");
    assert_eq!(
        text(refusal, &["fix", "text"]),
        "fa period create --fiscal-year 2027, then fa period open FY2027-P03"
    );
}

/// fa-2m14: a month or a day typed for a period is answered with the periods
/// that hold it, by reads and by period commands alike, and the advice begins
/// with a command that only reads. Creating a year is advised only when that
/// year is what the book lacks.
#[test]
fn a_month_typed_for_a_period_names_the_period_that_holds_it() {
    let (dir, book, _) = book("typed-month");
    let fix_of = |book: &Path, line: &str| -> Json {
        let (code, data) = run(book, line);
        assert_eq!(
            (code, text(&data, &["refusal_id"])),
            (7, "FA-REF-021"),
            "fa {line}"
        );
        let fix = data.get("refusal").and_then(|refusal| refusal.get("fix"));
        let fix = fix.cloned().expect("fix");
        assert_eq!(
            text(&fix, &["command"]),
            "fa period list --json",
            "fa {line}"
        );
        fix
    };
    for line in [
        "tb --period 2026-03",
        "tb --period 2026-3",
        "tb --period 2026-03-15",
        "explain period 2026-03",
        "period open 2026-03",
        "period close 2026-03 --reason Scheduled --yes",
    ] {
        let fix = fix_of(&book, line);
        let advice = text(&fix, &["text"]);
        assert!(
            advice.starts_with("did you mean FY2026-P03? "),
            "fa {line}: {advice}"
        );
        assert!(!advice.contains("period create"), "fa {line}: {advice}");
    }
    let fix = fix_of(&book, "tb --period 2026-03");
    assert_eq!(text(&fix, &["or_field_change", "field"]), "period");
    assert_eq!(
        strings(&fix, &["or_field_change", "one_of"]),
        ["FY2026-P03"]
    );
    // The book has no period for that month, so none is offered.
    let fix = fix_of(&book, "period open 2031-03");
    assert_eq!(
        text(&fix, &["text"]),
        "`fa period list --json` lists the periods"
    );
    // The calendar has this code, so its year is what is missing. Creating it
    // as advised makes the refused command work.
    let fix = fix_of(&book, "period open FY2028-P02");
    let advice = text(&fix, &["text"]);
    assert!(
        advice.ends_with("`fa period create --fiscal-year 2028` adds the year of FY2028-P02"),
        "{advice}"
    );
    assert_eq!(run(&book, "period create --fiscal-year 2028").0, 0);
    assert_eq!(run(&book, "period open FY2028-P02").0, 0);

    // In a calendar of weeks May touches more than one period.
    let weeks = dir.join("weeks");
    let create = [
        "book",
        "create",
        "--name",
        "Weeks Co",
        "--calendar",
        "4-4-5",
    ];
    assert_eq!(fa(&weeks, &create).0, 0);
    assert_eq!(run(&weeks, "period create --fiscal-year 2026").0, 0);
    let (_, list) = run(&weeks, "period list");
    let periods = list.get("periods").and_then(Json::as_arr);
    let periods = periods.expect("the list of periods");
    let in_may: Vec<String> = periods
        .iter()
        .filter(|period| {
            text(period, &["kind"]) == "Normal"
                && text(period, &["start"]) <= "2026-05-31"
                && text(period, &["end"]) > "2026-05-01"
        })
        .map(|period| text(period, &["code"]).to_string())
        .collect();
    assert!(in_may.len() > 1, "{in_may:?}");
    let fix = fix_of(&weeks, "tb --period 2026-05");
    assert_eq!(strings(&fix, &["or_field_change", "one_of"]), in_may);
    let offered = format!("did you mean {}? ", in_may.join(" or "));
    assert!(text(&fix, &["text"]).starts_with(&offered));
}

/// fa-r8zg.48: a code the book has now but not at the sequence a read selected
/// is answered with a sequence at which the book has it, and reading there
/// finds it. Opening the period changes its row after its creation, so that
/// sequence is later than the one the period was created at.
#[test]
fn a_code_the_selected_sequence_lacks_is_named_with_a_sequence_that_has_it() {
    let dir = tmp("typed-codes-later");
    let book = dir.join("book");
    assert_eq!(fa(&book, &["book", "create", "--name", "Later Co"]).0, 0);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"}]}"#,
    );
    assert_eq!(fa(&book, &["chart", "import", &chart]).0, 0);
    let before: u64 = head(&book).render().parse().expect("a sequence");
    assert_eq!(
        fa(&book, &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(&book, &["period", "open", "FY2026-P03"]).0, 0);
    let read = |at: u64| run(&book, &format!("tb --period FY2026-P03 --as-known-at {at}"));
    let (code, data) = read(before);
    assert_ne!(code, 0, "the period is not in the book at {before}");
    let fix = text(data.get("refusal").expect("refusal"), &["fix", "text"]);
    let at: u64 = fix
        .strip_prefix("`FY2026-P03` is in the book at sequence ")
        .and_then(|rest| rest.split(',').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{fix}"));
    assert!(at > before, "{fix}");
    assert!(
        fix.contains(&format!("so read at --as-known-at {at} or later")),
        "{fix}"
    );
    assert_eq!(read(at).0, 0, "the period is in the book at {at}");
}

/// fa-r8zg.48: whichever command names an object the book lacks, the refusal
/// has one id and one exit code for that kind of object.
#[test]
fn a_missing_object_refuses_with_one_id_and_exit_code_from_every_verb() {
    let (dir, book, ev) = book("missing");
    let rent = |key: &str| {
        write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-10","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"7.00 USD"}},{{"side":"credit","account":"1000","amount":"7.00 USD"}}]}}"#
            ),
        )
    };
    let (code, posted) = run(
        &book,
        &format!("post --intent {} --evidence {ev}", rent("rent")),
    );
    assert_eq!(code, 0);
    let vid = text(&posted, &["vid"]);
    let (code, _) = run(&book, "production open M-1 --bates-prefix ACME");
    assert_eq!(code, 0);
    let oid = "ab".repeat(32);
    let unproved = rent("unproved");
    let out = dir.join("out").display().to_string();
    let issue = format!(
        "capability issue --holder reader --profile human --out {out} --grant issue_capability --op read --grant read"
    );
    let cash_policy = write(
        &dir,
        "cash-policy.json",
        r#"{"name":"cash","cash_accounts":["1000"],"account_rules":[{"account":"9999","activity":"operating"}]}"#,
    );
    let before = head(&book);
    for (id, exit, lines) in [
        (
            "FA-REF-004",
            3,
            format!(
                "chart show 9999
                chart close 9999 --on 2026-03-31
                explain balance 9999 --period FY2026-P03
                explain register 9999 --period FY2026-P03
                gl detail --account 9999 --from 2026-03-01 --to 2026-03-31
                gl roll-forward --account 9999 --from 2026-03-01 --to 2026-03-31
                gl aging --account 9999 --as-of 2026-03-31
                gl aging --account 9999 --as-of 2026-03-31 --basis due-date
                gl aging --account 9999 --as-of 2026-03-31 --reconcile
                gl aging --account 9999 --as-of 2026-03-31 --reconcile --basis due-date
                gl aging --account 1000,9999 --as-of 2026-03-31 --reconcile
                gl lots --account 9999
                open-items --account 9999
                open-items --account 9999 --as-of 2026-03-31
                sample uniform --account 9999 --seed 7 --size 1
                sample uniform --account 9999 --seed 7 --size 1 --as-of 2026-03-31
                export ads --account 9999 --period FY2026-P03 --out {out}
                assert-balance --account 9999 --period FY2026-P03 --balance 1.00+USD
                trace fifo --account 9999 --source {vid} --effective-through 2026-03-31
                close map --route 6000:9999 --effective-from 2026-01-01 --key closing-map
                fx routes set --route 1300:9999:6000 --effective-from 2026-01-01 --key fx-map --yes
                cash-policy define --file {cash_policy} --policy-version 1 --from 2026-01-01 --key cash
                dispose --account 9999 --quantity 3+SHARE --quantity-offset 1000 --cost-offset 6000 --date 2026-03-31 --key dispose --evidence {ev}
                {issue} --account 9999"
            ),
        ),
        (
            "FA-REF-021",
            7,
            format!(
                "tb --period FY2026-P99
                explain period FY2026-P99
                explain balance 1000 --period FY2026-P99
                explain register 1000 --period FY2026-P99
                period open FY2026-P99
                period soft-close FY2026-P99
                period close FY2026-P99 --reason Scheduled --yes
                statement balance-sheet --for FY2026-P99
                statement income-statement --for FY2026-P99
                statement balance-sheet --functional --for FY2026-P99
                statement issuances --for FY2026-P99
                export ads --period FY2026-P99
                export csv-gl --period FY2026-P99
                verify entities --period FY2026-P99
                verify registers --period FY2026-P99
                registers materialize --period FY2026-P99
                assert-balance --account 1000 --period FY2026-P99 --balance 1.00+USD
                case open --kind Restatement --periods FY2026-P99
                close dry-run --period FY2026-P99
                diff --from 1 --to 4 --period FY2026-P99
                query MATCH+(l:Leg)+RETURN+COUNT(*)+AS+legs+FOR+PERIOD+'FY2026-P99'
                {issue} --period FY2026-P99"
            ),
        ),
        (
            "FA-REF-081",
            3,
            format!(
                "document read {oid}
                document show {oid}
                document custody {oid}
                document redact {oid} --yes
                exhibit mark {oid} --label Px-1 --matter M-1
                post --intent {unproved} --evidence {oid}"
            ),
        ),
        (
            "FA-REF-100",
            2,
            format!(
                "rule show {oid}
                rule activate {oid} --from 2026-03-01 --dry-run"
            ),
        ),
        (
            "FA-REF-157",
            3,
            "draft show nope
            draft discard nope
            draft promote nope --yes
            tb --period FY2026-P03 --branch draft:nope"
                .into(),
        ),
        (
            "FA-REF-162",
            3,
            "scenario show nope
            scenario diff nope --period FY2026-P03
            scenario discard nope
            tb --period FY2026-P03 --branch scenario:nope"
                .into(),
        ),
        (
            "FA-REF-170",
            3,
            format!(
                "production show M-9
                exhibit mark {ev} --label Px-1 --matter M-9"
            ),
        ),
        (
            "FA-REF-175",
            3,
            format!(
                "case show 9
                case determine 9 --on 2026-03-01 --authority {ev}
                case close 9
                case diff 9
                case post 9"
            ),
        ),
        ("FA-REF-180", 3, "engagement show nope".into()),
        (
            "FA-REF-215",
            3,
            "close status --run nope
            close status --run nope --package-audience board
            close dry-run --run nope
            close dry-run --run nope --certify
            close run --run nope --yes
            close step --run nope --task finish --yes"
                .into(),
        ),
    ] {
        for line in lines.lines().map(str::trim) {
            let (code, data) = run(&book, line);
            assert_eq!(
                (data.get("refusal_id").and_then(Json::as_str), code),
                (Some(id), exit),
                "fa {line}"
            );
        }
    }
    assert_eq!(head(&book), before, "a refused command records nothing");
    assert!(
        !dir.join("out").exists(),
        "a refused command writes no file"
    );
    // An entry is asked for by its hash, which no list of near ones helps
    // with, so every verb says which hash it did not find.
    let missing = "ab".repeat(16);
    for line in [
        format!("explain entry {missing}"),
        format!("explain lineage {missing}"),
        format!("explain evidence {missing}"),
        format!("reverse {missing} --reason WrongAccount"),
        format!("reclass {missing} --from 6000 --to 6050 --amount 1.00+USD --reason WrongAccount"),
    ] {
        let (code, data) = run(&book, &line);
        assert_eq!(code, 2, "fa {line}");
        assert!(text(&data, &["message"]).contains(&missing), "fa {line}");
    }
    // `entry show` is the exception: it answers a scoped reader about an
    // entry hidden from them exactly as about one that does not exist.
    let (code, data) = run(&book, &format!("entry show {missing}"));
    assert_eq!((code, data.get("found")), (0, Some(&Json::Bool(false))));
}

/// fa-r8zg.48: the sentences the bead quotes, as they read now.
#[test]
fn the_refusals_the_bead_quotes_read_in_codes_and_amounts() {
    let (dir, book, ev) = book("sentences");
    let texts = |data: &Json| {
        let refusal = data.get("refusal").expect("refusal");
        (
            text(refusal, &["what_failed"]).to_string(),
            text(refusal, &["fix", "text"]).to_string(),
        )
    };
    let said = |line: &str| texts(&run(&book, line).1);
    let done = |line: &str| {
        let (code, data) = run(&book, line);
        assert_eq!(code, 0, "fa {line}");
        data
    };
    let intent = |key: &str, debit: &str, credit: &str, amount: &str| {
        write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-10","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount}"}},{{"side":"credit","account":"{credit}","amount":"{amount}"}}]}}"#
            ),
        )
    };
    let rent = intent("rent", "6000", "1000", "7.00 USD");
    let posted = done(&format!("post --intent {rent} --evidence {ev}"));
    let vid = text(&posted, &["vid"]);
    assert_eq!(
        said(&format!(
            "reclass {vid} --from 6000 --to 6050 --amount 10.00+USD --reason WrongAccount"
        ))
        .0,
        "account 6000 Rent: 10.00 USD exceeds the 7.00 USD this entry has left to move out of it"
    );

    // A capability's ceilings, and the same token after it is revoked.
    let token = dir.join("preparer.token").display().to_string();
    let issued = done(&format!(
        "capability issue --holder preparer --profile human --out {token} --grant issue_capability --op post --grant post --op read --grant read --ceiling 500.00+USD"
    ));
    // A token's session reads an intent by its name in the working folder.
    let post_as_preparer = |name: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&dir)
            .args(["--book", "book", "--token", &token, "post"])
            .args(["--intent", name, "--evidence", &ev, "--json"])
            .env_remove("FA_BOOK")
            .output()
            .expect("run fa");
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        println!("{out}");
        let last = json::parse(out.lines().last().expect("a line")).expect("robot JSON");
        texts(last.get("data").expect("data"))
    };
    intent("big", "6000", "1000", "501.00 USD");
    let (failed, fix) = post_as_preparer("big.json");
    assert_eq!(
        failed,
        "leg 0 is 501.00 USD, above this capability's ceiling of 500.00 USD"
    );
    assert!(fix.contains("each leg is at most 500.00 USD"), "{fix}");
    intent("euros", "6050", "1300", "5.00 EUR");
    assert_eq!(
        post_as_preparer("euros.json").0,
        "leg 0 is in EUR, and this capability has amount ceilings but none for EUR"
    );
    let commitment = text(&issued, &["commitment"]);
    done(&format!(
        "capability revoke --commitment {commitment} --grant issue_capability --yes"
    ));
    let (_, fix) = said(&format!("tb --period FY2026-P03 --token {token}"));
    assert!(
        fix.contains("fa capability issue --holder <principal>"),
        "{fix}"
    );

    // Two documents can't share a label, and a query names what it lacks.
    let other = write(&dir, "other.txt", "INVOICE (another document)");
    let other = done(&format!(
        "document add {other} --kind Invoice --grade HumanUpload"
    ));
    done("production open M-1 --bates-prefix ACME");
    let mark = |oid: &str| format!("exhibit mark {oid} --label Px-1 --matter M-1");
    done(&mark(&ev));
    let (failed, _) = said(&mark(text(&other, &["oid"])));
    assert!(
        failed.starts_with(
            "exhibit label `Px-1` is already in use in matter `M-1`, for another document (recorded at sequence "
        ),
        "{failed}"
    );
    assert_eq!(
        said("query MATCH+(n:Nonsense)+RETURN+n").0,
        "a book has no label `Nonsense`"
    );
    assert_eq!(
        said("query MATCH+(l:Leg)-[:POSTS_AT]->(a:Account)+RETURN+a.code").0,
        "a book has no relationship `POSTS_AT`"
    );
    assert_eq!(
        said("query MATCH+(a:account)+RETURN+a.code").1,
        "names are case-sensitive: write `Account`"
    );
}

/// fa-r8zg.48: a rule that names an account the book lacks is refused at
/// activation, by the code the rule writes (plan section 10.3, FA-REF-196).
/// No version in force can name one, so a derivation from the proposed
/// version is refused as not in force before its legs are read.
#[test]
fn a_rule_that_names_a_missing_account_is_refused_by_its_code() {
    let (dir, book, ev) = book("rule-account");
    let done = |line: &str| {
        let (code, data) = run(&book, line);
        assert_eq!(code, 0, "fa {line}");
        data
    };
    done(&format!(
        "event record --code EV-9 --kind sale --occurred-on 2026-03-12 --evidence {ev} --resource net:40.00+USD"
    ));
    let rule = write(
        &dir,
        "sale.rule",
        "rule sale v1 for event Sale {\n  let net = event.resource(\"net\", \"USD\")\n  debit \"1000\" net\n  credit \"4999\" net\n}",
    );
    let proposed = done(&format!("rule propose {rule}"));
    let digest = text(&proposed, &["ir_digest"]);
    let activate = format!("rule activate {digest} --from 2026-03-01 --dry-run");
    let (code, data) = run(&book, &activate);
    assert_eq!(code, 3, "fa {activate}");
    assert_eq!(text(&data, &["refusal", "code"]), "FA-REF-196");
    let failed = text(&data, &["refusal", "what_failed"]);
    assert!(
        failed.contains("account `4999` does not exist in this book"),
        "{failed}"
    );
    let derive = format!("rule derive --event EV-9 --rule {digest}");
    let (code, data) = run(&book, &derive);
    assert_eq!(code, 3, "fa {derive}");
    let failed = text(&data, &["refusal", "what_failed"]);
    assert!(
        failed.starts_with("no rule in force: rule sale is not in force at version "),
        "{failed}"
    );
}
