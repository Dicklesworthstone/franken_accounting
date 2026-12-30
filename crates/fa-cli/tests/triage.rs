//! `fa triage`, `fa next` and bare `fa` (plan §15.3; bead fa-g8em): the
//! survey reports what the dedicated commands report, `fa next` ranks for
//! the caller's capability, and bare `fa` finds the book and its daemon
//! without opening either.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

#[path = "cli_support/older_book.rs"]
mod older_book;

fn temporary(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-triage-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("{}: {error}", path.display()),
        }
    }
}

/// Run the real binary in `cwd` with `envs`; every stdout line must be a
/// registered robot line. Returns the exit and the last line.
fn run_in(cwd: &Path, envs: &[(&str, &str)], args: &[&str]) -> (i32, Json) {
    let registry = fa_cli::verbs::registry().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(cwd)
        .args(["--via", "direct", "--json", "--no-color"])
        .args(args)
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .envs(envs.iter().copied())
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    for line in stdout.lines() {
        registry
            .check_line(line)
            .unwrap_or_else(|error| panic!("{error}\n{line}"));
    }
    let last = stdout
        .lines()
        .last()
        .unwrap_or_else(|| panic!("{args:?}: no output"));
    (
        output.status.code().unwrap_or(-1),
        json::parse(last).unwrap(),
    )
}

fn data(value: &Json) -> &Json {
    value.get("data").unwrap()
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("{key}: {value:?}"))
}

fn number(value: &Json, key: &str) -> i128 {
    match value.get(key) {
        Some(Json::Int(n)) => *n,
        other => panic!("{key}: {other:?}"),
    }
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value
        .get(key)
        .and_then(Json::as_arr)
        .unwrap_or_else(|| panic!("{key}: {value:?}"))
}

struct Fixture {
    root: PathBuf,
    evidence: String,
}

impl Fixture {
    /// A book with a Saturday posting (a `jet.weekend` finding), drafts, and
    /// a materialized register cache that later postings leave behind.
    fn new(name: &str) -> Self {
        Self::with_accounts(name, "")
    }

    /// The same book with `more` accounts, each a chart row after a comma.
    fn with_accounts(name: &str, more: &str) -> Self {
        let root = temporary(name);
        let f = Self {
            root,
            evidence: String::new(),
        };
        f.ok(&["book", "create", "--name", "Triage Co"]);
        std::fs::write(
            f.root.join("chart.json"),
            format!(
                r#"{{"accounts":[{{"code":"1000","name":"Cash","type":"Asset","unit":"USD"}},{{"code":"3000","name":"Capital","type":"Equity","unit":"USD"}}{more}]}}"#
            ),
        )
        .unwrap();
        f.ok(&["chart", "import", "chart.json"]);
        f.ok(&["period", "create", "--fiscal-year", "2026"]);
        f.ok(&["period", "open", "FY2026-P01"]);
        std::fs::write(
            f.root.join("source.txt"),
            "The supporting document for every fixture posting.",
        )
        .unwrap();
        let document = f.ok(&[
            "document",
            "add",
            "source.txt",
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ]);
        Self {
            evidence: text(data(&document), "oid").to_string(),
            ..f
        }
    }

    fn run(&self, args: &[&str]) -> (i32, Json) {
        let mut full = vec!["--book", "book"];
        full.extend_from_slice(args);
        run_in(&self.root, &[], &full)
    }

    fn ok(&self, args: &[&str]) -> Json {
        let (exit, line) = self.run(args);
        assert_eq!(exit, 0, "{args:?}: {line:?}");
        line
    }

    fn intent(&self, key: &str, day: &str, amount: &str) -> String {
        let name = format!("{key}.json");
        std::fs::write(
            self.root.join(&name),
            format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{day}","legs":[{{"side":"debit","account":"1000","amount":"{amount}"}},{{"side":"credit","account":"3000","amount":"{amount}"}}]}}"#
            ),
        )
        .unwrap();
        name
    }

    fn post(&self, key: &str, day: &str, amount: &str) {
        let intent = self.intent(key, day, amount);
        self.ok(&["post", "--intent", &intent, "--evidence", &self.evidence]);
    }

    /// Two Saturday postings and a weekday one, two recorded weekend runs
    /// (the first finding of the second acknowledged), two drafts (one
    /// holding an intent), and a register cache one posting behind.
    fn populated(name: &str) -> Self {
        let f = Self::new(name);
        f.post("saturday", "2026-01-10", "100.00 USD");
        f.ok(&["finding", "record", "jet.weekend", "--as", "investigator"]);
        f.post("second-saturday", "2026-01-17", "25.00 USD");
        let run = f.ok(&["finding", "record", "jet.weekend", "--as", "investigator"]);
        let first = rows(data(&run), "finding_ids")[0]
            .as_str()
            .unwrap()
            .to_string();
        f.ok(&[
            "finding",
            "review",
            &first,
            "--action",
            "acknowledge",
            "--note",
            "Reviewed the Saturday source",
            "--as",
            "reviewer",
        ]);
        f.ok(&["draft", "new", "accruals"]);
        f.ok(&["draft", "new", "empty"]);
        let planned = f.intent("drafted", "2026-01-20", "5.00 USD");
        f.ok(&[
            "post",
            "--intent",
            &planned,
            "--evidence",
            &f.evidence,
            "--draft",
            "accruals",
        ]);
        f.ok(&[
            "registers",
            "materialize",
            "--period",
            "FY2026-P01",
            "--yes",
        ]);
        f.post("weekday", "2026-01-21", "7.00 USD");
        f
    }
}

#[test]
fn fields_match_dedicated_commands() {
    let f = Fixture::populated("fields");
    std::fs::write(
        f.root.join("statement.csv"),
        "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n1,BANK-1000,USD,2026-01-31,0.00,132.00,2026-01-10,2026-01-10,CRDT,100.00,Customer,SATURDAY\n1,BANK-1000,USD,2026-01-31,0.00,132.00,2026-01-25,2026-01-25,CRDT,32.00,Customer,LATE\n",
    )
    .unwrap();
    let imported = f.ok(&[
        "bank",
        "import",
        "statement.csv",
        "--bank-format",
        "csv",
        "--account",
        "1000",
    ]);
    let manifest_oid = text(data(&imported), "manifest_oid").to_string();
    let triage = f.ok(&["triage"]);
    let survey = data(&triage);

    // Findings: every recorded run, and what is still Open in each.
    let runs = f.ok(&["finding", "runs"]);
    let recorded = rows(data(&runs), "runs");
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        number(survey, "finding_runs"),
        number(data(&runs), "total_recorded_runs")
    );
    let mut open: std::collections::BTreeMap<String, i128> = std::collections::BTreeMap::new();
    for run in recorded {
        let certificate = format!("C:{}", text(run, "certificate"));
        let listed = f.ok(&["finding", "list", "--certificate", &certificate]);
        for finding in rows(data(&listed), "findings") {
            if text(finding, "status") == "Open" {
                let severity = text(finding.get("finding").unwrap(), "severity").to_string();
                *open.entry(severity).or_default() += 1;
            }
        }
    }
    let by_severity = survey.get("open_findings_by_severity").unwrap();
    let Json::Obj(cells) = by_severity else {
        panic!("{by_severity:?}");
    };
    // Every severity is listed, zero included (robot objects are written in
    // canonical key order).
    let mut names: Vec<&str> = cells.iter().map(|(name, _)| name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["Critical", "High", "Info", "Low", "Medium"]);
    for (severity, count) in cells {
        assert_eq!(
            Some(count),
            Some(&Json::Int(open.get(severity).copied().unwrap_or(0))),
            "{severity}"
        );
    }
    let open_total: i128 = open.values().sum();
    // Three findings were recorded (one, then two); one is acknowledged.
    assert_eq!(open_total, 2, "{open:?}");

    // Drafts: what `fa draft list` shows open, and those holding intents.
    let drafts = f.ok(&["draft", "list"]);
    let listed = rows(data(&drafts), "drafts");
    let open_drafts: Vec<_> = listed
        .iter()
        .filter(|d| text(d, "state") == "open")
        .collect();
    assert_eq!(number(survey, "open_drafts"), open_drafts.len() as i128);
    assert_eq!(
        number(survey, "drafts_awaiting_promotion"),
        open_drafts
            .iter()
            .filter(|d| number(d, "intents") > 0)
            .count() as i128
    );
    assert_eq!(number(survey, "drafts_awaiting_promotion"), 1);

    // Register lag: what `fa verify registers` reports for the period.
    let verified = f.ok(&["verify", "registers", "--period", "FY2026-P01"]);
    let check = &rows(data(&verified), "periods")[0];
    let lag = rows(survey, "register_watermark_lag");
    assert_eq!(lag.len(), 1, "one materialized period");
    assert_eq!(text(&lag[0], "period"), "FY2026-P01");
    assert_eq!(number(&lag[0], "lag_entries"), number(check, "lag_entries"));
    assert_eq!(number(&lag[0], "lag_entries"), 2);
    assert_eq!(text(&lag[0], "cache_status"), text(check, "cache_status"));
    assert_eq!(
        lag[0].get("verified_through"),
        check.get("verified_through")
    );

    // Bank statement lines: what `fa bank status` reports remaining.
    let bank_status = f.ok(&[
        "bank",
        "status",
        "--import",
        &manifest_oid,
        "--grant",
        "privileged",
    ]);
    assert_eq!(
        number(survey, "unmatched_bank_lines"),
        number(data(&bank_status), "remaining_lines")
    );
    assert_eq!(number(survey, "unmatched_bank_lines"), 2);

    // The steps the state calls for name what to look at.
    let actions: Vec<&str> = rows(&triage, "next_actions")
        .iter()
        .map(|a| text(a, "command"))
        .collect();
    assert!(
        actions
            .iter()
            .any(|c| c.starts_with("fa finding list --certificate C:")),
        "{actions:?}"
    );
    assert!(
        actions.contains(&"fa draft show accruals --json"),
        "{actions:?}"
    );
    assert!(
        actions.contains(
            &format!("fa bank match --import {manifest_oid} --grant privileged --json").as_str()
        ),
        "{actions:?}"
    );
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "reconciler",
        "--profile",
        "human",
        "--out",
        "reconciler.token",
        "--grant",
        "issue_capability",
        "--op",
        "read",
        "--grant",
        "read",
        "--op",
        "reconcile",
        "--grant",
        "reconcile",
    ]);
    let limited = f.ok(&["--token", "reconciler.token", "triage"]);
    let history = format!("fa bank history --import {manifest_oid} --json");
    let eligible = usize::try_from(number(data(&limited), "eligible_actions")).unwrap();
    assert!(
        rows(&limited, "next_actions")[..eligible]
            .iter()
            .any(|a| text(a, "command") == history)
    );
    let reply = f.ok(&[
        "--token",
        "reconciler.token",
        "bank",
        "history",
        "--import",
        &manifest_oid,
    ]);
    assert_eq!(text(&reply, "event"), "bank_match_history");
    // Planted negative: a book with nothing to review asks for nothing.
    let quiet = Fixture::new("quiet");
    let survey = quiet.ok(&["triage"]);
    assert_eq!(number(data(&survey), "finding_runs"), 0);
    assert_eq!(number(data(&survey), "drafts_awaiting_promotion"), 0);
    assert_eq!(number(data(&survey), "unmatched_bank_lines"), 0);
    assert_eq!(number(data(&survey), "unvalued_foreign_entries"), 0);
    assert!(rows(data(&survey), "register_watermark_lag").is_empty());
    assert!(
        !rows(&survey, "next_actions")
            .iter()
            .any(|a| text(a, "command").starts_with("fa finding")
                || text(a, "command").starts_with("fa draft")
                || text(a, "command").starts_with("fa bank")),
        "{survey:?}"
    );
}

/// Two euro sales that an older book holds without a value (fa-r8zg.32). No
/// report in dollars covers them, and nobody should learn that at month-end:
/// the survey and the verifier count them and name the first until each is
/// taken back or recorded again with its rate.
#[test]
fn unvalued_foreign_entries_are_reported_before_month_end() {
    let f = Fixture::with_accounts(
        "unvalued",
        r#",{"code":"1200","name":"Euro receivables","type":"Asset","unit":"EUR"},{"code":"4000","name":"Euro sales","type":"Revenue","unit":"EUR"}"#,
    );
    let steps = |survey: &Json| -> Vec<String> {
        rows(survey, "next_actions")
            .iter()
            .filter(|step| text(step, "why").contains("in foreign money"))
            .map(|step| text(step, "command").to_string())
            .collect()
    };
    // Both commands give one answer, and the survey offers one step for it.
    let report = |entries: i128, first: Option<&str>| {
        let first_named = first.map_or(Json::Null, |vid| Json::Str(vid.to_string()));
        let survey = f.ok(&["triage"]);
        let verified = f.ok(&["verify", "fx-conversion"]);
        for answer in [&survey, &verified] {
            assert_eq!(number(data(answer), "unvalued_foreign_entries"), entries);
            assert_eq!(data(answer).get("first_unvalued_entry"), Some(&first_named));
        }
        let command = first.map(|vid| format!("fa entry show {vid} --json"));
        assert_eq!(steps(&survey), command.as_slice());
        survey
    };
    report(0, None);

    let sale = |key: &str, day: &str, amount: &str| {
        older_book::post_unvalued(
            &f.root.join("book"),
            (key, day),
            &f.evidence,
            None,
            &[("debit", "1200", amount), ("credit", "4000", amount)],
        )
    };
    let first = sale("euro-sale", "2026-01-08", "100.00 EUR");
    let second = sale("second-euro-sale", "2026-01-09", "40.00 EUR");
    let survey = report(2, Some(&first));
    assert!(
        rows(&survey, "next_actions").iter().any(|step| {
            text(step, "why")
                .contains("This is the first: `fa replace` records it again with the rate")
        }),
        "{survey:?}"
    );
    let next = f.ok(&["next"]);
    check_no_placeholder_tokens("unvalued_foreign", &collect_actions(&survey, &next)).unwrap();
    let shown = f.ok(&["entry", "show", &first]);
    assert_eq!(text(data(&shown), "vid"), first);
    // The books are in order: no law is broken, and nothing has drifted.
    let verified = f.ok(&["verify", "book"]);
    assert_eq!(data(&verified).get("green"), Some(&Json::Bool(true)));
    let both = number(data(&f.ok(&["verify", "fx-conversion"])), "known_at");
    let dollars = ["tb", "--functional", "--period", "FY2026-P01"];
    let (exit, refused) = f.run(&dollars);
    assert_eq!(exit, 3, "{refused:?}");
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-222");
    assert!(
        text(data(&refused), "message").contains(&first),
        "{refused:?}"
    );

    // One sale never happened; the other gets the rate of its day.
    f.ok(&["reverse", &second, "--reason", "DataEntryError"]);
    report(1, Some(&first));
    std::fs::write(
        f.root.join("euro-rate.json"),
        r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"11","rate_den":"10","rounding":"HalfEven","as_of":"2026-01-08","retrieved_at_ns":1767830400000000000,"purpose":"spot_close","source":"The bank's closing rates"}"#,
    )
    .unwrap();
    let rate = f.ok(&["fx", "rate", "add", "--from-json", "euro-rate.json"]);
    std::fs::write(
        f.root.join("corrected.json"),
        format!(
            r#"{{"legs":[{{"side":"debit","account":"1200","amount":"100.00 EUR"}},{{"side":"credit","account":"4000","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
            text(data(&rate), "oid")
        ),
    )
    .unwrap();
    f.ok(&[
        "replace",
        &first,
        "--reason",
        "DataEntryError",
        "--intent",
        "corrected.json",
        "--evidence",
        &f.evidence,
    ]);
    report(0, None);
    let balance = f.ok(&dollars);
    let totals = data(&balance).get("totals").expect("totals");
    assert_eq!(text(totals, "debits"), "110.00 USD");
    assert_eq!(text(totals, "credits"), "110.00 USD");

    // What the book held before stays readable as it was.
    let earlier = both.to_string();
    let then = f.ok(&["verify", "fx-conversion", "--as-known-at", &earlier]);
    assert_eq!(number(data(&then), "unvalued_foreign_entries"), 2);
}

#[test]
fn next_respects_caller_capability() {
    let f = Fixture::populated("next");
    // The book writes triage can suggest: setup, resolutions and repairs.
    let writes = |command: &str| {
        [
            "fa chart import",
            "fa period ",
            "fa resolve",
            "fa registers ",
            "fa recover ",
        ]
        .iter()
        .any(|write| command.starts_with(write))
    };
    let commands = |line: &Json| -> Vec<String> {
        let mut all: Vec<String> = data(line)
            .get("command")
            .and_then(Json::as_str)
            .map(str::to_string)
            .into_iter()
            .collect();
        all.extend(
            rows(line, "next_actions")
                .iter()
                .map(|a| text(a, "command").to_string()),
        );
        all
    };
    // The owner is offered the book's order, which includes a book write
    // (folding the lagging register cache in).
    let owner = commands(&f.ok(&["next"]));
    assert!(owner.iter().any(|c| writes(c)), "{owner:?}");

    let issue = |holder: &str, profile: &str, ops: &[&str]| -> String {
        let token = format!("{holder}.token");
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            profile,
            "--out",
            &token,
            "--grant",
            "issue_capability",
        ];
        for op in ops {
            args.extend(["--op", *op, "--grant", *op]);
        }
        f.ok(&args);
        token
    };
    // Planted negative: an Agent token is never offered a write to the book.
    let agent = issue("agent", "agent", &["read", "post"]);
    let guide = f.ok(&["--token", &agent, "robot-docs", "investigate"]);
    assert!(text(data(&guide), "text").contains("Issued token"));
    assert!(!text(data(&guide), "text").contains("cannot carry this authority"));
    let offered = commands(&f.ok(&["--token", &agent, "next"]));
    assert!(!offered.is_empty(), "the reads are still offered");
    assert!(
        offered.iter().all(|c| !writes(c)),
        "an Agent is offered a write: {offered:?}"
    );
    // A Human reader runs the reads first; the steps it cannot run follow,
    // naming the ops they need.
    let reader = issue("reader", "human", &["read"]);
    let line = f.ok(&["--token", &reader, "next"]);
    let first = text(data(&line), "command");
    assert!(!writes(first), "{first}");
    let needing: Vec<&Json> = rows(&line, "next_actions")
        .iter()
        .filter(|a| text(a, "why").contains("which this capability does not hold"))
        .collect();
    assert!(!needing.is_empty(), "{line:?}");
    let after_first_needing = rows(&line, "next_actions")
        .iter()
        .skip_while(|a| !text(a, "why").contains("which this capability does not hold"))
        .all(|a| text(a, "why").contains("which this capability does not hold"));
    assert!(after_first_needing, "runnable steps come first: {line:?}");
}

#[test]
fn pending_setup_is_not_a_runnable_next_step_for_a_reader() {
    let f = Fixture {
        root: temporary("no-periods"),
        evidence: String::new(),
    };
    f.ok(&["book", "create", "--name", "Reader"]);
    std::fs::write(
        f.root.join("chart.json"),
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"}]}"#,
    )
    .unwrap();
    f.ok(&["chart", "import", "chart.json"]);
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "reader",
        "--profile",
        "human",
        "--out",
        "reader.token",
        "--grant",
        "issue_capability",
        "--op",
        "read",
        "--grant",
        "read",
    ]);
    for verb in ["triage", "next"] {
        let line = f.ok(&["--token", "reader.token", verb]);
        assert_eq!(number(data(&line), "eligible_actions"), 0);
        let pending = rows(&line, "next_actions");
        assert!(!pending.is_empty());
        assert!(text(&pending[0], "command").starts_with("fa period create"));
        if verb == "next" {
            assert_eq!(data(&line).get("command"), Some(&Json::Null));
            assert_eq!(data(&line).get("why"), Some(&Json::Null));
        }
    }
    let owner = f.ok(&["next"]);
    assert!(text(data(&owner), "command").starts_with("fa period create"));
}

/// fa-g8em: a write a draft can take is offered to an Agent as that draft
/// (plan §15.2): outstanding holds are resolved by a Human with `fa
/// resolve`, and by an Agent through `fa draft new` and `fa draft plan`, for
/// a Human approver to promote. The Agent is still never offered `fa
/// resolve` itself.
#[test]
fn an_agent_is_offered_a_draft_for_the_holds_it_cannot_resolve() {
    let f = Fixture::new("holds");
    std::fs::write(
        f.root.join("hold.json"),
        r#"{"class":"Pending","effective_date":"2026-01-12","idempotency_key":"hold-1","legs":[{"side":"debit","account":"1000","amount":"20.00 USD"},{"side":"credit","account":"3000","amount":"20.00 USD"}]}"#,
    )
    .unwrap();
    f.ok(&["post", "--intent", "hold.json", "--evidence", &f.evidence]);
    let commands = |line: &Json| -> Vec<(String, String)> {
        let mut all: Vec<(String, String)> = Vec::new();
        if let Some(command) = data(line).get("command").and_then(Json::as_str) {
            all.push((command.to_string(), text(data(line), "why").to_string()));
        }
        for action in rows(line, "next_actions") {
            all.push((
                text(action, "command").to_string(),
                text(action, "why").to_string(),
            ));
        }
        all
    };
    let owner = commands(&f.ok(&["next"]));
    assert!(
        owner.iter().any(|(c, _)| c.starts_with("fa resolve")),
        "{owner:?}"
    );
    assert!(
        !owner.iter().any(|(c, _)| c.starts_with("fa draft new")),
        "{owner:?}"
    );

    let issue = |holder: &str, profile: &str, ops: &[&str]| -> String {
        let token = format!("{holder}.token");
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            profile,
            "--out",
            &token,
            "--grant",
            "issue_capability",
        ];
        for op in ops {
            args.extend(["--op", *op, "--grant", *op]);
        }
        f.ok(&args);
        token
    };
    let agent = issue("agent", "agent", &["read", "post"]);
    let offered = commands(&f.ok(&["--token", &agent, "next"]));
    assert!(
        !offered.iter().any(|(c, _)| c.starts_with("fa resolve")),
        "an Agent is offered a trunk write: {offered:?}"
    );
    let (_, why) = offered
        .iter()
        .find(|(c, _)| c == "fa draft new resolve-holds --json")
        .unwrap_or_else(|| panic!("the draft replaces the resolution: {offered:?}"));
    assert!(why.contains("reserved amounts"), "{why}");
    assert!(
        why.contains("fa draft plan resolve-holds --intent"),
        "{why}"
    );
    assert!(why.contains("Human approver"), "{why}");

    // A Human holding post resolves on trunk itself: no draft is offered.
    let human = issue("preparer", "human", &["read", "post"]);
    let offered = commands(&f.ok(&["--token", &human, "next"]));
    assert!(
        offered.iter().any(|(c, _)| c.starts_with("fa resolve")),
        "{offered:?}"
    );
    assert!(
        !offered.iter().any(|(c, _)| c.starts_with("fa draft new")),
        "{offered:?}"
    );
}

#[test]
fn bare_fa_detects_book_and_daemon() {
    let f = Fixture::new("bare");
    let book = f.root.join("book");
    let elsewhere = temporary("elsewhere");

    // No book named and none here.
    let (exit, line) = run_in(&elsewhere, &[], &[]);
    assert_eq!(exit, 0);
    assert_eq!(text(&line, "event"), "triage");
    assert_eq!(data(&line).get("book"), Some(&Json::Null));
    assert_eq!(data(&line).get("daemon"), Some(&Json::Null));
    assert!(text(data(&line), "text").contains("no book"), "{line:?}");
    assert!(text(data(&line), "text").contains("fa book create"));

    // Named by --book, by FA_BOOK, and found in the working directory.
    let book_text = book.display().to_string();
    for (cwd, envs, args) in [
        (&elsewhere, vec![], vec!["--book", book_text.as_str()]),
        (&elsewhere, vec![("FA_BOOK", book_text.as_str())], vec![]),
        (&book, vec![], vec![]),
    ] {
        let (exit, line) = run_in(cwd, &envs, &args);
        assert_eq!(exit, 0, "{line:?}");
        let found = text(data(&line), "book");
        assert!(
            Path::new(found).canonicalize().unwrap() == book.canonicalize().unwrap(),
            "{found} is not {book_text}"
        );
        assert_eq!(text(data(&line), "daemon"), "absent", "{line:?}");
        let help = text(data(&line), "text");
        assert!(
            help.contains(&format!("fa triage --book {found} --json")),
            "{help}"
        );
        assert!(help.contains("no fad serves it"), "{help}");
    }

    // A held lease whose socket nobody answers.
    let registry = fa_cli::verbs::registry().unwrap();
    let lease = fa_cli::lease::Lease::acquire(
        &book,
        &registry.daemon.lease,
        &format!("fad pid={}", std::process::id()),
    )
    .expect("lease");
    let (_, line) = run_in(&elsewhere, &[], &["--book", &book_text]);
    assert_eq!(text(data(&line), "daemon"), "not answering", "{line:?}");
    assert!(text(data(&line), "text").contains("fad status --book"));
    drop(lease);

    // Planted negative: a directory that is not a book is named, not opened.
    let (exit, line) = run_in(&elsewhere, &[], &["--book", elsewhere.to_str().unwrap()]);
    assert_eq!(exit, 0);
    assert_eq!(data(&line).get("daemon"), Some(&Json::Null));
    assert!(
        text(data(&line), "text").contains("is not a book"),
        "{line:?}"
    );
    assert!(
        std::fs::read_dir(&elsewhere).unwrap().next().is_none(),
        "bare fa wrote nothing"
    );
}

fn find_angle_token(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'<'
            && let Some(rel_end) = s[i + 1..].find('>')
            && rel_end > 0
        {
            let token = &s[i..=i + 1 + rel_end];
            if !token.chars().any(char::is_whitespace) {
                return Some(token);
            }
        }
    }
    None
}

fn check_no_placeholder_tokens(branch: &str, actions: &[(String, String)]) -> Result<(), String> {
    for (command, why) in actions {
        if let Some(tok) = find_angle_token(command) {
            return Err(format!(
                "branch `{branch}` emitted placeholder token `{tok}` in command `{command}`"
            ));
        }
        if let Some(tok) = find_angle_token(why) {
            return Err(format!(
                "branch `{branch}` emitted placeholder token `{tok}` in why `{why}`"
            ));
        }
    }
    Ok(())
}

fn collect_actions(triage: &Json, next: &Json) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for action in rows(triage, "next_actions") {
        out.push((
            text(action, "command").to_string(),
            text(action, "why").to_string(),
        ));
    }
    if let Some(cmd) = data(next).get("command").and_then(Json::as_str) {
        out.push((cmd.to_string(), text(data(next), "why").to_string()));
    }
    for action in rows(next, "next_actions") {
        out.push((
            text(action, "command").to_string(),
            text(action, "why").to_string(),
        ));
    }
    out
}

#[test]
fn open_investigation_engagement_offers_jet_and_procedure_list() {
    let f = Fixture::new("inv-eng");
    f.ok(&[
        "engagement",
        "open",
        "FY2026-inv",
        "--kind",
        "investigation",
        "--period",
        "FY2026-P01",
        "--overall",
        "50000.00 USD",
        "--performance",
        "37500.00 USD",
        "--clearly-trivial",
        "2500.00 USD",
    ]);
    let triage = f.ok(&["triage"]);
    let actions: Vec<(&str, &str)> = rows(&triage, "next_actions")
        .iter()
        .map(|a| (text(a, "command"), text(a, "why")))
        .collect();
    let jet = actions
        .iter()
        .find(|(c, _)| *c == "fa jet --json")
        .unwrap_or_else(|| panic!("expected fa jet --json in {actions:?}"));
    assert!(jet.1.contains("FY2026-inv"), "{jet:?}");
    let proc_list = actions
        .iter()
        .find(|(c, _)| *c == "fa procedure list --json")
        .unwrap_or_else(|| panic!("expected fa procedure list --json in {actions:?}"));
    assert!(proc_list.1.contains("FY2026-inv"), "{proc_list:?}");

    // Review and litigation engagements do not trigger the audit program offer.
    let f_lit = Fixture::new("lit-eng");
    f_lit.ok(&[
        "engagement",
        "open",
        "FY2026-lit",
        "--kind",
        "litigation",
        "--period",
        "FY2026-P01",
        "--overall",
        "50000.00 USD",
        "--performance",
        "37500.00 USD",
        "--clearly-trivial",
        "2500.00 USD",
    ]);
    let lit_triage = f_lit.ok(&["triage"]);
    let lit_cmds: Vec<&str> = rows(&lit_triage, "next_actions")
        .iter()
        .map(|a| text(a, "command"))
        .collect();
    assert!(!lit_cmds.contains(&"fa jet --json"), "{lit_cmds:?}");
    assert!(
        !lit_cmds.contains(&"fa procedure list --json"),
        "{lit_cmds:?}"
    );
}

#[test]
fn same_book_without_an_engagement_offers_no_audit_step() {
    let f = Fixture::new("no-eng");
    let triage = f.ok(&["triage"]);
    let actions: Vec<&str> = rows(&triage, "next_actions")
        .iter()
        .map(|a| text(a, "command"))
        .collect();
    assert!(!actions.contains(&"fa jet --json"), "{actions:?}");
    assert!(
        !actions.contains(&"fa procedure list --json"),
        "{actions:?}"
    );
}

#[test]
fn audit_steps_disappear_once_a_finding_run_exists() {
    let f = Fixture::new("eng-with-run");
    f.ok(&[
        "engagement",
        "open",
        "FY2026-audit",
        "--kind",
        "audit",
        "--period",
        "FY2026-P01",
        "--overall",
        "50000.00 USD",
        "--performance",
        "37500.00 USD",
        "--clearly-trivial",
        "2500.00 USD",
    ]);
    f.post("saturday", "2026-01-10", "100.00 USD");
    f.ok(&["finding", "record", "jet.weekend", "--as", "investigator"]);
    let triage = f.ok(&["triage"]);
    let actions: Vec<&str> = rows(&triage, "next_actions")
        .iter()
        .map(|a| text(a, "command"))
        .collect();
    assert!(!actions.contains(&"fa jet --json"), "{actions:?}");
    assert!(
        !actions.contains(&"fa procedure list --json"),
        "{actions:?}"
    );
    assert!(
        actions
            .iter()
            .any(|c| c.starts_with("fa finding list --certificate C:")),
        "{actions:?}"
    );
}

#[test]
fn all_closed_book_offers_period_list_and_names_the_next_fiscal_year() {
    let f = Fixture::new("all-closed");
    let listed = f.ok(&["period", "list"]);
    for period in rows(data(&listed), "periods") {
        let code = text(period, "code");
        let state = text(period, "state");
        if state.eq_ignore_ascii_case("future") {
            f.ok(&["period", "open", code]);
        }
        f.ok(&["period", "close", code, "--reason", "Scheduled", "--yes"]);
    }
    let triage = f.ok(&["triage"]);
    let actions: Vec<(&str, &str)> = rows(&triage, "next_actions")
        .iter()
        .map(|a| (text(a, "command"), text(a, "why")))
        .collect();
    let period_list = actions
        .iter()
        .find(|(c, _)| *c == "fa period list --json")
        .unwrap_or_else(|| panic!("expected fa period list --json in {actions:?}"));
    assert!(
        period_list
            .1
            .contains("fa period create --fiscal-year 2027 --json"),
        "{period_list:?}"
    );
}

/// After December the next step is January, or else the next year (fa-qk45).
/// The opening, adjustment and closing periods of the old year stay Future
/// in most books, and none of them takes an ordinary entry.
#[test]
fn a_closed_year_is_followed_by_the_next_month_not_by_its_opening_period() {
    const YEAR_PAGE: &str = "fa robot-docs bookkeeping year --json";
    let f = Fixture::new("year-is-over");
    let close = |code: &str| {
        f.ok(&["period", "close", code, "--reason", "Scheduled", "--yes"]);
    };
    let steps = || -> Vec<(String, String)> {
        rows(&f.ok(&["triage"]), "next_actions")
            .iter()
            .map(|a| (text(a, "command").to_string(), text(a, "why").to_string()))
            .filter(|(command, _)| {
                command.starts_with("fa period") || command.contains("bookkeeping")
            })
            .collect()
    };
    let commands = || -> Vec<String> { steps().into_iter().map(|(command, _)| command).collect() };

    close("FY2026-P01");
    assert_eq!(commands(), ["fa period open FY2026-P02 --json"]);
    for month in 2..=12 {
        let code = format!("FY2026-P{month:02}");
        f.ok(&["period", "open", &code]);
        close(&code);
    }
    let after_december = steps();
    let [(list, why), (page, year)] = after_december.as_slice() else {
        panic!("{after_december:?}");
    };
    assert_eq!(list, "fa period list --json");
    assert!(
        why.contains("`fa period create --fiscal-year 2027 --json`"),
        "{why}"
    );
    assert_eq!(page, YEAR_PAGE);
    assert!(year.contains("FY2026"), "{year}");

    f.ok(&["period", "create", "--fiscal-year", "2027"]);
    let january = "fa period open FY2027-P01 --json";
    assert_eq!(commands(), [january, YEAR_PAGE]);
    f.ok(&["period", "open", "FY2026-CLOSE"]);
    close("FY2026-CLOSE");
    assert_eq!(commands(), [january]);
    f.ok(&["period", "open", "FY2027-P01"]);
    assert!(commands().is_empty(), "{:?}", commands());
}

#[test]
fn no_triage_branch_emits_a_placeholder_token() {
    // 1. No chart.
    let root = temporary("no-placeholders");
    let run = |args: &[&str]| -> Json {
        let mut full = vec!["--book", "book"];
        full.extend_from_slice(args);
        let (exit, line) = run_in(&root, &[], &full);
        assert_eq!(exit, 0, "{args:?}: {line:?}");
        line
    };
    run(&["book", "create", "--name", "No Placeholder Co"]);
    let triage = run(&["triage"]);
    let next = run(&["next"]);
    check_no_placeholder_tokens("no_chart", &collect_actions(&triage, &next)).unwrap();

    // 2. No fiscal year.
    std::fs::write(
        root.join("chart.json"),
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"USD"}]}"#,
    )
    .unwrap();
    run(&["chart", "import", "chart.json"]);
    let triage = run(&["triage"]);
    let next = run(&["next"]);
    check_no_placeholder_tokens("no_fiscal_year", &collect_actions(&triage, &next)).unwrap();

    // 3. No Open period, with Future periods.
    run(&["period", "create", "--fiscal-year", "2026"]);
    let triage = run(&["triage"]);
    let next = run(&["next"]);
    check_no_placeholder_tokens("no_open_with_future", &collect_actions(&triage, &next)).unwrap();

    // 4. All Closed (no Open and no Future period).
    let listed = run(&["period", "list"]);
    for period in rows(data(&listed), "periods") {
        let code = text(period, "code");
        run(&["period", "open", code]);
        run(&["period", "close", code, "--reason", "Scheduled", "--yes"]);
    }
    let triage = run(&["triage"]);
    let next = run(&["next"]);
    check_no_placeholder_tokens("all_closed", &collect_actions(&triage, &next)).unwrap();

    // 5. Open engagement + pending resolutions (both owner and Agent).
    let f = Fixture::new("holds-and-eng");
    f.ok(&[
        "engagement",
        "open",
        "FY2026-inv",
        "--kind",
        "investigation",
        "--period",
        "FY2026-P01",
        "--overall",
        "50000.00 USD",
        "--performance",
        "37500.00 USD",
        "--clearly-trivial",
        "2500.00 USD",
    ]);
    std::fs::write(
        f.root.join("hold.json"),
        r#"{"class":"Pending","effective_date":"2026-01-12","idempotency_key":"hold-1","legs":[{"side":"debit","account":"1000","amount":"20.00 USD"},{"side":"credit","account":"3000","amount":"20.00 USD"}]}"#,
    )
    .unwrap();
    f.ok(&["post", "--intent", "hold.json", "--evidence", &f.evidence]);
    let triage = f.ok(&["triage"]);
    let next = f.ok(&["next"]);
    check_no_placeholder_tokens(
        "engagement_and_pending_resolutions_owner",
        &collect_actions(&triage, &next),
    )
    .unwrap();

    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "agent",
        "--profile",
        "agent",
        "--out",
        "agent.token",
        "--grant",
        "issue_capability",
        "--op",
        "read",
        "--grant",
        "read",
        "--op",
        "post",
        "--grant",
        "post",
    ]);
    let agent_triage = f.ok(&["--token", "agent.token", "triage"]);
    let agent_next = f.ok(&["--token", "agent.token", "next"]);
    check_no_placeholder_tokens(
        "engagement_and_pending_resolutions_agent",
        &collect_actions(&agent_triage, &agent_next),
    )
    .unwrap();

    // 6. Populated book (findings, drafts, register lag).
    let pop = Fixture::populated("pop-no-placeholders");
    let triage = pop.ok(&["triage"]);
    let next = pop.ok(&["next"]);
    check_no_placeholder_tokens("populated", &collect_actions(&triage, &next)).unwrap();
}

#[test]
fn restored_placeholder_fails_the_any_token_test() {
    let restored = vec![(
        "fa chart import <chart.json> --json".to_string(),
        "the book has no accounts; install the chart".to_string(),
    )];
    let err = check_no_placeholder_tokens("no_chart", &restored)
        .expect_err("restored placeholder must fail the any-token test");
    assert!(err.contains("no_chart"), "{err}");
    assert!(err.contains("<chart.json>"), "{err}");
}
