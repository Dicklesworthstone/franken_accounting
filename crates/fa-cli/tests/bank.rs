//! Real binary bank intake/reconciliation: retained source and parser closure,
//! atomicity, exact signs, stable repeats, and refusal before source consumption.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Files, Stdin};
use fa_cli::entry::fa_with_authority;
use fa_cli::json::{self, Json};

mod cli_support;

#[path = "bank/outstanding.rs"]
mod outstanding;

#[path = "bank/kiting.rs"]
mod kiting;

#[path = "bank/close_run.rs"]
mod close_run;

#[path = "bank/credit_card.rs"]
mod credit_card;

fn data(value: &Json) -> &Json {
    value.get("data").expect("robot data")
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).expect(key)
}

#[track_caller]
fn integer(value: &Json, key: &str) -> i128 {
    cli_support::int(value, key).expect(key)
}

#[track_caller]
fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).and_then(Json::as_arr).expect(key)
}

fn assert_progress(
    output: &Json,
    expected: [(&str, &str); 6],
    remaining_count: i128,
    all_statement_lines_confirmed: bool,
    closing_balances_equal: bool,
) {
    let report = data(output);
    let progress = report.get("progress").expect("reconciliation progress");
    for (name, (inflow, outflow)) in [
        "confirmed",
        "occupied",
        "remaining",
        "proposed",
        "unmatched",
        "outstanding",
    ]
    .into_iter()
    .zip(expected)
    {
        let flow = progress.get(name).expect(name);
        assert_eq!(
            text(flow, "inflow"),
            format!("{inflow} USD"),
            "{name} inflow"
        );
        assert_eq!(
            text(flow, "outflow"),
            format!("{outflow} USD"),
            "{name} outflow"
        );
    }
    assert_eq!(integer(report, "remaining_count"), remaining_count);
    assert_eq!(
        progress.get("all_statement_lines_confirmed"),
        Some(&Json::Bool(all_statement_lines_confirmed))
    );
    assert_eq!(
        progress.get("closing_balances_equal"),
        Some(&Json::Bool(closing_balances_equal))
    );
}

fn run(book: &Path, args: &[&str]) -> (i32, Json) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{args:?}: {stdout}\n{stderr}");
    let code = output.status.code().unwrap();
    cli_support::check_robot_output(args, code, &stdout);
    (code, json::parse(lines[0]).unwrap())
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (status, output) = run(book, args);
    assert_eq!(status, 0, "{args:?}: {}", output.render());
    output
}

fn certified_events(book: &Path, args: &[&str]) -> Vec<Json> {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{args:?}: {stdout}\n{stderr}");
    cli_support::check_robot_output(args, 0, &stdout);
    stdout
        .lines()
        .map(|line| json::parse(line).unwrap())
        .collect()
}

// Replaying the original governed BankStatement is an explicit owner choice;
// the ordinary reader and every launch-bound template retain their ceilings.
fn run_privileged(book: &Path, args: &[&str]) -> (i32, Json) {
    let mut granted = args.to_vec();
    granted.extend(["--grant", "privileged"]);
    run(book, &granted)
}

fn ok_privileged(book: &Path, args: &[&str]) -> Json {
    let (status, output) = run_privileged(book, args);
    assert_eq!(status, 0, "{args:?}: {}", output.render());
    output
}

fn head(book: &Path) -> i128 {
    let output = ok(book, &["book", "info"]);
    integer(output.get("coordinate").unwrap(), "known_at")
}

/// AccessEvents recorded after `since` (fa-7dw): bound reads record one
/// before observing the book, including writing and Agent sessions.
fn access_events_since(book: &Path, since: i128) -> i128 {
    let log = ok(book, &["access", "log", "--since", &since.to_string()]);
    integer(log.get("data").unwrap(), "count")
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
}

impl Fixture {
    fn new() -> Self {
        Self::with_chart(
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Expenses","type":"Expense","unit":"USD"}]}"#,
        )
    }

    fn with_chart(chart_json: &str) -> Self {
        let dir = cli_support::tmp("bank").expect("create retained bank fixture");
        let book = dir.join("book");
        ok(&book, &["book", "create", "--name", "Bank intake"]);
        let chart = dir.join("chart.json");
        std::fs::write(&chart, chart_json).unwrap();
        ok(&book, &["chart", "import", chart.to_str().unwrap()]);
        ok(&book, &["period", "create", "--fiscal-year", "2026"]);
        ok(&book, &["period", "open", "FY2026-P03"]);
        let source = dir.join("source.txt");
        std::fs::write(
            &source,
            "Bank workflow source receipt for posted transactions.",
        )
        .unwrap();
        let document = ok(
            &book,
            &[
                "document",
                "add",
                source.to_str().unwrap(),
                "--kind",
                "Receipt",
                "--grade",
                "HumanUpload",
            ],
        );
        Self {
            dir,
            book,
            evidence: text(data(&document), "oid").into(),
        }
    }

    fn file(&self, name: &str, content: &str) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    }

    fn post(&self, key: &str, date: &str, side: &str, amount: &str, reference: &str) -> Json {
        self.post_amount(key, date, side, &format!("{amount} USD"), reference)
    }

    fn post_amount(
        &self,
        key: &str,
        date: &str,
        side: &str,
        amount: &str,
        reference: &str,
    ) -> Json {
        let (other_side, other_account) = if side == "debit" {
            ("credit", "4000")
        } else {
            ("debit", "6000")
        };
        let value = if amount.ends_with(" EUR") {
            self.euro_value(date)
        } else {
            String::new()
        };
        let path = self.file(&format!("{key}.json"), &format!(
            r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"{side}","account":"1000","amount":"{amount}","memo":"{reference}"}},{{"side":"{other_side}","account":"{other_account}","amount":"{amount}"}}]{value}}}"#));
        ok(
            &self.book,
            &["post", "--intent", &path, "--evidence", &self.evidence],
        )
    }

    /// The intent field that values a euro entry of `date` at 1.10 USD, the
    /// rate retained in the book.
    fn euro_value(&self, date: &str) -> String {
        let quote = self.file(&format!("euro-{date}.json"), &format!(
            r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"11","rate_den":"10","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1772668800000000000,"purpose":"spot_close","source":"ECB reference rate"}}"#));
        let retained = ok(&self.book, &["fx", "rate", "add", "--from-json", &quote]);
        let rate = text(data(&retained), "oid");
        format!(r#","fx":{{"law":"SpotClose","rates":["D:{rate}"]}}"#)
    }

    fn import(&self, name: &str, format: &str, contents: &str) -> Json {
        let path = self.file(name, contents);
        ok(
            &self.book,
            &[
                "bank",
                "import",
                &path,
                "--bank-format",
                format,
                "--account",
                "1000",
            ],
        )
    }
}

const CSV_HEADER: &str = "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n";

fn statement_csv(closing: &str) -> String {
    format!(
        "{CSV_HEADER}1,BANK-123,USD,2026-03-31,0.00,{closing},2026-03-05,2026-03-05,CRDT,150.00,Customer,SALE-1\n1,BANK-123,USD,2026-03-31,0.00,{closing},2026-03-06,2026-03-06,DBIT,50.00,Vendor,BILL-1\n1,BANK-123,USD,2026-03-31,0.00,{closing},2026-03-07,2026-03-07,DBIT,5.00,Bank,FEE-1\n"
    )
}

mod bank_draft {
    use super::*;
    use std::collections::BTreeSet;

    pub(super) fn preview(f: &Fixture, args: &[&str], input: &str, expected: i32) -> Json {
        use std::io::Write;
        use std::process::Stdio;

        let mut child = Command::new(env!("CARGO_BIN_EXE_fa"))
            .arg("--book")
            .arg(&f.book)
            .args(["bank", "match", "-"])
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(expected), "{stdout}");
        assert_eq!(stdout.lines().count(), 1);
        cli_support::check_robot_output(args, expected, &stdout);
        json::parse(stdout.trim()).unwrap()
    }

    #[test]
    fn linked_preview_replays_the_chain_and_pins_the_actual_import() {
        let f = close_run::portfolio_fixture();
        close_run::register_bank(&f, "OPERATING", "1000");
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        let first = f.import(
            "first.csv",
            "csv",
            &continuity_csv(10, "MAIN", "2026-03-03", "0.00", "25.00", "FIRST"),
        );
        let before_previous = head(&f.book).to_string();
        let second = linked_import(
            &f,
            "second.csv",
            &continuity_csv(11, "MAIN", "2026-03-04", "25.00", "50.00", "SECOND"),
            text(data(&first), "manifest_oid"),
        );
        let previous = text(data(&second), "manifest_oid");
        let statement = continuity_csv(12, "MAIN", "2026-03-05", "50.00", "75.00", "THIRD");
        let base = [
            "--draft",
            "march",
            "--bank-format",
            "csv",
            "--instrument",
            "OPERATING",
        ];
        let mut linked = base.to_vec();
        linked.extend(["--previous-import", previous]);
        let mut authorized = linked.clone();
        authorized.extend(["--grant", "privileged"]);
        let opening = head(&f.book);
        let review = preview(&f, &authorized, &statement, 0);
        let report = data(&review);
        let manifest = text(report, "manifest_oid");
        assert_eq!(text(report, "continuity"), "unretained_preview");
        assert_eq!(integer(report, "verified_predecessors"), 2);
        let prior = report.get("predecessor").unwrap();
        assert_eq!(text(prior, "manifest_oid"), previous);
        assert_eq!(prior.get("receipt_hash"), data(&second).get("receipt_hash"));
        assert_ne!(
            manifest,
            text(data(&preview(&f, &base, &statement, 0)), "manifest_oid")
        );
        let denied = preview(&f, &linked, &statement, 3);
        assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-142");
        assert!(!denied.render().contains("THIRD"));
        for wrong in [
            statement.replace("MAIN", "OTHER"),
            statement.replace("12,MAIN", "14,MAIN"),
            statement.replace("50.00,75.00", "51.00,76.00"),
        ] {
            let refused = preview(&f, &authorized, &wrong, 3);
            assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-165");
        }
        let replay = |at: &str, rc| {
            let mut args = authorized.clone();
            args.extend(["--as-known-at", at, "--expect-manifest", manifest]);
            preview(&f, &args, &statement, rc)
        };
        assert_eq!(
            text(data(&replay(&before_previous, 2)), "refusal_id"),
            "FA-REF-103"
        );
        assert_eq!(head(&f.book), opening);
        let sale = plan(&f, "march", "third", "25.00", "THIRD");
        let at = head(&f.book);
        let planned = replay("HEAD", 0);
        assert_eq!(rows(data(&planned), "added_exact_lines"), [Json::Int(1)]);
        assert_eq!(
            text(
                rows(data(&planned), "proposals")[0]
                    .get("entry_ref")
                    .unwrap(),
                "vid"
            ),
            sale
        );
        assert_eq!(integer(data(&planned), "verified_predecessors"), 2);
        let path = f.file("third.csv", &statement);
        let mut intake = vec![
            "bank",
            "import",
            &path,
            "--bank-format",
            "csv",
            "--instrument",
            "OPERATING",
            "--expect-manifest",
            manifest,
        ];
        assert_eq!(
            run_privileged(&f.book, &intake).0,
            6,
            "the link is part of the pin"
        );
        assert_eq!(head(&f.book), at);
        intake.extend(["--previous-import", previous]);
        let imported = ok_privileged(&f.book, &intake);
        assert_eq!(text(data(&imported), "manifest_oid"), manifest);
        assert_eq!(data(&imported).get("predecessor"), Some(prior));
        let repeated = ok_privileged(&f.book, &intake);
        assert_eq!(
            data(&repeated).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        assert_eq!(data(&replay(&at.to_string(), 0)), data(&planned));
        assert_eq!(head(&f.book), at + 1);
        let invalid = [
            "bank",
            "match",
            "--import",
            manifest,
            "--previous-import",
            previous,
        ];
        assert_eq!(run_privileged(&f.book, &invalid).0, 2);
    }

    #[test]
    fn first_review_is_a_prefix_bound_comparison_without_a_posting_or_promotion() {
        let f = close_run::portfolio_fixture();
        close_run::register_bank(&f, "OPERATING", "1000");
        let statement = statement_csv("95.00");
        let args = [
            "--draft",
            "march",
            "--bank-format",
            "csv",
            "--instrument",
            "OPERATING",
        ];
        let missing = preview(&f, &args, &statement, 3);
        assert!(!missing.render().contains("SALE-1"));
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        ok(&f.book, &["draft", "new", "april", "--as", "preparer"]);
        let at = head(&f.book);
        let response = preview(&f, &args, &statement, 0);
        let opening = data(&response);
        assert_eq!(text(&response, "event"), "bank_draft_matches_proposed");
        assert_eq!(integer(opening, "known_at"), at);
        assert_eq!(integer(opening, "rehearsal_known_at"), at);
        assert!(rows(opening, "draft_entries").is_empty());
        assert_eq!(integer(opening, "unmatched_count"), 3);
        assert_eq!(text(opening, "closing_difference"), "95.00 USD");
        assert_eq!(
            opening.get("closing_difference"),
            opening.get("trunk_closing_difference")
        );
        assert_eq!(
            opening.get("book_closing_balance"),
            opening.get("trunk_closing_balance")
        );
        assert!(rows(opening, "proposals").iter().all(|line| {
            text(line, "status") == "unmatched"
                && line.get("confirmation_command") == Some(&Json::Null)
        }));
        let mut sibling = args;
        sibling[1] = "april";
        let other = preview(&f, &sibling, &statement, 0);
        assert_eq!(
            opening.get("manifest_oid"),
            data(&other).get("manifest_oid")
        );
        assert_ne!(
            opening.get("source_digest"),
            data(&other).get("source_digest")
        );
        assert_ne!(
            rows(opening, "proposals")[0].get("proposal_digest"),
            rows(data(&other), "proposals")[0].get("proposal_digest")
        );
        assert_eq!(head(&f.book), at);

        let retained = f.import("march.csv", "csv", &statement);
        let manifest = text(data(&retained), "manifest_oid");
        assert_eq!(manifest, text(opening, "manifest_oid"));
        let review = [
            "bank",
            "match",
            "--import",
            manifest,
            "--draft",
            "march",
            "--instrument",
            "OPERATING",
        ];
        let before_plan = head(&f.book);
        let baseline = ok_privileged(&f.book, &review);
        let digest = text(data(&baseline), "source_digest");
        assert_ne!(digest, text(opening, "source_digest"));
        assert_eq!(integer(data(&baseline), "known_at"), before_plan);
        assert_eq!(integer(data(&baseline), "unmatched_count"), 3);
        assert!(rows(data(&baseline), "draft_entries").is_empty());
        assert_eq!(head(&f.book), before_plan);
        let sale = plan(&f, "march", "first", "150.00", "SALE-1");
        let after_plan = head(&f.book);
        let current = ok_privileged(&f.book, &review);
        assert_ne!(text(data(&current), "source_digest"), digest);
        assert_eq!(text(data(&current), "closing_difference"), "-55.00 USD");
        assert_eq!(
            text(
                rows(data(&current), "proposals")[0]
                    .get("entry_ref")
                    .unwrap(),
                "vid"
            ),
            sale
        );
        let seq = before_plan.to_string();
        let mut historical = review.to_vec();
        historical.extend(["--as-known-at", &seq]);
        assert_eq!(data(&ok_privileged(&f.book, &historical)), data(&baseline));
        let (rc, refused) = run(
            &f.book,
            &[
                "draft",
                "promote",
                "march",
                "--expect-source",
                digest,
                "--as",
                "controller",
                "--yes",
            ],
        );
        assert_eq!(rc, 6, "{refused:?}");
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-034");
        assert_eq!(head(&f.book), after_plan);
    }

    #[test]
    fn supplied_review_replays_the_selected_mapping_plans_and_exact_bytes() {
        let f = close_run::portfolio_fixture();
        let unmapped = head(&f.book).to_string();
        close_run::register_bank(&f, "OPERATING", "1000");
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        let statement = statement_csv("95.00");
        let args = [
            "--draft",
            "march",
            "--bank-format",
            "csv",
            "--instrument",
            "OPERATING",
        ];
        let initial = preview(&f, &args, &statement, 0);
        let manifest = text(data(&initial), "manifest_oid");
        let opening = integer(data(&initial), "known_at").to_string();
        plan(&f, "march", "sale", "150.00", "SALE-1");
        let planned = preview(&f, &args, &statement, 0);
        let prefix = integer(data(&planned), "known_at").to_string();
        assert_ne!(prefix, opening);
        assert_eq!(integer(data(&planned), "proposed_count"), 1);
        let repeat = |seq: &str, oid: &str, bytes: &str, rc| {
            let mut pinned = args.to_vec();
            pinned.extend(["--as-known-at", seq, "--expect-manifest", oid]);
            preview(&f, &pinned, bytes, rc)
        };
        assert_eq!(
            data(&repeat("HEAD", manifest, &statement, 0)),
            data(&planned)
        );
        plan(&f, "march", "later", "7.00", "OTHER");
        close_run::register_bank(&f, "DUPLICATE", "1000");
        let now = head(&f.book);
        // These must resolve the instrument before parsing the invalid source.
        for seq in [unmapped.as_str(), "HEAD"] {
            let refused = repeat(seq, manifest, "broken", 3);
            assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-004");
        }
        for (seq, original) in [(&opening, &initial), (&prefix, &planned)] {
            let replay = repeat(seq, &format!("D:{manifest}"), &statement, 0);
            assert_eq!(replay.get("coordinate"), original.get("coordinate"));
            assert_eq!(data(&replay), data(original));
        }
        let changed = statement.replace("Customer", "Unreviewed");
        let refused = repeat(&prefix, manifest, &changed, 6);
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-032");
        assert!(!refused.render().contains("Unreviewed"));
        assert!(!refused.render().contains("SALE-1"));
        let wrong = repeat(&prefix, &"ab".repeat(32), &statement, 6);
        assert_eq!(text(data(&wrong), "refusal_id"), "FA-REF-032");
        repeat(&prefix, "bad", &statement, 2);
        let future = repeat(&(now + 1).to_string(), manifest, "broken", 3);
        assert!(future.render().contains("future native prefix"));
        assert_eq!(future.get("coordinate"), Some(&Json::Null));
        assert_eq!(head(&f.book), now);
    }

    #[test]
    fn forensic_intake_replays_the_original_statement_on_an_issued_agent_draft() {
        fn argv<'a>(object: &'a Json, key: &str) -> Vec<&'a str> {
            rows(object, key)
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect()
        }
        let f = close_run::portfolio_fixture();
        let instrument = close_run::register_bank(&f, "OPERATING", "1000");
        let wire = f.post("wire", "2026-03-05", "debit", "125.00", "WIRE-125");
        let wire_id = text(data(&wire), "vid");
        let token = f.dir.join("reviewer.token");
        let token = token.to_str().unwrap();
        let mut issue = vec![
            "capability",
            "issue",
            "--holder",
            "statement-reviewer",
            "--profile",
            "agent",
            "--grant",
            "issue_capability",
            "--out",
            token,
        ];
        for op in ["read", "post", "reconcile"] {
            issue.extend(["--op", op, "--grant", op]);
        }
        ok(&f.book, &issue);
        ok(&f.book, &["--token", token, "draft", "new", "march"]);
        let statement = f.file(
            "bank feed.qfx",
            concat!(
                "<OFX><TRNUID>1</TRNUID><CURDEF>USD</CURDEF><ACCTID>CHECKING</ACCTID>",
                "<OPENBAL>0.00</OPENBAL>\r\n",
                "<STMTTRN><DTPOSTED>2026-03-05</DTPOSTED><TRNAMT>125.00</TRNAMT>",
                "<FITID>WIRE-125</FITID><NAME>Customer</NAME></STMTTRN>",
                "<LEDGERBAL><BALAMT>125.00</BALAMT><DTASOF>2026-03-31</DTASOF></LEDGERBAL></OFX>"
            ),
        );
        let invoke = |cmd: &mut Command, expected: i32| {
            let output = cmd
                .env_remove("FA_BOOK")
                .env_remove("FA_TOKEN")
                .output()
                .unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(!stdout.contains(token));
            assert!(
                output.stderr.is_empty(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.status.code(), Some(expected), "{stdout}");
            json::parse(stdout.trim()).unwrap()
        };
        let scripts = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts")
            .canonicalize()
            .unwrap();
        let inventory = invoke(
            Command::new("python3")
                .arg("-B")
                .arg(scripts.join("forensic_intake.py"))
                .arg(&statement),
            0,
        );
        let input = &rows(&inventory, "files")[0];
        let action = input.get("bank_preview").unwrap();
        let preview_source = |path: &str, action: &Json, selector: &[&str], expected| {
            let prefix = rows(action, "argv_prefix");
            assert!(Path::new(prefix[0].as_str().unwrap()).is_absolute());
            assert_eq!(prefix[1].as_str(), Some("-B"));
            let driver = scripts.join("forensic_book.py");
            assert_eq!(prefix[2].as_str(), driver.to_str());
            assert_eq!(prefix[3].as_str(), Some(path));
            let mut cmd = Command::new("python3");
            cmd.arg("-B")
                .arg(driver)
                .arg(path)
                .args(prefix[4..].iter().map(|v| v.as_str().unwrap()))
                .args(["--fa", env!("CARGO_BIN_EXE_fa"), "--book"])
                .arg(&f.book)
                .args(["--token", token])
                .args(selector);
            invoke(&mut cmd, expected)
        };
        let preview = |action: &Json, selector: &[&str], expected| {
            preview_source(&statement, action, selector, expected)
        };
        let select = ["--draft", "march", "--instrument", "OPERATING"];
        let before = head(&f.book);
        let first = preview(action, &select, 0);
        assert_eq!(text(&first, "event"), "analysis_bank_preview");
        let source = first.get("source").unwrap();
        assert_eq!(text(source, "sha256"), text(input, "sha256"));
        assert_eq!(text(source, "bank_format"), "ofx");
        let native = first.get("native").unwrap();
        assert_eq!(text(native, "instrument_ref"), instrument);
        assert_eq!(text(native, "continuity"), "unretained_preview");
        assert_eq!(integer(native, "proposed_count"), 1);
        assert_eq!(text(native, "closing_difference"), "0.00 USD");
        assert_eq!(head(&f.book) - before, access_events_since(&f.book, before));
        let later = f.post("later", "2026-03-07", "credit", "5.00", "OTHER");
        let later_id = text(data(&later), "vid");
        let replay = first.get("replay").unwrap();
        let page = preview(replay, &["--bank-page", "proposals"], 0);
        assert_eq!(page.get("native"), Some(native));
        assert_eq!(text(&page, "review_sha256"), text(&first, "review_sha256"));
        let line = &rows(page.get("page").unwrap(), "rows")[0];
        assert_eq!(text(line, "amount"), "125.00 USD");
        assert_eq!(text(line, "status"), "proposed");
        assert_eq!(line.get("confirmation_command"), Some(&Json::Null));
        assert_eq!(
            text(line.get("reference").unwrap(), "untrusted_content"),
            "WIRE-125"
        );
        assert_eq!(text(line, "entry_scope"), "posted");
        let selector = argv(line, "entry_selector_argv");
        let traced = preview(replay, &selector, 0);
        assert_eq!(text(&traced, "event"), "analysis_bank_entry");
        assert_eq!(traced.get("review_sha256"), first.get("review_sha256"));
        let at = integer(native, "known_at");
        assert_eq!(integer(traced.get("coordinate").unwrap(), "known_at"), at);
        let posted = traced.get("entry").unwrap();
        assert_eq!(text(posted, "vid"), wire_id);
        assert_eq!(
            posted.get("entry_digest"),
            line.get("entry_ref").unwrap().get("entry_digest")
        );
        assert_eq!(integer(traced.get("selection").unwrap(), "leg_ordinal"), 0);
        let legs = rows(posted, "legs");
        assert_eq!(legs.len(), 2);
        assert_eq!(text(&legs[0], "side"), "debit");
        assert_eq!(text(&legs[0], "amount"), "125.00 USD");
        assert_eq!(text(&legs[1], "account"), "4000");
        assert_eq!(
            text(&rows(posted, "evidence")[0], "document_oid"),
            f.evidence
        );
        assert!(!traced.render().contains(later_id));
        let current = preview(action, &select, 0);
        assert_ne!(current.get("review_sha256"), first.get("review_sha256"));
        let latest = current.get("replay").unwrap();
        assert_eq!(text(&preview(latest, &selector, 8), "event"), "error");
        let outstanding = preview(latest, &["--bank-page", "outstanding"], 0);
        let extra = &rows(outstanding.get("page").unwrap(), "rows")[0];
        let credit = preview(latest, &argv(extra, "entry_selector_argv"), 0);
        assert_eq!(text(credit.get("entry").unwrap(), "vid"), later_id);
        assert_eq!(
            text(credit.get("selection").unwrap(), "section"),
            "outstanding"
        );
        let (rc, missing) = run_privileged(
            &f.book,
            &["bank", "match", "--import", text(native, "manifest_oid")],
        );
        assert_eq!(rc, 3);
        assert_eq!(text(data(&missing), "refusal_id"), "FA-REF-081");
        f.file("bank feed.qfx", "<OFX>changed</OFX>");
        assert_eq!(text(&preview(replay, &[], 8), "event"), "error");

        // A bank download with a multiline payee has different CSV ordinals
        // and physical row numbers. The same two postings remain on the book.
        let download = f.dir.join("march evidence");
        std::fs::create_dir(&download).unwrap();
        let download = download.to_str().unwrap();
        f.file(
            "march evidence/bank.csv",
            concat!(
                "Booking Date;Value Date;Payee;Reference;Amount;Currency;Running Balance\r\n",
                "05/03/2026;06/03/2026;\"First\r\nCustomer\";WIRE-125;125,00;USD;125,00\r\n",
                "07/03/2026;07/03/2026;;OTHER;-5,00;USD;120,00\r\n"
            ),
        );
        f.file(
            "march evidence/ledger.csv",
            concat!(
                "Journal ID,Date,Account,Amount,Currency,Reference\n",
                "SALE,2026-03-05,1000,125.00,USD,WIRE-125\n",
                "SALE,2026-03-05,4000,-125.00,USD,WIRE-125\n",
                "SECOND,2026-03-05,1000,125.00,USD,WIRE-125\n",
                "SECOND,2026-03-05,4000,-125.00,USD,WIRE-125\n",
                "FEE,2026-03-07,1000,-5.00,USD,DIFFERENT\n",
                "FEE,2026-03-07,5000,5.00,USD,DIFFERENT\n",
                "PART-A,2026-03-06,1000,-3.00,USD,OTHER\n",
                "PART-A,2026-03-06,5000,3.00,USD,OTHER\n",
                "PART-B,2026-03-08,1000,-2.00,USD,OTHER\n",
                "PART-B,2026-03-08,5000,2.00,USD,OTHER\n"
            ),
        );
        let inventory = invoke(
            Command::new("python3")
                .arg("-B")
                .arg(scripts.join("forensic_intake.py"))
                .arg(download)
                .args([
                    "--cash-account=1000",
                    "--bank-decimal=comma",
                    "--bank-positive=credit",
                    "--date-order=DMY",
                ]),
            0,
        );
        let input = &rows(&inventory, "files")[0];
        let layout = input.get("bank_layout").unwrap();
        let controls = r#"{"instrument_id":"CHECKING","sequence_number":1,"currency":"USD","statement_date":"2026-03-31","opening_balance":"0,00","closing_balance":"120,00"}"#;
        let before = head(&f.book);
        let select_download = [
            "--draft",
            "march",
            "--instrument",
            "OPERATING",
            "--statement",
            controls,
        ];
        let review = preview_source(download, layout, &select_download, 0);
        let between = head(&f.book);
        assert_eq!(between - before, 1);
        assert_eq!(access_events_since(&f.book, before), 1);
        assert_eq!(integer(review.get("native").unwrap(), "proposed_count"), 2);
        assert_eq!(
            text(review.get("source").unwrap(), "sha256"),
            text(input, "sha256")
        );
        // The agent knows the booking date convention. The balance transition
        // across the multiline payee can suggest a sign but cannot authorize it.
        let scan = |choice: &str, defaults: &[&str]| {
            invoke(
                Command::new("python3")
                    .arg("-B")
                    .arg(scripts.join("forensic_intake.py"))
                    .arg(download)
                    .args(["--cash-account=1000", "--columns", choice])
                    .args(defaults),
                0,
            )
        };
        let dates = format!(
            r#"{{"sha256":"{}","table":"delimited","fields":{{}},"options":{{"date_order":"DMY"}}}}"#,
            text(input, "sha256")
        );
        let partial = scan(&dates, &[]);
        let bank = &rows(&partial, "files")[0];
        assert!(bank.get("bank_layout").is_none());
        let table = &rows(bank, "tables")[0];
        let check = table.get("direction_check").unwrap();
        assert_eq!(integer(check, "previous_row"), 2);
        assert_eq!(integer(check, "row"), 4);
        assert_eq!(text(check, "bank_positive"), "credit");
        assert_eq!(text(check, "bank_decimal"), "comma");
        let confirmed = scan(
            &table.get("columns_template").unwrap().render(),
            &[
                "--date-order=MDY",
                "--bank-positive=debit",
                "--bank-decimal=dot",
            ],
        );
        let scoped = rows(&confirmed, "files")[0].get("bank_layout").unwrap();
        let repeated = preview_source(download, scoped, &select_download, 0);
        // The layout pin includes the interpretation, including how it was
        // supplied. The effective parser and every source fact must agree.
        assert_eq!(scoped.get("layout"), layout.get("layout"));
        let original = review.get("source").unwrap();
        let checked = repeated.get("source").unwrap();
        for key in [
            "bank_format",
            "path",
            "sha256",
            "rows_sha256",
            "statement_sha256",
        ] {
            assert_eq!(text(checked, key), text(original, key), "{key}");
        }
        let pin = "layout_sha256";
        assert_eq!(text(checked, pin), text(scoped, pin));
        assert_eq!(text(original, pin), text(layout, pin));
        assert_ne!(text(checked, pin), text(original, pin));
        // Each bound preview records an AccessEvent. Check both coordinates
        // and replay the second digest at its own prefix before comparing
        // the remaining statement, account and reconciliation fields.
        let a = review.get("native").unwrap();
        let b = repeated.get("native").unwrap();
        assert_eq!(head(&f.book) - between, 1);
        assert_eq!(access_events_since(&f.book, between), 1);
        assert_eq!(integer(b, "known_at"), integer(a, "known_at") + 1);
        assert_eq!(integer(a, "rehearsal_known_at"), integer(a, "known_at"));
        assert_eq!(integer(b, "rehearsal_known_at"), integer(b, "known_at"));
        assert_ne!(text(a, "source_digest"), text(b, "source_digest"));
        let pinned = preview_source(
            download,
            repeated.get("replay").unwrap(),
            &["--statement", controls],
            0,
        );
        assert_eq!(pinned.get("native"), Some(b));
        assert_eq!(pinned.get("review_sha256"), repeated.get("review_sha256"));
        let facts = |native: &Json| {
            let Json::Obj(mut fields) = native.clone() else {
                panic!("expected a native review object");
            };
            fields.retain(|(key, _)| {
                !matches!(
                    key.as_str(),
                    "known_at" | "rehearsal_known_at" | "source_digest"
                )
            });
            fields
        };
        assert_eq!(facts(a), facts(b));
        assert_ne!(repeated.get("review_sha256"), review.get("review_sha256"));
        assert_eq!(head(&f.book) - before, access_events_since(&f.book, before));
        let replay = review.get("replay").unwrap();
        assert!(!replay.render().contains("CHECKING"));
        let page = preview_source(
            download,
            replay,
            &["--statement", controls, "--bank-page", "proposals"],
            0,
        );
        assert_eq!(page.get("review_sha256"), review.get("review_sha256"));
        let proposals = rows(page.get("page").unwrap(), "rows");
        assert_eq!(integer(&proposals[0], "source_row"), 2);
        assert_eq!(text(&proposals[0], "value_date"), "2026-03-06");
        assert_eq!(integer(&proposals[1], "source_row"), 4);
        assert_eq!(text(&proposals[1], "direction"), "outflow");
        assert_eq!(text(&proposals[1], "amount"), "5.00 USD");
        assert_eq!(text(&proposals[1], "status"), "proposed");
        let mut follow = vec!["--statement", controls];
        follow.extend(argv(&proposals[1], "entry_selector_argv"));
        let traced = preview_source(download, replay, &follow, 0);
        let selected = traced.get("selection").unwrap();
        assert_eq!(integer(selected, "source_row"), 4);
        assert_eq!(integer(selected, "line_ordinal"), 2);
        assert_eq!(text(selected, "status"), "proposed");
        assert_eq!(text(selected, "local_status"), "conflict");
        let fee = traced.get("entry").unwrap();
        assert_eq!(text(fee, "vid"), later_id);
        assert_eq!(text(&rows(fee, "legs")[0], "side"), "credit");
        assert_eq!(text(&rows(fee, "legs")[1], "account"), "6000");
        let local = proposals[1].get("local_cash_review").unwrap();
        assert_eq!(text(local, "status"), "conflict");
        let prefix = rows(&page, "read_argv");
        assert_eq!(
            prefix[2].as_str(),
            scripts.join("forensic_intake.py").to_str()
        );
        assert_eq!(prefix[3].as_str(), Some(download));
        let read = |decision: &Json, key: &str| {
            invoke(
                Command::new("python3")
                    .arg("-B")
                    .arg(scripts.join("forensic_intake.py"))
                    .arg(download)
                    .args(prefix[4..].iter().map(|v| v.as_str().unwrap()))
                    .args(argv(decision, key)),
                0,
            )
        };
        let competing = proposals[0].get("local_cash_review").unwrap();
        assert_eq!(text(competing, "status"), "ambiguous");
        assert!(competing.get("selector_argv").is_none());
        let group = read(competing, "group_selector_argv");
        assert_eq!(text(&group, "event"), "forensic_cash_group");
        let peers = rows(&group, "movements");
        assert_eq!(peers.len(), 3);
        assert_eq!(text(&peers[1], "entry_id"), "SALE");
        assert_eq!(text(&peers[2], "entry_id"), "SECOND");
        // The native proposal, same-day local conflict and exact reference
        // lead to three different results. None authorizes confirmation.
        let split = read(local, "reference_selector_argv");
        assert_eq!(text(&split, "event"), "forensic_cash_reference");
        assert_eq!(split.get("read_argv"), page.get("read_argv"));
        let parts = rows(&split, "movements");
        assert_eq!(parts.len(), 3);
        assert_eq!(integer(&parts[0], "row"), 4);
        assert_eq!(text(&parts[1], "entry_id"), "PART-A");
        assert_eq!(text(&parts[2], "entry_id"), "PART-B");
        let group = split.get("group").unwrap();
        assert_eq!(text(group, "reference"), "OTHER");
        let usd = group.get("by_unit").unwrap().get("USD").unwrap();
        assert_eq!(text(usd, "bank_minus_ledger_minor"), "0");
        assert_eq!(text(usd.get("ledger").unwrap(), "outflows_minor"), "500");
        assert_eq!(
            text(split.get("sources").unwrap(), "bank.csv"),
            text(input, "sha256")
        );
        assert_eq!(proposals[1].get("confirmation_command"), Some(&Json::Null));
        let entry = read(local, "selector_argv");
        assert_eq!(text(&entry, "entry_id"), "FEE");
        assert_eq!(rows(&rows(&entry, "groups")[0], "legs").len(), 2);
        assert_eq!(
            text(entry.get("sources").unwrap(), "bank.csv"),
            text(input, "sha256")
        );
        assert_eq!(head(&f.book) - before, access_events_since(&f.book, before));

        // A later correction must not appear in either historical read.
        ok(&f.book, &["reverse", later_id, "--reason", "WrongAmount"]);
        let current = ok(&f.book, &["explain", "entry", later_id]);
        assert_eq!(rows(data(&current), "superseded_by").len(), 1);
        let before = head(&f.book);
        assert_eq!(preview_source(download, replay, &follow, 0), traced);
        assert!(rows(fee, "superseded_by").is_empty());
        let mut lineage = vec!["--token", token];
        lineage.extend(argv(&traced, "lineage_argv"));
        assert_eq!(lineage.pop(), Some("--json"));
        let history = ok(&f.book, &lineage);
        assert_eq!(text(&history, "event"), "lineage_explained");
        assert_eq!(text(data(&history), "query_entry"), later_id);
        assert_eq!(rows(data(&history), "steps").len(), 1);
        assert_eq!(
            integer(data(&history), "known_at"),
            integer(review.get("native").unwrap(), "known_at")
        );
        assert_eq!(head(&f.book) - before, access_events_since(&f.book, before));
    }

    #[test]
    fn supplied_statement_compares_two_drafts_without_intake_or_confirmation() {
        let f = close_run::portfolio_fixture();
        let bank = close_run::register_bank(&f, "OPERATING", "1000");
        for name in ["march", "other"] {
            ok(&f.book, &["draft", "new", name, "--as", "preparer"]);
        }
        let sale = plan(&f, "march", "sale", "150.00", "SALE-1");
        let other = plan(&f, "other", "another", "7.00", "OTHER");
        let before = head(&f.book);
        let statement = statement_csv("95.00");
        let args = [
            "--draft",
            "march",
            "--bank-format",
            "csv",
            "--instrument",
            "OPERATING",
        ];
        let first = preview(&f, &args, &statement, 0);
        assert_eq!(text(&first, "event"), "bank_draft_matches_proposed");
        let report = data(&first);
        assert_eq!(text(report, "instrument_ref"), bank);
        assert_eq!(text(report, "continuity"), "unretained_preview");
        assert_eq!(integer(report, "known_at"), before);
        assert_eq!(integer(report, "proposed_count"), 1);
        assert_eq!(integer(report, "unmatched_count"), 2);
        assert_eq!(text(report, "trunk_closing_difference"), "95.00 USD");
        assert_eq!(text(report, "closing_difference"), "-55.00 USD");
        let lines = rows(report, "proposals");
        assert_eq!(text(lines[0].get("entry_ref").unwrap(), "vid"), sale);
        for field in ["counterparty", "reference"] {
            let tagged = lines[0].get(field).unwrap();
            assert_eq!(
                text(tagged, "source"),
                format!("preview:{}", text(&lines[0], "line_document_oid"))
            );
            assert!(!text(tagged, "untrusted_content").is_empty());
        }
        assert!(
            lines
                .iter()
                .all(|line| line.get("confirmation_command") == Some(&Json::Null))
        );
        assert!(!first.render().contains(&other));
        assert_eq!(data(&preview(&f, &args, &statement, 0)), report);
        let mut sibling = args;
        sibling[1] = "other";
        let different = preview(&f, &sibling, &statement, 0);
        assert_eq!(integer(data(&different), "proposed_count"), 0);
        assert!(!different.render().contains(&sale));
        assert_ne!(
            data(&different).get("source_digest"),
            report.get("source_digest")
        );
        let changed = preview(&f, &args, &statement.replace("Customer", "Different"), 0);
        assert_ne!(
            data(&changed).get("manifest_oid"),
            report.get("manifest_oid")
        );
        assert_ne!(
            rows(data(&changed), "proposals")[0].get("proposal_digest"),
            lines[0].get("proposal_digest")
        );
        let manifest = text(report, "manifest_oid");
        let (rc, missing) = run_privileged(&f.book, &["bank", "match", "--import", manifest]);
        assert_eq!(rc, 3, "{}", missing.render());
        assert_eq!(text(data(&missing), "refusal_id"), "FA-REF-081");
        let mut excessive = args.to_vec();
        excessive.extend(["--date-window", "2147483648"]);
        let refused = preview(&f, &excessive, "malformed", 2);
        assert!(refused.render().contains("--date-window must be"));
        let changed_path = f.file("changed.csv", &statement.replace("Customer", "Different"));
        let (rc, conflict) = run(
            &f.book,
            &[
                "bank",
                "import",
                &changed_path,
                "--bank-format",
                "csv",
                "--instrument",
                "OPERATING",
                "--expect-manifest",
                manifest,
            ],
        );
        assert_eq!(rc, 6, "{}", conflict.render());
        assert_eq!(text(data(&conflict), "refusal_id"), "FA-REF-032");
        assert!(!conflict.render().contains("Different"));
        assert_eq!(head(&f.book), before);
        for flag in [
            "--import",
            "--as-known-at",
            "--bank-format",
            "--expect-manifest",
        ] {
            let mut mixed = args.to_vec();
            mixed.extend([flag, manifest]);
            preview(&f, &mixed, "", 2);
        }
        let mut absent = args;
        absent[5] = "UNKNOWN";
        let denied = preview(&f, &absent, "broken", 3);
        assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-004");
        let limit = fa_registry::evidence_policy::EvidencePolicy::embedded()
            .unwrap()
            .max_document_bytes;
        let oversized = "x".repeat(usize::try_from(limit).unwrap() + 1);
        let refused = preview(&f, &args, &oversized, 2);
        assert!(
            refused
                .render()
                .contains(&format!("document input budget of {limit} bytes"))
        );
        let unbalanced = preview(&f, &args, &statement_csv("96.00"), 2);
        assert_eq!(text(data(&unbalanced), "refusal_id"), "FA-REF-083");
        assert!(text(data(&unbalanced), "message").contains("computed 9500"));
        let currency = preview(&f, &args, &statement.replace("USD", "EUR"), 3);
        assert_eq!(text(data(&currency), "refusal_id"), "FA-REF-003");
        assert_eq!(head(&f.book), before);
        let imported = f.import("original.csv", "csv", &statement);
        assert_eq!(
            data(&imported).get("manifest_oid"),
            report.get("manifest_oid")
        );
        assert_eq!(
            data(&imported).get("already_recorded"),
            Some(&Json::Bool(false))
        );
        let after = head(&f.book);
        let original = f.dir.join("original.csv");
        let mut retry = vec![
            "bank",
            "import",
            original.to_str().unwrap(),
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--expect-manifest",
            text(data(&changed), "manifest_oid"),
        ];
        let (rc, conflict) = run(&f.book, &retry);
        assert_eq!(rc, 6, "{}", conflict.render());
        assert_eq!(text(data(&conflict), "refusal_id"), "FA-REF-032");
        retry[8] = manifest;
        let exact = ok(&f.book, &retry);
        assert_eq!(
            data(&exact).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        assert_eq!(
            text(data(&exact), "receipt_hash"),
            text(data(&imported), "receipt_hash")
        );
        retry.extend(["--expect-manifest", manifest]);
        assert_eq!(run(&f.book, &retry).0, 2);
        assert_eq!(head(&f.book), after);
        let retained = ok_privileged(
            &f.book,
            &[
                "bank",
                "match",
                "--import",
                manifest,
                "--draft",
                "march",
                "--instrument",
                "OPERATING",
            ],
        );
        let again = preview(&f, &args, &statement, 0);
        let retained_line = &rows(data(&retained), "proposals")[0];
        let supplied_line = &rows(data(&again), "proposals")[0];
        for field in ["counterparty", "reference"] {
            assert_eq!(
                text(retained_line.get(field).unwrap(), "source"),
                format!("D:{}", text(retained_line, "line_document_oid"))
            );
            assert_eq!(
                text(supplied_line.get(field).unwrap(), "source"),
                format!("preview:{}", text(retained_line, "line_document_oid"))
            );
        }
        assert_eq!(
            data(&again).get("source_digest"),
            data(&retained).get("source_digest")
        );
        assert_eq!(
            data(&again).get("manifest_oid"),
            data(&retained).get("manifest_oid")
        );
        assert_ne!(
            rows(data(&again), "proposals")[0].get("proposal_digest"),
            rows(data(&retained), "proposals")[0].get("proposal_digest")
        );
        assert_eq!(head(&f.book), after);
    }

    #[test]
    fn custom_csv_preview_pins_the_interpretation_before_import_and_retry() {
        use super::csv_layout::{LAYOUT, SOURCE};
        let f = close_run::portfolio_fixture();
        close_run::register_bank(&f, "OPERATING", "1000");
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        let sale = plan(&f, "march", "sale", "150.00", "SALE-1");
        let before = head(&f.book);
        let file = f.file("download.csv", SOURCE);
        let declaration = f.file("layout.json", LAYOUT);
        let args = [
            "--draft",
            "march",
            "--instrument",
            "OPERATING",
            "--bank-format",
            "csv",
            "--layout",
            LAYOUT,
        ];
        let reviewed = preview(&f, &args, SOURCE, 0);
        let manifest = text(data(&reviewed), "manifest_oid");
        let lines = rows(data(&reviewed), "proposals");
        assert_eq!(lines.len(), 2);
        assert_eq!(text(lines[0].get("entry_ref").unwrap(), "vid"), sale);
        assert_eq!(text(data(&reviewed), "closing_difference"), "-50.00 USD");
        let mut invalid = args;
        invalid[7] = &declaration;
        let path = preview(&f, &invalid, "", 2);
        assert!(path.render().contains("inline JSON"));
        invalid = args;
        invalid[5] = "ofx";
        preview(&f, &invalid, "", 2);
        invalid = args;
        invalid[7] = "{}";
        assert!(
            preview(&f, &invalid, "", 2)
                .render()
                .contains("bank CSV layout")
        );

        let changed = LAYOUT.replace("download-v1", "download-v2");
        let mut other = args;
        other[7] = &changed;
        let alternate = preview(&f, &other, SOURCE, 0);
        let other_manifest = text(data(&alternate), "manifest_oid");
        assert_ne!(manifest, other_manifest);
        let mut pinned = other.to_vec();
        pinned.extend(["--as-known-at", "HEAD", "--expect-manifest", manifest]);
        let conflict = preview(&f, &pinned, SOURCE, 6);
        assert_eq!(text(data(&conflict), "refusal_id"), "FA-REF-032");
        assert_eq!(head(&f.book), before);
        assert_eq!(
            data(&reviewed).get("statement_oid"),
            data(&alternate).get("statement_oid")
        );
        assert_eq!(
            data(&reviewed).get("source_digest"),
            data(&alternate).get("source_digest")
        );
        assert_ne!(
            lines[0].get("proposal_digest"),
            rows(data(&alternate), "proposals")[0].get("proposal_digest")
        );
        let import = |layout: &str, expected: &str| {
            run(
                &f.book,
                &[
                    "bank",
                    "import",
                    &file,
                    "--bank-format",
                    "csv",
                    "--instrument",
                    "OPERATING",
                    "--layout",
                    layout,
                    "--expect-manifest",
                    expected,
                ],
            )
        };
        let (rc, mismatch) = import(&changed, manifest);
        assert_eq!(rc, 6, "{}", mismatch.render());
        assert_eq!(text(data(&mismatch), "refusal_id"), "FA-REF-032");
        assert_eq!(import(LAYOUT, "bad").0, 2);
        assert_eq!(head(&f.book), before);

        let (rc, first) = import(&declaration, manifest);
        assert_eq!(rc, 0, "{}", first.render());
        assert_eq!(text(data(&first), "manifest_oid"), manifest);
        assert_eq!(
            data(&first).get("already_recorded"),
            Some(&Json::Bool(false))
        );
        let (rc, conflict) = import(LAYOUT, other_manifest);
        assert_eq!(rc, 6, "{}", conflict.render());
        assert_eq!(text(data(&conflict), "refusal_id"), "FA-REF-032");
        let (rc, again) = import(LAYOUT, manifest);
        assert_eq!(rc, 0, "{}", again.render());
        assert_eq!(
            data(&again).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        assert_eq!(
            text(data(&again), "receipt_hash"),
            text(data(&first), "receipt_hash")
        );
        assert_eq!(
            run_privileged(
                &f.book,
                &["bank", "match", "--import", manifest, "--layout", LAYOUT]
            )
            .0,
            2
        );
        assert_eq!(head(&f.book), before + 1);
    }

    #[test]
    fn supplied_bytes_do_not_authorize_a_retained_claim_even_for_the_same_manifest() {
        let f = close_run::portfolio_fixture();
        close_run::register_bank(&f, "OPERATING", "1000");
        f.post("sale", "2026-03-05", "debit", "150.00", "SALE-1");
        let statement = statement_csv("95.00");
        let imported = f.import("claimed.csv", "csv", &statement);
        let manifest = text(data(&imported), "manifest_oid");
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        plan(&f, "march", "extra", "7.00", "OTHER");
        let native = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
        confirm_selection(&f.book, &confirmation_args(&native, 0, "reviewer"));
        let at = head(&f.book);
        let mut args = vec![
            "--draft",
            "march",
            "--bank-format",
            "csv",
            "--instrument",
            "OPERATING",
        ];
        let denied = preview(&f, &args, &statement, 3);
        assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-142");
        assert!(!denied.render().contains("SALE-1"));
        let at_str = at.to_string();
        let mut replay = args.clone();
        replay.extend(["--as-known-at", &at_str, "--expect-manifest", manifest]);
        let denied = preview(&f, &replay, &statement, 3);
        assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-142");
        assert!(!denied.render().contains("SALE-1"));
        args.extend(["--grant", "privileged"]);
        let admitted = preview(&f, &args, &statement, 0);
        assert_eq!(text(data(&admitted), "manifest_oid"), manifest);
        assert_eq!(integer(data(&admitted), "confirmed_count"), 1);
        assert_eq!(integer(data(&admitted), "proposed_count"), 0);
        assert_eq!(head(&f.book), at);
    }

    fn plan(f: &Fixture, draft: &str, key: &str, amount: &str, reference: &str) -> String {
        let file = f.file(
            &format!("{key}.json"),
            &format!(
                r#"{{"class":"Original","effective_date":"2026-03-05","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD","memo":"{reference}"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
            ),
        );
        let planned = ok(
            &f.book,
            &[
                "post",
                "--draft",
                draft,
                "--intent",
                &file,
                "--evidence",
                &f.evidence,
                "--as",
                "preparer",
            ],
        );
        text(data(&planned), "entry").into()
    }

    #[test]
    fn owner_can_validate_all_plans_without_adding_an_intent_or_changing_trunk() {
        let f = close_run::portfolio_fixture();
        let args = ["draft", "plan", "march", "--as", "preparer"];
        let trial = ["tb", "--period", "FY2026-P03"];
        f.post("seed", "2026-03-02", "debit", "29.00", "SEED");
        let before = ok(&f.book, &trial);
        assert!(!rows(data(&before), "rows").is_empty());
        let opened = ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        let start = head(&f.book);
        let empty = ok(&f.book, &args);
        assert_eq!(text(&empty, "event"), "draft_preview");
        assert_eq!(text(data(&empty), "draft"), text(data(&opened), "draft"));
        assert_eq!(integer(data(&empty), "member_count"), 0);
        assert_eq!(data(&empty).get("plan_digest"), Some(&Json::Null));
        assert_eq!(head(&f.book), start);

        plan(&f, "march", "sale", "150.00", "SALE-1");
        let first = ok(&f.book, &args);
        assert_eq!(integer(data(&first), "member_count"), 1);
        plan(&f, "march", "other", "7.00", "OTHER");
        let at = head(&f.book);
        let second = ok(&f.book, &args);
        assert_eq!(integer(data(&second), "member_count"), 2);
        assert_eq!(integer(data(&second), "snapshot_seq"), at);
        assert_eq!(integer(second.get("coordinate").unwrap(), "known_at"), at);
        let digest = text(data(&second), "plan_digest");
        assert_eq!(digest.len(), 64);
        assert_ne!(digest, text(data(&first), "plan_digest"));
        assert_eq!(data(&ok(&f.book, &args)), data(&second));
        let after = ok(&f.book, &trial);
        // Draft controls advance the journal prefix. Only those controls
        // moved it, and none of the balances or totals may have changed.
        assert_eq!(integer(data(&before), "known_at") + 3, at);
        assert_eq!(integer(data(&after), "known_at"), at);
        for key in ["rows", "unit_totals", "pending_unit_totals", "balanced"] {
            assert_eq!(data(&before).get(key), data(&after).get(key), "{key}");
        }
        let (exit, other) = run(&f.book, &["draft", "plan", "march", "--as", "someone-else"]);
        assert_eq!(exit, 7, "{other:?}");
        assert!(!other.render().contains(digest));
        for extra in [
            &["--event", "ignored"][..],
            &["--balancing", "0"],
            &["--description", "ignored"],
            &["--reason", "ignored"],
            &["--date", "2026-03-01"],
            &["--evidence", &f.evidence],
            &["--intent", "one", "--intent", "two"],
            &["--expect-source", digest],
            &["extra"],
        ] {
            let mut malformed = args.to_vec();
            malformed.extend_from_slice(extra);
            let (exit, reply) = run(&f.book, &malformed);
            assert_eq!(exit, 2, "{malformed:?}: {reply:?}");
        }
        assert_eq!(head(&f.book), at);
        ok(&f.book, &["draft", "discard", "march", "--as", "preparer"]);
        let closed = head(&f.book);
        let (exit, reply) = run(&f.book, &args);
        assert_eq!(exit, 3, "{reply:?}");
        assert_eq!(text(data(&reply), "refusal_id"), "FA-REF-158");
        assert_eq!(head(&f.book), closed);
    }

    fn march_camt_with_eighteen_posted_sales(f: &Fixture) -> (String, Vec<String>) {
        let mut statement = String::from(
            r#"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
<BkToCstmrStmt><Stmt><Id>March</Id><ElctrncSeqNb>1</ElctrncSeqNb>
<Acct><Id><IBAN>GB29NWBK60161331926819</IBAN></Id><Ccy>USD</Ccy></Acct>
<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">0.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-01</Dt></Dt></Bal>
<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">23.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-31</Dt></Dt></Bal>"#,
        );
        let mut expected = Vec::new();
        for i in 1..=20 {
            let reference = format!("SALE-{i}");
            let amount = match i {
                19 => "2.00",
                20 => "3.00",
                _ => "1.00",
            };
            if i <= 18 {
                let posted = f.post(&reference, "2026-03-05", "debit", amount, &reference);
                expected.push(text(data(&posted), "vid").to_owned());
            }
            statement.push_str(&format!(
                r#"<Ntry><Amt Ccy="USD">{amount}</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-03-05</Dt></BookgDt><ValDt><Dt>2026-03-05</Dt></ValDt><AcctSvcrRef>{reference}</AcctSvcrRef></Ntry>"#
            ));
        }
        statement.push_str("</Stmt></BkToCstmrStmt></Document>");
        (statement, expected)
    }

    #[test]
    fn retained_camt_review_distinguishes_eighteen_native_and_two_planned_cash_legs() {
        let f = Fixture::new();
        close_run::register_bank(&f, "OPERATING", "1000");
        let (statement, mut expected) = march_camt_with_eighteen_posted_sales(&f);
        let imported = f.import("march.xml", "camt053", &statement);
        let manifest = text(data(&imported), "manifest_oid");
        let native = ["bank", "match", "--import", manifest, "--date-window", "0"];
        for name in ["march-a", "march-b"] {
            ok(&f.book, &["draft", "new", name, "--as", "preparer"]);
        }
        expected.push(plan(&f, "march-a", "plan-19", "2.00", "SALE-19"));
        expected.push(plan(&f, "march-a", "plan-20", "3.00", "SALE-20"));
        let other = plan(&f, "march-b", "other-19", "2.00", "SALE-19");
        let at = head(&f.book);
        let review = |name: &str| {
            let mut args = native.to_vec();
            args.extend(["--draft", name]);
            ok_privileged(&f.book, &args)
        };
        let ordinary = ok_privileged(&f.book, &native);
        assert_eq!(integer(data(&ordinary), "proposed_count"), 18);
        assert_eq!(integer(data(&ordinary), "unmatched_count"), 2);
        let first = review("march-a");
        let a = data(&first);
        for result in [&ordinary, &first] {
            let actions = rows(result, "next_actions");
            assert_eq!(actions.len(), 1, "one posted example for 18 posted sales");
            assert_eq!(
                text(&actions[0], "command"),
                format!(
                    "fa explain entry E:{} --as-known-at {at} --json",
                    expected[0]
                )
            );
        }
        let supplied = preview(
            &f,
            &[
                "--draft",
                "march-a",
                "--instrument",
                "OPERATING",
                "--bank-format",
                "camt053",
                "--date-window",
                "0",
            ],
            &statement,
            0,
        );
        for key in [
            "manifest_oid",
            "source_digest",
            "proposed_count",
            "draft_entries",
            "closing_difference",
            "unchanged_exact_lines",
            "added_exact_lines",
            "lost_exact_lines",
        ] {
            assert_eq!(data(&supplied).get(key), a.get(key), "{key}");
        }
        for (line, vid) in rows(data(&supplied), "proposals").iter().zip(&expected) {
            assert_eq!(text(line.get("entry_ref").unwrap(), "vid"), vid);
            assert_eq!(line.get("confirmation_command"), Some(&Json::Null));
        }
        let second = review("march-b");
        let b = data(&second);
        assert_eq!(text(&first, "event"), "bank_draft_matches_proposed");
        assert_eq!(integer(first.get("coordinate").unwrap(), "known_at"), at);
        assert_eq!(integer(a, "known_at"), at);
        assert_eq!(integer(a, "rehearsal_known_at"), at + 1);
        assert_eq!(text(a, "name"), "march-a");
        assert_eq!(text(a, "manifest_oid"), manifest);
        assert_eq!(a.get("statement_oid"), data(&imported).get("statement_oid"));
        assert_eq!(text(a, "trunk_closing_balance"), "18.00 USD");
        assert_eq!(text(a, "trunk_closing_difference"), "5.00 USD");
        assert_eq!(text(a, "book_closing_balance"), "23.00 USD");
        assert_eq!(text(a, "closing_difference"), "0.00 USD");
        assert_eq!(text(b, "closing_difference"), "3.00 USD");
        assert_eq!(integer(a, "proposed_count"), 20);
        assert_eq!(integer(a, "confirmed_count"), 0);
        assert_eq!(integer(a, "ambiguous_count"), 0);
        let native_lines: Vec<_> = (1..=18).map(Json::Int).collect();
        assert_eq!(rows(a, "unchanged_exact_lines"), native_lines);
        assert_eq!(rows(a, "added_exact_lines"), [Json::Int(19), Json::Int(20)]);
        assert!(rows(a, "lost_exact_lines").is_empty());
        assert_eq!(rows(b, "unchanged_exact_lines"), native_lines);
        assert_eq!(rows(b, "added_exact_lines"), [Json::Int(19)]);
        assert!(rows(b, "lost_exact_lines").is_empty());
        assert_eq!(integer(b, "proposed_count"), 19);
        assert_eq!(integer(b, "unmatched_count"), 1);
        assert_eq!(text(&rows(b, "draft_entries")[0], "vid"), other);
        assert_eq!(rows(a, "draft_entries").len(), 2);
        assert_ne!(text(a, "source_digest"), text(b, "source_digest"));
        let lines = rows(a, "proposals");
        assert_eq!(lines.len(), expected.len());
        for (i, (line, vid)) in lines.iter().zip(&expected).enumerate() {
            assert_eq!(text(line, "status"), "proposed");
            assert_eq!(text(line.get("entry_ref").unwrap(), "vid"), vid);
            assert_eq!(integer(line, "leg_ordinal"), 0);
            assert_eq!(line.get("confirmation_command"), Some(&Json::Null));
            assert_eq!(text(line, "decision_card_digest").len(), 64);
            assert_ne!(
                line.get("proposal_digest"),
                rows(b, "proposals")[i].get("proposal_digest")
            );
            if i >= 18 {
                assert_eq!(
                    line.get("entry_ref"),
                    Some(&rows(a, "draft_entries")[i - 18])
                );
            }
        }
        // The first line really has a native counterpart. The hypothetical
        // digest must fail even for that exact same eligible leg.
        for hypothetical in [&first, &supplied] {
            let forged = confirmation_args(hypothetical, 0, "controller");
            let (rc, error) = run_privileged(
                &f.book,
                &forged.iter().map(String::as_str).collect::<Vec<_>>(),
            );
            assert_eq!(rc, 3, "{}", error.render());
            assert!(error.render().contains("proposal digest does not replay"));
            assert_eq!(head(&f.book), at);
        }
        assert_eq!(data(&ok_privileged(&f.book, &native)), data(&ordinary));

        let confirmation = confirmation_args(&ordinary, 0, "controller");
        confirm_selection(&f.book, &confirmation);
        let after = review("march-a");
        assert_eq!(integer(data(&after), "confirmed_count"), 1);
        assert_eq!(integer(data(&after), "proposed_count"), 19);
        assert_eq!(
            rows(data(&after), "unchanged_exact_lines"),
            &native_lines[1..]
        );
        assert_eq!(
            rows(data(&after), "added_exact_lines"),
            rows(a, "added_exact_lines")
        );
        assert!(rows(data(&after), "lost_exact_lines").is_empty());
        assert_eq!(
            text(&rows(data(&after), "proposals")[0], "status"),
            "confirmed"
        );
        let mut historical = native.to_vec();
        let seq = at.to_string();
        historical.extend(["--draft", "march-a", "--as-known-at", &seq]);
        ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
        let before_replay = head(&f.book);
        let replay = ok_privileged(&f.book, &historical);
        assert_eq!(data(&replay), a);
        assert_eq!(head(&f.book), before_replay);
    }

    #[test]
    fn agent_cannot_confirm_or_promote_its_own_bank_work() {
        let f = Fixture::new();
        let imported = f.import("march.csv", "csv", &statement_csv("95.00"));
        let manifest = text(data(&imported), "manifest_oid");
        let authority = LaunchAuthority::new(
            f.book.clone(),
            None,
            "reconciliation-preparer",
            LaunchProfile::Agent,
            &["read", "post", "reconcile"],
        )
        .unwrap();
        let agent = |args: &[&str], stdin: Stdin, expected: u8| {
            let mut argv: Vec<_> = args.iter().map(|arg| (*arg).to_owned()).collect();
            argv.push("--json".into());
            let (rc, captured) = fa_with_authority(
                &argv,
                Files {
                    cwd: Some(f.dir.clone()),
                    stdin,
                },
                &authority,
                true,
            );
            assert_eq!(rc, expected, "{captured:?}");
            let line = captured.stdout.lines().last().unwrap();
            fa_cli::verbs::registry().unwrap().check_line(line).unwrap();
            json::parse(line).unwrap()
        };
        agent(&["draft", "new", "march"], Stdin::Missing, 0);
        let planned = agent(
            &[
                "post",
                "--intent",
                "-",
                "--draft",
                "march",
                "--evidence",
                &f.evidence,
            ],
            Stdin::Forwarded(
                br#"{"effective_date":"2026-03-05","idempotency_key":"agent-sale","legs":[{"side":"debit","account":"1000","amount":"150.00 USD","memo":"SALE-1"},{"side":"credit","account":"4000","amount":"150.00 USD"}]}"#.to_vec(),
            ),
            0,
        );
        let entry = text(data(&planned), "entry");
        let balance = || {
            let tb = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
            data(&tb).get("rows").unwrap().clone()
        };
        let before = balance();
        let args = ["bank", "match", "--import", manifest, "--draft", "march"];
        let denied = agent(&args, Stdin::Missing, 3);
        assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-142");
        assert!(!denied.render().contains("SALE-1"));
        let preview = ok_privileged(&f.book, &args);
        let row = &rows(data(&preview), "proposals")[0];
        assert_eq!(text(row.get("entry_ref").unwrap(), "vid"), entry);
        assert_eq!(row.get("confirmation_command"), Some(&Json::Null));
        let mut confirm = confirmation_args(&preview, 0, "controller");
        confirm.truncate(confirm.len() - 2); // Caller identity must come from the launch.
        let denied = agent(
            &confirm.iter().map(String::as_str).collect::<Vec<_>>(),
            Stdin::Missing,
            7,
        );
        assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-008");
        let override_attempt = agent(&["draft", "promote", "march", "--yes"], Stdin::Missing, 2);
        assert!(text(data(&override_attempt), "message").contains("--yes cannot be supplied"));
        let denied = agent(&["draft", "promote", "march"], Stdin::Missing, 7);
        assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-011");
        let source = text(data(&preview), "source_digest");
        let denied = agent(
            &["draft", "promote", "march", "--expect-source", source],
            Stdin::Missing,
            7,
        );
        assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-011");
        assert!(!denied.render().contains(entry));
        assert_eq!(balance(), before);
        let native = ["bank", "match", "--import", manifest];
        let unchanged = ok_privileged(&f.book, &native);
        assert_eq!(integer(data(&unchanged), "proposed_count"), 0);
        assert_eq!(integer(data(&unchanged), "confirmed_count"), 0);
        let promote = ["draft", "promote", "march", "--as", "controller", "--yes"];
        let promoted = ok(&f.book, &promote);
        assert_eq!(rows(data(&promoted), "entries"), &[Json::Str(entry.into())]);
        let posted_at = head(&f.book);
        let retry = ok(&f.book, &promote);
        assert_eq!(
            data(&retry).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        assert_eq!(data(&retry).get("outcome"), data(&promoted).get("outcome"));
        assert_eq!(head(&f.book), posted_at);
        assert_ne!(balance(), before);
        let posted = ok_privileged(&f.book, &native);
        let live = &rows(data(&posted), "proposals")[0];
        assert_eq!(text(live.get("entry_ref").unwrap(), "vid"), entry);
        assert_ne!(text(live, "proposal_digest"), text(row, "proposal_digest"));
        assert!(text(live, "confirmation_command").contains("bank confirm"));
        assert_eq!(text(data(&posted), "book_closing_balance"), "150.00 USD");
        assert_eq!(integer(data(&posted), "confirmed_count"), 0);
    }

    #[test]
    fn another_planned_leg_can_destroy_uniqueness_even_when_a_winner_is_proposed() {
        let f = Fixture::new();
        f.post("first-sale", "2026-03-05", "debit", "150.00", "SALE-1");
        let imported = f.import("march.csv", "csv", &statement_csv("95.00"));
        let manifest = text(data(&imported), "manifest_oid");
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        let args = ["bank", "match", "--import", manifest, "--draft", "march"];
        let before = ok_privileged(&f.book, &args);
        assert_eq!(rows(data(&before), "unchanged_exact_lines"), [Json::Int(1)]);
        assert!(rows(data(&before), "added_exact_lines").is_empty());
        assert!(rows(data(&before), "lost_exact_lines").is_empty());
        plan(&f, "march", "second-sale", "150.00", "SALE-1");
        let at = head(&f.book);
        let after = ok_privileged(&f.book, &args);
        let line = &rows(data(&after), "proposals")[0];
        assert_eq!(text(line, "status"), "proposed");
        assert_eq!(integer(line, "eligible_candidate_count"), 2);
        assert_eq!(line.get("confirmation_command"), Some(&Json::Null));
        assert!(rows(data(&after), "unchanged_exact_lines").is_empty());
        assert!(rows(data(&after), "added_exact_lines").is_empty());
        assert_eq!(rows(data(&after), "lost_exact_lines"), [Json::Int(1)]);
        assert_eq!(head(&f.book), at);
    }

    #[test]
    fn closest_date_suggests_review_without_overriding_the_pinned_cash_leg() {
        let f = Fixture::new();
        let posted = f.post("earlier", "2026-03-03", "debit", "150.00", "SALE-1");
        let original = text(data(&posted), "vid");
        let imported = f.import("march.csv", "csv", &statement_csv("95.00"));
        let manifest = text(data(&imported), "manifest_oid");
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        let args = ["bank", "match", "--import", manifest, "--draft", "march"];
        let one = ok_privileged(&f.book, &args);
        assert!(rows(data(&one), "date_suggestions").is_empty());
        let closer = plan(&f, "march", "on-date", "150.00", "SALE-1");
        let at = head(&f.book);
        let (exit, denied) = run(&f.book, &args);
        assert_eq!(exit, 3);
        assert!(!denied.render().contains(&closer));
        let review = ok_privileged(&f.book, &args);
        let report = data(&review);
        assert_eq!(integer(report, "ambiguous_count"), 1);
        assert_eq!(integer(report, "confirmed_count"), 0);
        assert_eq!(integer(report, "proposed_count"), 1);
        assert_eq!(rows(report, "lost_exact_lines"), [Json::Int(1)]);
        let fallback = &rows(report, "proposals")[0];
        assert_eq!(text(fallback.get("entry_ref").unwrap(), "vid"), original);
        assert_eq!(integer(fallback, "eligible_candidate_count"), 2);
        assert_eq!(fallback.get("confirmation_command"), Some(&Json::Null));
        let advice = rows(report, "date_suggestions");
        assert_eq!(advice.len(), 1);
        let suggestion = &advice[0];
        assert_eq!(integer(suggestion, "line_ordinal"), 1);
        assert_eq!(text(suggestion.get("entry_ref").unwrap(), "vid"), closer);
        assert_eq!(integer(suggestion, "date_delta_days"), 0);
        assert_eq!(integer(suggestion, "leg_ordinal"), 0);
        assert_ne!(
            text(suggestion, "suggestion_digest"),
            text(fallback, "proposal_digest")
        );
        assert!(suggestion.get("confirmation_command").is_none());
        let bytes = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        let epoch: [u8; 32] = bytes(text(report, "decision_epoch")).try_into().unwrap();
        let card =
            fa_policy::DecisionCard::decode(&bytes(text(suggestion, "decision_card"))).unwrap();
        let pinned =
            fa_policy::DecisionCard::decode(&bytes(text(fallback, "decision_card"))).unwrap();
        assert!(pinned.used_fallback());
        assert!(!card.used_fallback());
        assert_eq!(card.state, bytes(text(fallback, "bank_line_id")));
        assert_eq!(card.candidates, pinned.candidates);
        assert_eq!(card.features, pinned.features);
        assert_eq!(card.fallback, pinned.fallback);
        assert_eq!(
            card.chosen.parameter,
            integer(suggestion, "candidate_ordinal")
        );
        assert_eq!(
            card.verify_replay(epoch).unwrap().as_slice(),
            bytes(text(suggestion, "decision_card_digest"))
        );
        let mut wrong_epoch = epoch;
        wrong_epoch[0] ^= 1;
        assert!(card.verify_replay(wrong_epoch).is_err());
        // Trunk has exactly one eligible leg. Even a privileged confirmer
        // cannot use a date suggestion in place of that native decision.
        let mut forged = confirmation_args(&review, 0, "controller");
        let digest = forged
            .iter()
            .position(|arg| arg == "--proposal-digest")
            .unwrap();
        forged[digest + 1] = text(suggestion, "suggestion_digest").to_owned();
        let (exit, refusal) = run_privileged(
            &f.book,
            &forged.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        assert_eq!(exit, 3, "{}", refusal.render());
        assert_eq!(text(data(&refusal), "refusal_id"), "FA-REF-168");
        assert!(refusal.render().contains("proposal digest does not replay"));
        assert_eq!(head(&f.book), at);
        let mut narrow = args.to_vec();
        narrow.extend(["--date-window", "0"]);
        let exact = ok_privileged(&f.book, &narrow);
        assert!(rows(data(&exact), "date_suggestions").is_empty());
        assert_eq!(integer(data(&exact), "ambiguous_count"), 0);
        assert_eq!(head(&f.book), at);
        // Another equally close leg removes the suggestion. The old review
        // still resolves to the original basis and card after reopening.
        plan(&f, "march", "also-on-date", "150.00", "SALE-1");
        let tied = ok_privileged(&f.book, &args);
        assert_eq!(integer(data(&tied), "ambiguous_count"), 1);
        assert!(rows(data(&tied), "date_suggestions").is_empty());
        let prefix = at.to_string();
        let mut past = args.to_vec();
        past.extend(["--as-known-at", &prefix]);
        assert_eq!(data(&ok_privileged(&f.book, &past)), report);
        assert_eq!(head(&f.book), at + 1);
    }

    #[test]
    fn two_lines_competing_for_the_same_strictly_closest_leg_suppress_date_advice() {
        let f = Fixture::new();
        f.post("earlier", "2026-03-03", "debit", "150.00", "REPEAT");
        let mut csv = CSV_HEADER.to_owned();
        for day in ["05", "06"] {
            csv.push_str(&format!(
                "1,BANK-123,USD,2026-03-31,0.00,300.00,2026-03-{day},2026-03-{day},CRDT,150.00,,REPEAT\n"
            ));
        }
        let imported = f.import("competing.csv", "csv", &csv);
        let manifest = text(data(&imported), "manifest_oid");
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        plan(&f, "march", "closer", "150.00", "REPEAT");
        let at = head(&f.book);
        let result = ok_privileged(
            &f.book,
            &["bank", "match", "--import", manifest, "--draft", "march"],
        );
        let report = data(&result);
        assert_eq!(integer(report, "ambiguous_count"), 2);
        assert!(rows(report, "date_suggestions").is_empty());
        let proposals = rows(report, "proposals");
        assert_eq!(proposals.len(), 2);
        for row in proposals {
            assert_eq!(integer(row, "eligible_candidate_count"), 2);
            assert_eq!(row.get("competing_bank_lines"), Some(&Json::Bool(true)));
            assert_eq!(row.get("confirmation_command"), Some(&Json::Null));
        }
        assert_eq!(head(&f.book), at);
    }

    #[test]
    fn equal_cash_legs_across_trunk_and_draft_remain_ambiguous_in_both_orders() {
        let f = Fixture::new();
        let left = f.post("posted", "2026-03-05", "debit", "100.00", "REPEAT");
        let single = f.post("single", "2026-03-05", "debit", "25.00", "ONLY");
        let manifests = cycle_statements(&f);
        ok(&f.book, &["draft", "new", "cycle", "--as", "preparer"]);
        let right = plan(&f, "cycle", "planned", "100.00", "REPEAT");
        let mut expected = [text(data(&left), "vid"), right.as_str()];
        expected.sort_unstable();
        let at = head(&f.book);
        let review = |manifest: &str| {
            let args = [
                "bank",
                "match",
                "--import",
                manifest,
                "--date-window",
                "0",
                "--draft",
                "cycle",
            ];
            let (rc, denied) = run(&f.book, &args);
            assert_eq!(rc, 3);
            assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-142");
            assert!(expected.iter().all(|vid| !denied.render().contains(vid)));
            ok_privileged(&f.book, &args)
        };
        for manifest in &manifests {
            let result = review(manifest);
            let report = data(&result);
            assert_eq!(integer(report, "ambiguous_count"), 2);
            assert!(rows(report, "date_suggestions").is_empty());
            // Two competing lines were already ambiguous on trunk.
            assert!(rows(report, "lost_exact_lines").is_empty());
            assert!(rows(report, "added_exact_lines").is_empty());
            assert_eq!(rows(report, "unchanged_exact_lines").len(), 1);
            assert_eq!(integer(report, "proposed_count"), 3);
            assert_eq!(integer(report, "unmatched_count"), 1);
            assert_eq!(integer(report, "confirmed_count"), 0);
            assert_eq!(text(report, "trunk_closing_difference"), "125.01 USD");
            assert_eq!(text(report, "closing_difference"), "25.01 USD");
            let mut seen = Vec::new();
            for row in rows(report, "proposals") {
                assert_eq!(row.get("confirmation_command"), Some(&Json::Null));
                let amount = text(row, "amount");
                let competing = amount == "100.00 USD";
                assert_eq!(row.get("ambiguous"), Some(&Json::Bool(competing)));
                assert_eq!(
                    row.get("competing_bank_lines"),
                    Some(&Json::Bool(competing))
                );
                match amount {
                    "100.00 USD" => {
                        assert_eq!(integer(row, "eligible_candidate_count"), 2);
                        seen.push(text(row.get("entry_ref").unwrap(), "vid"));
                    }
                    "25.00 USD" => {
                        assert_eq!(integer(row, "eligible_candidate_count"), 1);
                        assert_eq!(
                            text(row.get("entry_ref").unwrap(), "vid"),
                            text(data(&single), "vid")
                        );
                    }
                    _ => {
                        assert_eq!(amount, "25.01 USD");
                        assert_eq!(integer(row, "eligible_candidate_count"), 0);
                        assert_eq!(text(row, "status"), "unmatched");
                    }
                }
            }
            seen.sort_unstable();
            assert_eq!(seen, expected);
        }
        assert_eq!(head(&f.book), at);
        let native = ok_privileged(&f.book, &["bank", "match", "--import", &manifests[0]]);
        confirm_selection(&f.book, &confirmation_args(&native, 2, "reviewer"));
        let after = review(&manifests[1]);
        assert_eq!(integer(data(&after), "ambiguous_count"), 2);
        let occupied = &rows(data(&after), "proposals")[1];
        assert_eq!(text(occupied, "amount"), "25.00 USD");
        assert_eq!(integer(occupied, "eligible_candidate_count"), 0);
        assert_eq!(occupied.get("entry_ref"), Some(&Json::Null));
        assert_eq!(head(&f.book), at + 1);
    }

    #[test]
    fn promotion_checks_the_reviewed_source_before_posting_and_on_retry() {
        let f = Fixture::new();
        let imported = f.import("march.csv", "csv", &statement_csv("95.00"));
        let manifest = text(data(&imported), "manifest_oid");
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        let first = plan(&f, "march", "first", "150.00", "SALE-1");
        let review = || {
            let result = ok_privileged(
                &f.book,
                &["bank", "match", "--import", manifest, "--draft", "march"],
            );
            text(data(&result), "source_digest").to_owned()
        };
        let promote = |digest: &str, actor: &str| {
            run(
                &f.book,
                &[
                    "draft",
                    "promote",
                    "march",
                    "--expect-source",
                    digest,
                    "--as",
                    actor,
                    "--yes",
                ],
            )
        };
        let stale = |digest: &str| {
            let before = head(&f.book);
            let (rc, refusal) = promote(digest, "controller");
            assert_eq!(rc, 6, "{refusal:?}");
            assert_eq!(text(data(&refusal), "refusal_id"), "FA-REF-034");
            assert_eq!(head(&f.book), before);
        };
        let initial = review();
        let at = head(&f.book);
        assert_eq!(promote("bad", "controller").0, 2);
        assert_eq!(promote(&initial, "preparer").0, 7);
        let mut duplicate = vec!["draft", "promote", "march", "--as", "controller", "--yes"];
        duplicate.extend(["--expect-source", &initial, "--expect-source", &initial]);
        assert_eq!(run(&f.book, &duplicate).0, 2);
        let wrong = [
            "draft",
            "discard",
            "march",
            "--as",
            "preparer",
            "--expect-source",
            &initial,
        ];
        assert_eq!(run(&f.book, &wrong).0, 2);
        assert_eq!(head(&f.book), at);
        stale(&"0".repeat(64));

        // An extra plan and a change elsewhere in the book each invalidate
        // the prior review, even if the original statement still matches.
        let second = plan(&f, "march", "extra", "7.00", "EXTRA");
        stale(&initial);
        let expanded = review();
        assert_ne!(initial, expanded);
        ok(&f.book, &["draft", "new", "april", "--as", "preparer"]);
        stale(&expanded);
        let current = review();
        assert_ne!(expanded, current);
        let diff = ok(
            &f.book,
            &[
                "close",
                "dry-run",
                "--period",
                "FY2026-P03",
                "--draft",
                "march",
                "--as",
                "controller",
            ],
        );
        assert_eq!(text(data(&diff), "source_digest"), current);
        let at = head(&f.book);
        let (rc, posted) = promote(&current, "controller");
        assert_eq!(rc, 0, "{posted:?}");
        assert_eq!(
            rows(data(&posted), "entries"),
            &[Json::Str(first), Json::Str(second)]
        );
        assert_eq!(head(&f.book), at + 1);
        ok(&f.book, &["draft", "new", "may", "--as", "preparer"]);
        let later = head(&f.book);
        stale(&initial);
        let (rc, retry) = promote(&current, "controller");
        assert_eq!(rc, 0, "{retry:?}");
        assert_eq!(
            data(&retry).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        for field in ["recorded_at", "control_entry", "outcome", "entries"] {
            assert_eq!(data(&retry).get(field), data(&posted).get(field));
        }
        assert_eq!(head(&f.book), later);
    }

    #[test]
    fn registered_bank_selection_precedes_source_and_is_pinned_to_the_review() {
        let f = close_run::portfolio_fixture();
        let id = close_run::register_bank(&f, "OPERATING", "1000");
        close_run::register_bank(&f, "PAYROLL", "1001");
        let imported = f.import("march.csv", "csv", &statement_csv("95.00"));
        let manifest = text(data(&imported), "manifest_oid");
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        plan(&f, "march", "bank-sale", "150.00", "SALE-1");
        let at = head(&f.book);
        let base = ["bank", "match", "--import", manifest, "--draft", "march"];
        let selected = |code: &str, source: &str, extra: &[&str]| {
            let mut args = base.to_vec();
            args[3] = source;
            args.extend(["--instrument", code]);
            args.extend_from_slice(extra);
            run_privileged(&f.book, &args)
        };
        // An unknown code must fail before the absent source can be observed.
        let (rc, refused) = selected("ABSENT", &"00".repeat(32), &[]);
        assert_eq!(rc, 3, "{}", refused.render());
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-004");
        assert!(refused.render().contains("no such BankAccount"));
        let (rc, refused) = selected("PAYROLL", manifest, &[]);
        assert_eq!(rc, 3, "{}", refused.render());
        assert!(refused.render().contains("different ledger account"));
        let (rc, reviewed) = selected("OPERATING", manifest, &[]);
        assert_eq!(rc, 0, "{}", reviewed.render());
        assert_eq!(text(data(&reviewed), "instrument"), "OPERATING");
        assert_eq!(text(data(&reviewed), "instrument_ref"), id);
        let unspecified = ok_privileged(&f.book, &base);
        assert_eq!(data(&unspecified).get("instrument"), Some(&Json::Null));
        let first = &rows(data(&reviewed), "proposals")[0];
        let other = &rows(data(&unspecified), "proposals")[0];
        assert_eq!(text(first, "status"), "proposed");
        assert_eq!(first.get("entry_ref"), other.get("entry_ref"));
        assert_ne!(
            text(first, "proposal_digest"),
            text(other, "proposal_digest")
        );
        assert_eq!(head(&f.book), at);
        close_run::register_bank(&f, "OTHER", "1000");
        let now = head(&f.book);
        let (rc, refused) = selected("OPERATING", manifest, &[]);
        assert_eq!(rc, 3, "{}", refused.render());
        assert!(refused.render().contains("unique account and unit"));
        let (rc, historical) = selected("OPERATING", manifest, &["--as-known-at", &at.to_string()]);
        assert_eq!(rc, 0, "{}", historical.render());
        assert_eq!(data(&historical), data(&reviewed));
        assert_eq!(head(&f.book), now);
    }

    #[test]
    fn reviewed_march_close_replays_once_after_reopen() {
        let f = Fixture::new();
        close_run::register_bank(&f, "OPERATING", "1000");
        let statement = format!(
            "{CSV_HEADER}1,MAIN,USD,2026-03-31,0.00,150.00,2026-03-05,2026-03-05,CRDT,150.00,Customer,SALE-1\n"
        );
        let imported = f.import("march.csv", "csv", &statement);
        let manifest = text(data(&imported), "manifest_oid");
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        let entry = plan(&f, "march", "march-sale", "150.00", "SALE-1");
        finish_reviewed_march_close(&f, manifest, &[entry]);
    }

    #[test]
    fn sealed_statement_at_the_extension_limit_survives_checkpoint_and_rejects_another_bank() {
        let f = close_run::portfolio_fixture();
        close_run::register_bank(&f, "OPERATING", "1000");
        close_run::register_bank(&f, "PAYROLL", "1001");
        let (mut statement, _) = march_camt_with_eighteen_posted_sales(&f);
        // Trailing XML whitespace is still part of the document identity.
        let limit = fa_journal::draft::bank::MAX_XML_BYTES;
        statement.push_str(&" ".repeat(limit - statement.len()));
        let path = f.file("limit.xml", &statement);
        let over = f.file("too-large.xml", &format!("{statement} "));
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        let before = head(&f.book);
        let mut intake = [
            "bank",
            "import",
            &over,
            "--draft",
            "march",
            "--instrument",
            "OPERATING",
            "--bank-format",
            "camt053",
            "--as",
            "preparer",
        ];
        let (exit, refused) = run(&f.book, &intake);
        assert_eq!(exit, 2, "{}", refused.render());
        assert!(refused.render().contains(&limit.to_string()));
        assert_eq!(head(&f.book), before);
        intake[2] = &path;
        let stored = ok(&f.book, &intake);
        let selector = format!("draft:{}", text(data(&stored), "manifest_oid"));
        let mut review = [
            "bank",
            "match",
            "--draft",
            "march",
            "--instrument",
            "PAYROLL",
            "--import",
            &selector,
        ];
        assert_eq!(run_privileged(&f.book, &review).0, 2);
        review[5] = "OPERATING";
        let original = ok_privileged(&f.book, &review);
        assert_eq!(integer(data(&original), "proposed_count"), 18);
        assert_eq!(integer(data(&original), "unmatched_count"), 2);
        assert_eq!(head(&f.book), before + 1);
        ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
        let after = head(&f.book);
        let retry = ok(&f.book, &intake);
        assert_eq!(
            data(&retry).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        assert_eq!(
            data(&retry).get("control_entry"),
            data(&stored).get("control_entry")
        );
        let at = (before + 1).to_string();
        let mut historical = review.to_vec();
        historical.extend(["--as-known-at", &at]);
        let replay = ok_privileged(&f.book, &historical);
        assert_eq!(data(&replay), data(&original));
        let inferred = ok_privileged(
            &f.book,
            &["bank", "match", "--draft", "march", "--as-known-at", &at],
        );
        assert_eq!(data(&inferred), data(&original));
        assert_eq!(head(&f.book), after);
    }

    #[test]
    fn draft_name_selects_only_one_authorized_statement_at_the_review_prefix() {
        fn choices<'a>(event: &'a Json, at: i128, field: &str) -> Vec<&'a str> {
            let refusal = data(event).get("refusal").unwrap();
            assert_eq!(integer(refusal.get("where").unwrap(), "known_at"), at);
            let fix = refusal.get("fix").unwrap();
            assert_eq!(fix.get("rerun_with"), Some(&Json::Null));
            let change = fix.get("or_field_change").unwrap();
            assert_eq!(text(change, "field"), field);
            rows(change, "one_of")
                .iter()
                .map(|value| value.as_str().unwrap())
                .collect()
        }

        let f = close_run::portfolio_fixture();
        close_run::register_bank(&f, "OPERATING", "1000");
        close_run::register_bank(&f, "PAYROLL", "1001");
        let (xml, _) = march_camt_with_eighteen_posted_sales(&f);
        let first = f.file("first.xml", &xml);
        let second = f.file("second.xml", &xml.replace("SALE-20", "ADJUSTED"));
        let third = f.file("third.xml", &xml.replace("SALE-20", "REVISED"));
        let seal = |draft: &str, bank: &str, file: &str| {
            let event = ok(
                &f.book,
                &[
                    "bank",
                    "import",
                    file,
                    "--bank-format",
                    "camt053",
                    "--draft",
                    draft,
                    "--instrument",
                    bank,
                    "--as",
                    "preparer",
                ],
            );
            text(data(&event), "manifest_oid").to_owned()
        };
        let lookup = ["bank", "match", "--draft", "march"];
        let by_bank = [
            "bank",
            "match",
            "--draft",
            "march",
            "--instrument",
            "OPERATING",
        ];
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        ok(&f.book, &["draft", "new", "other", "--as", "preparer"]);
        let outside = seal("other", "OPERATING", &third);
        let empty = head(&f.book);
        let (exit, absent) = run_privileged(&f.book, &lookup);
        assert_eq!(exit, 2);
        assert!(!absent.render().contains(&outside));
        assert_eq!(head(&f.book), empty);
        let operating = seal("march", "OPERATING", &first);
        let first_at = head(&f.book).to_string();
        let original = ok_privileged(&f.book, &lookup);
        assert_eq!(text(data(&original), "instrument"), "OPERATING");
        assert_eq!(text(data(&original), "manifest_oid"), operating);
        assert_eq!(text(data(&original), "continuity"), "draft_only");
        assert_eq!(integer(data(&original), "proposed_count"), 18);
        let payroll = seal("march", "PAYROLL", &first);
        assert_ne!(operating, payroll);
        let (exit, ambiguous) = run_privileged(&f.book, &lookup);
        assert_eq!(exit, 2);
        assert!(text(data(&ambiguous), "message").contains("more than one"));
        assert!(!ambiguous.render().contains("SALE-"));
        assert_eq!(
            choices(&ambiguous, head(&f.book), "instrument"),
            ["OPERATING", "PAYROLL"]
        );
        assert!(!ambiguous.render().contains(&operating));
        assert!(!ambiguous.render().contains(&payroll));
        let scoped = ok_privileged(&f.book, &by_bank);
        assert_eq!(text(data(&scoped), "manifest_oid"), operating);
        let mut pay = by_bank;
        pay[5] = "PAYROLL";
        let scoped = ok_privileged(&f.book, &pay);
        assert_eq!(text(data(&scoped), "manifest_oid"), payroll);
        assert_eq!(integer(data(&scoped), "proposed_count"), 0);
        let adjusted = seal("march", "OPERATING", &second);
        assert_ne!(operating, adjusted);
        let pair_at = head(&f.book);
        let (exit, ambiguous) = run_privileged(&f.book, &by_bank);
        assert_eq!(exit, 2);
        assert!(ambiguous.render().contains("--import draft:"));
        let pair = choices(&ambiguous, pair_at, "import");
        assert_eq!(
            pair,
            [format!("draft:{operating}"), format!("draft:{adjusted}")]
        );
        assert!(!ambiguous.render().contains(&outside));
        assert!(!ambiguous.render().contains(&payroll));
        assert_eq!(head(&f.book), pair_at);
        let revised = seal("march", "OPERATING", &third);
        let after = head(&f.book);
        let (exit, all) = run_privileged(&f.book, &by_bank);
        assert_eq!(exit, 2);
        let pins = choices(&all, after, "import");
        assert_eq!(pins, [pair[0], pair[1], &format!("draft:{revised}")]);
        let (exit, banks) = run_privileged(&f.book, &lookup);
        assert_eq!(exit, 2);
        assert_eq!(
            choices(&banks, after, "instrument"),
            ["OPERATING", "PAYROLL"]
        );
        for (pin, manifest) in pins.into_iter().zip([&operating, &adjusted, &revised]) {
            let mut args = by_bank.to_vec();
            args.extend(["--import", pin]);
            let review = ok_privileged(&f.book, &args);
            assert_eq!(text(data(&review), "manifest_oid"), manifest);
        }
        let pair_prefix = pair_at.to_string();
        let mut earlier = by_bank.to_vec();
        earlier.extend(["--as-known-at", &pair_prefix]);
        let (exit, prior) = run_privileged(&f.book, &earlier);
        assert_eq!(exit, 2);
        assert_eq!(choices(&prior, pair_at, "import"), pair);
        assert!(!prior.render().contains(&revised));
        earlier.extend(["--import", pair[1]]);
        let pinned = ok_privileged(&f.book, &earlier);
        assert_eq!(text(data(&pinned), "manifest_oid"), adjusted);
        let mut historical = lookup.to_vec();
        historical.extend(["--as-known-at", &first_at]);
        let replay = ok_privileged(&f.book, &historical);
        assert_eq!(data(&replay), data(&original));
        for name in ["march", "absent"] {
            let (exit, denied) = run(&f.book, &["bank", "match", "--draft", name]);
            assert_eq!(exit, 7);
            assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-011");
            assert!(!denied.render().contains("SALE-"));
            assert!(!denied.render().contains(&operating));
            assert!(!denied.render().contains("more than one"));
            assert!(!denied.render().contains("PAYROLL"));
            assert!(!denied.render().contains("OPERATING"));
            let refusal = data(&denied).get("refusal").unwrap();
            assert_eq!(
                refusal.get("fix").unwrap().get("or_field_change"),
                Some(&Json::Null)
            );
        }
        assert_eq!(head(&f.book), after);
    }

    #[test]
    fn instrument_and_manifest_are_confined_to_one_draft() {
        let f = Fixture::new();
        close_run::register_bank(&f, "OPERATING", "1000");
        let (statement, mut entries) = march_camt_with_eighteen_posted_sales(&f);
        for name in ["march", "other"] {
            ok(&f.book, &["draft", "new", name, "--as", "preparer"]);
        }
        let trial = || {
            let tb = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
            data(&tb).get("rows").unwrap().clone()
        };
        let balances = trial();
        let before = head(&f.book);
        let path = f.file("draft-march.xml", &statement);
        let intake = [
            "bank",
            "import",
            &path,
            "--draft",
            "march",
            "--instrument",
            "OPERATING",
            "--bank-format",
            "camt053",
            "--as",
            "preparer",
        ];
        let mut denied = intake;
        denied[2] = "absent.xml";
        denied[10] = "another";
        let (exit, refusal) = run(&f.book, &denied);
        assert_eq!(exit, 7, "{}", refusal.render());
        assert_eq!(text(data(&refusal), "refusal_id"), "FA-REF-011");
        denied[10] = "preparer";
        denied[6] = "UNKNOWN";
        assert_eq!(run(&f.book, &denied).0, 3);
        let mut unsupported = intake;
        unsupported[8] = "csv";
        assert_eq!(run(&f.book, &unsupported).0, 2);
        assert_eq!(head(&f.book), before);

        let receipt = ok(&f.book, &intake);
        assert_eq!(text(&receipt, "event"), "bank_draft_imported");
        let recorded = data(&receipt);
        assert_eq!(text(recorded, "account"), "1000");
        assert_eq!(text(recorded, "name"), "march");
        assert_eq!(text(recorded, "instrument"), "OPERATING");
        assert_eq!(integer(recorded, "recorded_at"), before + 1);
        assert_eq!(recorded.get("already_recorded"), Some(&Json::Bool(false)));
        assert_eq!(integer(recorded, "line_count"), 20);
        assert_eq!(rows(recorded, "line_oids").len(), 20);
        assert!(!receipt.render().contains("SALE-1"));
        let manifest = text(recorded, "manifest_oid");
        let mut pinned = intake.to_vec();
        pinned.extend(["--expect-manifest", manifest]);
        let retry = ok(&f.book, &pinned);
        assert_eq!(
            data(&retry).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        for field in [
            "draft",
            "owner",
            "control_entry",
            "recorded_at",
            "manifest_oid",
            "statement_oid",
            "line_oids",
        ] {
            assert_eq!(data(&retry).get(field), recorded.get(field), "{field}");
        }
        let changed = f.file("changed.xml", &statement.replace("SALE-20", "CHANGED"));
        pinned[2] = &changed;
        assert_eq!(run(&f.book, &pinned).0, 6);
        let selected = format!("draft:{manifest}");
        let review = [
            "bank",
            "match",
            "--draft",
            "march",
            "--instrument",
            "OPERATING",
            "--import",
            &selected,
        ];
        let mut other = review;
        other[3] = "other";
        assert_eq!(run_privileged(&f.book, &other).0, 2);
        let mut historical = review.to_vec();
        let early = before.to_string();
        historical.extend(["--as-known-at", &early]);
        assert_eq!(run_privileged(&f.book, &historical).0, 2);
        let (exit, denied) = run(&f.book, &review);
        assert_eq!(exit, 7, "{}", denied.render());
        assert!(!denied.render().contains("SALE-1"));
        let mut native = review;
        native[7] = manifest;
        let (exit, absent) = run_privileged(&f.book, &native);
        assert_eq!(exit, 3, "{}", absent.render());
        assert_eq!(text(data(&absent), "refusal_id"), "FA-REF-081");
        let first = ok_privileged(&f.book, &review);
        assert_eq!(text(data(&first), "continuity"), "draft_only");
        let source = data(&first).get("draft_source").unwrap();
        let reference = source.get("entry_ref").unwrap();
        assert_eq!(text(reference, "vid"), text(recorded, "control_entry"));
        assert_eq!(text(reference, "entry_digest").len(), 64);
        assert_eq!(
            integer(source, "recorded_at"),
            integer(recorded, "recorded_at")
        );
        assert!(!denied.render().contains(text(reference, "vid")));
        assert!(rows(data(&first), "draft_entries").is_empty());
        assert_eq!(integer(data(&first), "proposed_count"), 18);
        assert_eq!(integer(data(&first), "unmatched_count"), 2);
        assert_eq!(head(&f.book), before + 1);
        entries.push(plan(&f, "march", "plan-19", "2.00", "SALE-19"));
        entries.push(plan(&f, "march", "plan-20", "3.00", "SALE-20"));
        let at = (before + 1).to_string();
        historical[9] = &at;
        assert_eq!(data(&ok_privileged(&f.book, &historical)), data(&first));
        let full = ok_privileged(&f.book, &review);
        let result = data(&full);
        assert_eq!(result.get("draft_source"), Some(source));
        assert_eq!(
            rows(result, "added_exact_lines"),
            [Json::Int(19), Json::Int(20)]
        );
        assert_eq!(rows(result, "draft_entries").len(), 2);
        assert_eq!(text(result, "closing_difference"), "0.00 USD");
        assert_eq!(integer(result, "proposed_count"), 20);
        assert_eq!(integer(result, "confirmed_count"), 0);
        for (i, line) in rows(result, "proposals").iter().enumerate() {
            assert_eq!(line.get("confirmation_command"), Some(&Json::Null));
            assert_eq!(text(line.get("entry_ref").unwrap(), "vid"), entries[i]);
            assert_eq!(
                text(line.get("reference").unwrap(), "source"),
                format!("draft:{}", text(line, "line_document_oid"))
            );
            assert_eq!(
                line.get("line_document_oid"),
                Some(&rows(recorded, "line_oids")[i])
            );
        }
        assert_eq!(trial(), balances);
        assert_eq!(head(&f.book), before + 3);

        // A separate authorized import creates a distinct receipt. Even
        // with the same manifest, it cannot satisfy another draft selector.
        let imported = ok(
            &f.book,
            &[
                "bank",
                "import",
                &path,
                "--bank-format",
                "camt053",
                "--instrument",
                "OPERATING",
                "--expect-manifest",
                manifest,
            ],
        );
        assert_eq!(data(&imported).get("line_oids"), recorded.get("line_oids"));
        assert_eq!(run_privileged(&f.book, &other).0, 2);
        assert_eq!(run_privileged(&f.book, &other[..4]).0, 2);
        let scoped = ok_privileged(&f.book, &review);
        let by_name = ok_privileged(&f.book, &review[..4]);
        assert_eq!(data(&by_name), data(&scoped));
        let ordinary = ok_privileged(&f.book, &native);
        assert_eq!(text(data(&scoped), "continuity"), "draft_only");
        assert_eq!(text(data(&ordinary), "continuity"), "unlinked");
        assert_eq!(data(&scoped).get("draft_source"), Some(source));
        assert_eq!(data(&ordinary).get("draft_source"), Some(&Json::Null));
        assert_ne!(
            rows(data(&scoped), "proposals")[0].get("proposal_digest"),
            rows(data(&ordinary), "proposals")[0].get("proposal_digest")
        );
        finish_reviewed_march_close(&f, manifest, &entries);
    }

    #[test]
    fn supplied_camt_review_pins_intake_and_all_twenty_matches_through_march_close() {
        let f = Fixture::new();
        close_run::register_bank(&f, "OPERATING", "1000");
        let (statement, mut entries) = march_camt_with_eighteen_posted_sales(&f);
        ok(&f.book, &["draft", "new", "march", "--as", "preparer"]);
        entries.push(plan(&f, "march", "plan-19", "2.00", "SALE-19"));
        entries.push(plan(&f, "march", "plan-20", "3.00", "SALE-20"));
        let before = head(&f.book);
        let review = preview(
            &f,
            &[
                "--draft",
                "march",
                "--bank-format",
                "camt053",
                "--instrument",
                "OPERATING",
            ],
            &statement,
            0,
        );
        assert_eq!(head(&f.book), before);
        assert_eq!(text(data(&review), "continuity"), "unretained_preview");
        assert_eq!(data(&review).get("draft_source"), Some(&Json::Null));
        assert_eq!(rows(data(&review), "unchanged_exact_lines").len(), 18);
        assert_eq!(
            rows(data(&review), "added_exact_lines"),
            [Json::Int(19), Json::Int(20)]
        );
        let manifest = text(data(&review), "manifest_oid");
        let path = f.file("march.xml", &statement);
        let import = [
            "bank",
            "import",
            &path,
            "--bank-format",
            "camt053",
            "--instrument",
            "OPERATING",
            "--expect-manifest",
            manifest,
        ];
        let imported = ok(&f.book, &import);
        assert_eq!(text(data(&imported), "manifest_oid"), manifest);
        let retry = ok(&f.book, &import);
        assert_eq!(
            data(&retry).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        assert_eq!(
            text(data(&retry), "receipt_hash"),
            text(data(&imported), "receipt_hash")
        );
        assert_eq!(head(&f.book), before + 1);
        finish_reviewed_march_close(&f, manifest, &entries);
    }

    fn finish_reviewed_march_close(f: &Fixture, manifest: &str, entries: &[String]) {
        use close_run::CONTROLLER;
        let period = "FY2026-P03";
        let trial = || {
            let report = ok(&f.book, &["tb", "--period", period]);
            data(&report).get("rows").unwrap().clone()
        };
        let before = trial();
        let review = ok_privileged(
            &f.book,
            &[
                "bank",
                "match",
                "--import",
                manifest,
                "--draft",
                "march",
                "--instrument",
                "OPERATING",
            ],
        );
        let proposals = rows(data(&review), "proposals");
        assert_eq!(proposals.len(), entries.len());
        for (proposal, entry) in proposals.iter().zip(entries) {
            assert_eq!(text(proposal.get("entry_ref").unwrap(), "vid"), entry);
            assert_eq!(proposal.get("confirmation_command"), Some(&Json::Null));
        }
        assert_eq!(text(data(&review), "closing_difference"), "0.00 USD");
        let events = certified_events(
            &f.book,
            &[
                "close",
                "dry-run",
                "--draft",
                "march",
                "--period",
                period,
                "--certify",
            ],
        );
        let certificate = events
            .iter()
            .find(|event| text(event, "event") == "report_certificate")
            .unwrap();
        let oid = text(data(certificate), "oid");
        let tasks = format!(
            r#"[{{"id":"post","certificate":"C:{oid}"}},{{"id":"bank","depends_on":["post"],"verify_bank_reconciliation":"D:{manifest}"}},{{"id":"finish","depends_on":["bank"],"transition":"soft-close"}}]"#
        );
        ok(
            &f.book,
            &[
                "close",
                "start",
                "--run",
                "march-cash",
                "--period",
                period,
                "--tasks",
                &tasks,
                "--as",
                CONTROLLER,
                "--grant",
                "reconcile",
            ],
        );
        assert_eq!(trial(), before);
        let step = |task: &'static str| {
            vec![
                "close",
                "step",
                "--run",
                "march-cash",
                "--task",
                task,
                "--as",
                CONTROLLER,
                "--grant",
                "reconcile",
                "--yes",
            ]
        };
        let once = |args: &[&str]| {
            let at = head(&f.book);
            let done = ok(&f.book, args);
            assert_eq!(head(&f.book), at + 1);
            let retried = ok(&f.book, args);
            assert_eq!(
                data(&retried).get("already_recorded"),
                Some(&Json::Bool(true))
            );
            assert_eq!(data(&retried).get("receipt"), data(&done).get("receipt"));
            assert_eq!(head(&f.book), at + 1);
            done
        };
        once(&step("post"));
        let posted = trial();
        assert_ne!(posted, before);
        let at = head(&f.book);
        assert_ne!(run(&f.book, &step("bank")).0, 0);
        assert_eq!(head(&f.book), at, "a balanced draft is no attestation");
        let native = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
        let live = rows(data(&native), "proposals");
        assert_eq!(live.len(), entries.len());
        let mut decisions = BTreeSet::new();
        for (index, line) in live.iter().enumerate() {
            assert_eq!(text(line.get("entry_ref").unwrap(), "vid"), entries[index]);
            assert_ne!(
                text(line, "proposal_digest"),
                text(&proposals[index], "proposal_digest")
            );
            let args = confirmation_args(&native, index, "bank-reviewer");
            let confirmed = confirm_selection(&f.book, &args);
            assert!(decisions.insert(text(data(&confirmed), "match_vid").to_owned()));
        }
        let status = ok_privileged(&f.book, &["bank", "status", "--import", manifest]);
        assert_eq!(
            integer(data(&status), "confirmed_lines"),
            entries.len() as i128
        );
        assert_eq!(integer(data(&status), "remaining_lines"), 0);
        let closed = reconcile_selection(&f.book, &reconciliation_args(manifest, head(&f.book)));
        let attestation = data(&closed).get("reconciliation").unwrap();
        let matches = rows(attestation, "matches");
        assert_eq!(matches.len(), entries.len());
        assert_eq!(
            matches
                .iter()
                .map(|reference| text(reference, "vid").to_owned())
                .collect::<BTreeSet<_>>(),
            decisions
        );
        let verified = once(&step("bank"));
        assert_eq!(
            text(data(&verified).get("receipt").unwrap(), "effect"),
            text(attestation, "attestation_vid")
        );
        let at = head(&f.book);
        let plan = close_run::portfolio_final_plan(f, "soft-close-march");
        assert_eq!(head(&f.book), at);
        let mut finish = step("finish");
        finish.extend(["--plan", &plan]);
        let done = once(&finish);
        assert_eq!(
            data(&done).get("run").unwrap().get("complete"),
            Some(&Json::Bool(true))
        );
        let state = ok(&f.book, &["explain", "period", period]);
        let transitions = rows(data(&state), "transitions");
        assert_eq!(transitions.len(), 2);
        assert_eq!(text(&transitions[1], "to"), "SoftClosed");
        assert_eq!(text(&transitions[1], "effective_date"), "2026-03-31");
        assert_eq!(trial(), posted);
        ok(&f.book, &["verify", "registers", "--fiscal-year", "2026"]);
    }

    #[test]
    fn draft_selection_never_turns_an_import_or_confirmation_into_a_native_write() {
        let f = Fixture::new();
        let imported = f.import("governed.csv", "csv", &statement_csv("95.00"));
        let manifest = text(data(&imported), "manifest_oid");
        let at = head(&f.book);
        let selector = format!("draft:{manifest}");
        for (args, says) in [
            (
                vec!["bank", "confirm", "--import", manifest, "--draft", "march"],
                "--draft is not a flag of `fa bank confirm`; it belongs to bank import|match",
            ),
            (
                vec!["bank", "confirm", "--import", &selector],
                "without --draft",
            ),
        ] {
            let (rc, error) = run_privileged(&f.book, &args);
            assert_eq!(rc, 2, "{}", error.render());
            assert!(error.render().contains(says), "{}", error.render());
            assert!(!error.render().contains(manifest));
        }
        for args in [
            vec!["bank", "import", "absent.xml", "--draft", "march"],
            vec![
                "bank", "match", "--import", manifest, "--draft", "a", "--draft", "b",
            ],
        ] {
            let (rc, error) = run_privileged(&f.book, &args);
            assert_eq!(rc, 2, "{}", error.render());
            assert!(error.render().contains("--draft"));
        }
        let (rc, error) = run(
            &f.book,
            &["bank", "match", "--import", manifest, "--draft", "missing"],
        );
        assert_eq!(rc, 3, "{}", error.render());
        assert_eq!(text(data(&error), "refusal_id"), "FA-REF-142");
        assert!(!error.render().contains("SALE-1"));
        assert_eq!(head(&f.book), at);
    }
}

fn confirmation_args(matched: &Json, index: usize, confirmer: &str) -> Vec<String> {
    let report = data(matched);
    let proposal = &rows(report, "proposals")[index];
    let mut args = vec![
        "bank".into(),
        "confirm".into(),
        "--import".into(),
        text(report, "manifest_oid").into(),
        "--line-ordinal".into(),
        integer(proposal, "line_ordinal").to_string(),
        "--proposal-digest".into(),
        text(proposal, "proposal_digest").into(),
        "--source-known-at".into(),
        integer(report, "known_at").to_string(),
        "--proposer".into(),
        text(proposal, "proposer").into(),
        "--as".into(),
        confirmer.into(),
    ];
    // Omit the default deliberately: a three-day proposal must be usable with
    // the CLI default, while a narrower selection carries its original window.
    let window = integer(report, "date_window");
    if window != 3 {
        args.extend(["--date-window".into(), window.to_string()]);
    }
    args
}

fn confirm_selection(book: &Path, args: &[String]) -> Json {
    ok_privileged(book, &args.iter().map(String::as_str).collect::<Vec<_>>())
}

fn reconciliation_args(manifest: &str, reviewed: i128) -> Vec<String> {
    vec![
        "bank".into(),
        "reconcile".into(),
        "--import".into(),
        manifest.into(),
        "--source-known-at".into(),
        reviewed.to_string(),
        "--as".into(),
        "statement-reviewer".into(),
        "--yes".into(),
    ]
}

fn reconcile_selection(book: &Path, args: &[String]) -> Json {
    ok_privileged(book, &args.iter().map(String::as_str).collect::<Vec<_>>())
}

fn reconciliation_state(status: &Json) -> &Json {
    let states = rows(data(status), "reconciliations");
    assert_eq!(states.len(), 1, "one immutable statement close: {status:?}");
    &states[0]
}

#[test]
fn exact_bank_reconciliation_carries_opening_cash_and_survives_reopen_retry_and_drift() {
    let f = Fixture::new();
    ok(&f.book, &["period", "open", "FY2026-P02"]);
    f.post("opening-cash", "2026-02-28", "debit", "500.00", "OPENING");
    f.post(
        "statement-sale",
        "2026-03-10",
        "debit",
        "100.00",
        "MIDMONTH",
    );
    // Already recorded activity after the statement date must be excluded
    // even though it belongs to the same accounting period.
    f.post("after-statement", "2026-03-25", "debit", "25.00", "LATER");
    let imported = f.import("midmonth.csv", "csv", &format!(
        "{CSV_HEADER}1,BANK-MIDMONTH,USD,2026-03-15,500.00,600.00,2026-03-10,2026-03-10,CRDT,100.00,Private customer,MIDMONTH\n"
    ));
    let manifest = text(data(&imported), "manifest_oid");
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    let confirmed = confirm_selection(&f.book, &confirmation_args(&matched, 0, "cash-reviewer"));
    let reviewed = head(&f.book);
    let args = reconciliation_args(manifest, reviewed);
    let argv: Vec<_> = args.iter().map(String::as_str).collect();
    let before_tb = ok(&f.book, &["tb", "--as-of", "2026-03-15"]);

    let without_yes: Vec<_> = argv.iter().copied().filter(|arg| *arg != "--yes").collect();
    let (exit, refused) = run_privileged(&f.book, &without_yes);
    assert_eq!(exit, 7, "{refused:?}");
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-007");
    assert_eq!(head(&f.book), reviewed);
    for selector in [None, Some("HEAD"), Some("2026-03-15T00:00:00Z")] {
        let mut invalid = vec!["bank", "reconcile", "--import", manifest, "--yes"];
        if let Some(selector) = selector {
            invalid.extend(["--source-known-at", selector]);
        }
        let (exit, refused) = run_privileged(&f.book, &invalid);
        assert_eq!(exit, 2, "{selector:?}: {refused:?}");
        assert_eq!(head(&f.book), reviewed);
    }
    let (exit, refused) = run(&f.book, &argv);
    assert_eq!(
        exit, 3,
        "governed source is not implicitly disclosed: {refused:?}"
    );
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-142");
    assert_eq!(head(&f.book), reviewed);

    let closed = reconcile_selection(&f.book, &args);
    assert_eq!(text(&closed, "event"), "bank_reconciled");
    let original = data(&closed).get("reconciliation").unwrap();
    assert_eq!(text(original, "scope"), "exact_statement_close");
    assert_eq!(text(original, "statement_date"), "2026-03-15");
    assert_eq!(text(original, "cash_balance"), "600.00 USD");
    assert_eq!(integer(original, "evaluated_known_at"), reviewed);
    assert_eq!(integer(original, "recorded_at"), reviewed + 1);
    assert_eq!(original.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(rows(original, "matches").len(), 1);
    assert_eq!(
        rows(original, "matches")[0].get("vid"),
        data(&confirmed).get("match_vid")
    );
    let closed_at = head(&f.book);
    let after_tb = ok(&f.book, &["tb", "--as-of", "2026-03-15"]);
    assert_eq!(data(&after_tb).get("rows"), data(&before_tb).get("rows"));

    // Every command opens a fresh process. This metadata read requires no
    // privileged source access and must independently verify the old claim.
    let status = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    assert_eq!(text(&status, "event"), "bank_reconciliation_status");
    assert_eq!(text(data(&status), "reconciled_through"), "2026-03-15");
    assert_eq!(integer(data(&status), "drifted_count"), 0);
    let clean = reconciliation_state(&status);
    for (field, expected) in [
        ("historical_claim_verified", true),
        ("balance_drift", false),
        ("cash_drift", false),
        ("match_drift", false),
    ] {
        assert_eq!(
            clean.get(field),
            Some(&Json::Bool(expected)),
            "{field}: {status:?}"
        );
    }
    assert!(rows(clean, "changed_entries").is_empty());
    assert!(rows(clean, "citing_entries").is_empty());
    assert!(!status.render().contains("Private customer"));
    let retry = reconcile_selection(&f.book, &args);
    let retry = data(&retry).get("reconciliation").unwrap();
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    for field in [
        "attestation_vid",
        "attestation_digest",
        "recorded_at",
        "cash_fold_digest",
        "matches",
    ] {
        assert_eq!(
            retry.get(field),
            original.get(field),
            "retry preserves {field}"
        );
    }
    assert_eq!(head(&f.book), closed_at);

    // Unprotected later dates remain ordinary postings and do not create
    // drift in the statement's earlier cash prefix.
    f.post("future-cash", "2026-03-20", "debit", "7.00", "FUTURE");
    let future = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    assert_eq!(integer(data(&future), "drifted_count"), 0);

    let late = f.file("late-cash.json", r#"{"effective_date":"2026-03-12","idempotency_key":"late-cash","legs":[{"side":"debit","account":"1000","amount":"1.00 USD"},{"side":"credit","account":"4000","amount":"1.00 USD"}]}"#);
    let before = head(&f.book);
    let (exit, refused) = run(
        &f.book,
        &["post", "--intent", &late, "--evidence", &f.evidence],
    );
    assert_eq!(exit, 7, "{refused:?}");
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-011");
    assert!(text(data(&refused), "message").contains("reconcile"));
    assert_eq!(head(&f.book), before);
    let posted = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &late,
            "--evidence",
            &f.evidence,
            "--grant",
            "reconcile",
        ],
    );
    let drifted = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    let state = reconciliation_state(&drifted);
    assert_eq!(text(state, "cash_balance"), "601.00 USD");
    assert_eq!(
        state.get("historical_claim_verified"),
        Some(&Json::Bool(true))
    );
    assert_eq!(state.get("balance_drift"), Some(&Json::Bool(true)));
    assert_eq!(state.get("cash_drift"), Some(&Json::Bool(true)));
    assert_eq!(state.get("match_drift"), Some(&Json::Bool(false)));
    assert_eq!(
        rows(state, "changed_entries")[0].get("vid"),
        data(&posted).get("vid")
    );
    assert_eq!(
        rows(state, "citing_entries")[0].get("vid"),
        data(&posted).get("vid")
    );

    // Returning to the same amount does not erase changed contributions.
    let offset = f.file("late-offset.json", r#"{"effective_date":"2026-03-12","idempotency_key":"late-offset","legs":[{"side":"credit","account":"1000","amount":"1.00 USD"},{"side":"debit","account":"6000","amount":"1.00 USD"}]}"#);
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &offset,
            "--evidence",
            &f.evidence,
            "--grant",
            "reconcile",
        ],
    );
    let offset_status = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    let state = reconciliation_state(&offset_status);
    assert_eq!(text(state, "cash_balance"), "600.00 USD");
    assert_eq!(state.get("balance_drift"), Some(&Json::Bool(false)));
    assert_eq!(state.get("cash_drift"), Some(&Json::Bool(true)));
    assert_eq!(rows(state, "changed_entries").len(), 2);
    assert_eq!(rows(state, "citing_entries").len(), 2);

    let mut release = unmatch_args(&confirmed);
    release.push("--yes".into());
    ok(
        &f.book,
        &release.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let released = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    assert_eq!(
        reconciliation_state(&released).get("match_drift"),
        Some(&Json::Bool(true))
    );
    assert_eq!(text(data(&released), "reconciled_through"), "2026-03-15");
    let historical = ok(
        &f.book,
        &[
            "bank",
            "reconciliation",
            "--import",
            manifest,
            "--as-known-at",
            &closed_at.to_string(),
        ],
    );
    assert_eq!(data(&historical), data(&status));
    assert_eq!(
        integer(historical.get("coordinate").unwrap(), "known_at"),
        closed_at
    );
    let before = head(&f.book);
    let retry = reconcile_selection(&f.book, &args);
    assert_eq!(
        data(&retry)
            .get("reconciliation")
            .unwrap()
            .get("attestation_digest"),
        original.get("attestation_digest")
    );
    assert_eq!(
        head(&f.book),
        before,
        "retry never reactivates released matches or rewrites the close"
    );
}

#[test]
fn reconciled_cash_scenarios_preserve_native_coordinates_and_planner_authority() {
    let f = Fixture::new();
    f.post("scenario-source", "2026-03-10", "debit", "100.00", "SOURCE");

    // Retained certificates and checkpoints are omitted accounting objects,
    // but their real source sequences precede the import, confirmations and
    // close. A compressed replay would invalidate the immutable native claim.
    let retained = certified_events(&f.book, &["tb", "--as-of", "2026-03-15", "--certify"]);
    assert_eq!(retained.len(), 2);
    assert_eq!(text(&retained[1], "event"), "report_certificate");
    let retained_locator = format!("C:{}", text(data(&retained[1]), "oid"));
    let retained_at = head(&f.book);
    ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    assert!(head(&f.book) > retained_at);
    let imported = f.import("scenario-statement.csv", "csv", &format!(
        "{CSV_HEADER}1,BANK-SCENARIO,USD,2026-03-15,0.00,100.00,2026-03-10,2026-03-10,CRDT,100.00,Customer,SOURCE\n"
    ));
    let manifest = text(data(&imported), "manifest_oid");
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    confirm_selection(
        &f.book,
        &confirmation_args(&matched, 0, "scenario-reviewer"),
    );
    // The evaluated prefix itself may be maintenance. It must exist as an
    // actual native scratch sequence even though SeqMap floors to equivalent
    // accounting state and never pairs the source checkpoint as accounting.
    ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    let reviewed = head(&f.book);
    let close_args = reconciliation_args(manifest, reviewed);
    let closed = reconcile_selection(&f.book, &close_args);
    let original = data(&closed).get("reconciliation").unwrap();
    assert_eq!(integer(original, "evaluated_known_at"), reviewed);
    assert_eq!(integer(original, "recorded_at"), reviewed + 1);
    let before_tb = ok(&f.book, &["tb", "--as-of", "2026-03-15"]);
    let forked = ok(
        &f.book,
        &[
            "scenario",
            "fork",
            "protected-cash",
            "--from",
            "2026-03-01",
            "--evidence",
            &f.evidence,
        ],
    );
    let fork_at = integer(data(&forked), "fork_at");
    let intent = f.file("scenario-late.json", r#"{"effective_date":"2026-03-12","idempotency_key":"scenario-late","legs":[{"side":"debit","account":"1000","amount":"1.00 USD"},{"side":"credit","account":"4000","amount":"1.00 USD"}]}"#);
    let before = head(&f.book);
    let (exit, denied) = run(
        &f.book,
        &[
            "scenario",
            "run",
            "protected-cash",
            "--intent",
            &intent,
            "--evidence",
            &f.evidence,
        ],
    );
    assert_eq!(exit, 7, "{denied:?}");
    assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-011");
    assert!(text(data(&denied), "message").contains("reconcile"));
    assert_eq!(head(&f.book), before, "a refused rehearsal records nothing");

    let authorized = [
        "scenario",
        "run",
        "protected-cash",
        "--intent",
        &intent,
        "--evidence",
        &f.evidence,
        "--grant",
        "reconcile",
    ];
    let planned = ok(&f.book, &authorized);
    assert_eq!(data(&planned).get("rehearsed"), Some(&Json::Bool(true)));
    assert_eq!(integer(data(&planned), "ordinal"), 1);
    assert_eq!(
        head(&f.book),
        before + 1,
        "only the scenario record publishes"
    );
    let retried = ok(&f.book, &authorized);
    assert_eq!(
        data(&retried).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), before + 1);

    // Each command cold-opens the book. A read-only diff uses the authority
    // retained with the planner's intent, not authority invented for a reader.
    let diff = ok(
        &f.book,
        &[
            "scenario",
            "diff",
            "protected-cash",
            "--period",
            "FY2026-P03",
        ],
    );
    assert_eq!(integer(data(&diff), "fork_at"), fork_at);
    assert_eq!(integer(data(&diff), "scenario_known_at"), fork_at + 1);
    let deltas: Vec<_> = rows(data(&diff), "rows")
        .iter()
        .map(|row| (text(row, "code"), text(row, "delta")))
        .collect();
    assert_eq!(deltas, [("1000", "1.00 USD"), ("4000", "-1.00 USD")]);
    let certified = certified_events(
        &f.book,
        &[
            "scenario",
            "diff",
            "protected-cash",
            "--period",
            "FY2026-P03",
            "--certify",
        ],
    );
    assert_eq!(certified.len(), 2);
    assert_eq!(data(&certified[0]), data(&diff));
    let encoded = text(data(&certified[1]), "bytes");
    let bytes: Vec<u8> = (0..encoded.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&encoded[i..i + 2], 16).unwrap())
        .collect();
    let mut reader = fa_model::Reader::new(&bytes);
    assert_eq!(
        reader.bytes(64, "scenario certificate format").unwrap(),
        b"fa:scenario-diff-certificate:v2"
    );
    assert_eq!(
        text(data(&certified[1]), "output_format"),
        "fa:scenario-diff:v1"
    );
    let locator = format!("C:{}", text(data(&certified[1]), "oid"));
    let before_replay = head(&f.book);
    let replayed = ok(&f.book, &["replay", &locator]);
    assert_eq!(data(&replayed), data(&diff));
    assert_eq!(head(&f.book), before_replay);
    let original_report = ok(&f.book, &["replay", &retained_locator]);
    assert_eq!(
        data(&original_report).get("rows"),
        data(&retained[0]).get("rows")
    );

    let after_tb = ok(&f.book, &["tb", "--as-of", "2026-03-15"]);
    assert_eq!(data(&after_tb).get("rows"), data(&before_tb).get("rows"));
    let status = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    assert_eq!(integer(data(&status), "drifted_count"), 0);
    let state = reconciliation_state(&status);
    assert_eq!(
        state.get("historical_claim_verified"),
        Some(&Json::Bool(true))
    );
    assert!(rows(state, "changed_entries").is_empty());
    assert!(rows(state, "citing_entries").is_empty());
    let retry = reconcile_selection(&f.book, &close_args);
    let retry = data(&retry).get("reconciliation").unwrap();
    for field in [
        "attestation_vid",
        "attestation_digest",
        "cash_fold_digest",
        "evaluated_known_at",
        "recorded_at",
        "matches",
    ] {
        assert_eq!(retry.get(field), original.get(field), "immutable {field}");
    }
}

/// A restatement moves cash of a month whose bank account somebody has
/// reconciled. The scenario, and later the posting of the approved case, each
/// refuse for want of one right; the same command with that right goes through.
#[test]
fn a_restatement_touching_reconciled_cash_is_posted_by_following_the_refusals() {
    let f = Fixture::new();
    let sale = f.post("sale", "2026-03-10", "debit", "100.00", "SALE");
    let imported = f.import("march.csv", "csv", &format!(
        "{CSV_HEADER}1,BANK-1,USD,2026-03-31,0.00,100.00,2026-03-10,2026-03-10,CRDT,100.00,Customer,SALE\n"
    ));
    let manifest = text(data(&imported), "manifest_oid");
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    confirm_selection(&f.book, &confirmation_args(&matched, 0, "cash-reviewer"));
    reconcile_selection(&f.book, &reconciliation_args(manifest, head(&f.book)));
    ok(&f.book, &["period", "soft-close", "FY2026-P03"]);
    ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--yes",
        ],
    );

    let with_the_right_it_asks_for = |args: &[&str]| {
        let before = head(&f.book);
        let (exit, refused) = run(&f.book, args);
        assert_eq!(exit, 7, "{args:?}: {}", refused.render());
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-011");
        assert_eq!(head(&f.book), before, "a refused command writes nothing");
        let fix = data(&refused).get("refusal").and_then(|r| r.get("fix"));
        let right = rows(fix.expect("a fix"), "rerun_with");
        let again: Vec<&str> = args
            .iter()
            .copied()
            .chain(right.iter().filter_map(Json::as_str))
            .collect();
        assert_eq!(again[args.len()..], ["--grant", "reconcile"]);
        ok(&f.book, &again)
    };

    ok(
        &f.book,
        &[
            "case",
            "open",
            "--kind",
            "Restatement",
            "--periods",
            "FY2026-P03",
            "--determined-on",
            "2026-04-02",
            "--authority",
            &f.evidence,
        ],
    );
    ok(
        &f.book,
        &["scenario", "fork", "restated", "--as", "analyst"],
    );
    let intent = f.file(
        "restatement.json",
        &format!(
            r#"{{"class":"Restatement","restates":"{}","reason":"WrongAmount","idempotency_key":"restated-sale","legs":[{{"side":"debit","account":"4000","amount":"5.00 USD"}},{{"side":"credit","account":"1000","amount":"5.00 USD"}}]}}"#,
            text(data(&sale), "vid")
        ),
    );
    with_the_right_it_asks_for(&[
        "scenario", "run", "restated", "--as", "analyst", "--grant", "restate", "--intent", &intent,
    ]);
    let rehearsal = f.dir.join("rehearsal.cert").display().to_string();
    certified_events(
        &f.book,
        &[
            "scenario",
            "diff",
            "restated",
            "--period",
            "FY2026-P03",
            "--certificate-out",
            &rehearsal,
        ],
    );
    ok(
        &f.book,
        &["case", "rehearse", "1", "--certificate", &rehearsal],
    );
    let manifest_to_sign = ok(&f.book, &["case", "approve", "1", "--dry-run"]);
    let digest = text(data(&manifest_to_sign), "digest");
    let [first, second] = ["controller", "partner"].map(|who| {
        let key = cli_support::signing_key(&f.book, who);
        let args = [
            "approve",
            "--proposal",
            digest,
            "--sign-key",
            &key,
            "--as",
            who,
        ];
        text(data(&ok(&f.book, &args)), "approval_vid").to_string()
    });
    ok(
        &f.book,
        &[
            "case",
            "approve",
            "1",
            "--approval",
            &first,
            "--approval",
            &second,
        ],
    );
    let posted = with_the_right_it_asks_for(&["case", "post", "1"]);
    assert_eq!(text(data(&posted).get("case").unwrap(), "state"), "Posted");

    // The close stands as it was signed, and says that its cash has changed.
    let status = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    let state = reconciliation_state(&status);
    assert_eq!(text(state, "cash_balance"), "95.00 USD");
    assert_eq!(state.get("cash_drift"), Some(&Json::Bool(true)));
    assert_eq!(rows(state, "citing_entries").len(), 1);
}

#[test]
fn soft_closed_scenarios_preserve_only_granted_posting_authority_on_cold_replay() {
    let f = Fixture::new();
    f.post("soft-source", "2026-03-10", "debit", "100.00", "SOURCE");
    ok(&f.book, &["period", "soft-close", "FY2026-P03"]);
    let trunk = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    ok(&f.book, &["scenario", "fork", "soft-review"]);
    let original = f.file("soft-original.json", r#"{"effective_date":"2026-03-12","idempotency_key":"soft-original","legs":[{"side":"debit","account":"1000","amount":"1.00 USD"},{"side":"credit","account":"4000","amount":"1.00 USD"}]}"#);
    let before = head(&f.book);
    for grants in [
        Vec::new(),
        vec![
            "--grant",
            "post_closed",
            "--grant",
            "close",
            "--grant",
            "restate",
        ],
    ] {
        let mut args = vec![
            "scenario",
            "run",
            "soft-review",
            "--intent",
            &original,
            "--evidence",
            &f.evidence,
        ];
        args.extend(grants);
        let (exit, denied) = run(&f.book, &args);
        assert_eq!(exit, 7, "{denied:?}");
        assert_eq!(text(data(&denied), "refusal_id"), "FA-REF-011");
        assert!(text(data(&denied), "message").contains("post_softclosed"));
        assert_eq!(head(&f.book), before, "missing authority records nothing");
    }
    let planned = ok(
        &f.book,
        &[
            "scenario",
            "run",
            "soft-review",
            "--intent",
            &original,
            "--evidence",
            &f.evidence,
            "--grant",
            "post_softclosed",
        ],
    );
    assert_eq!(data(&planned).get("rehearsed"), Some(&Json::Bool(true)));
    assert_eq!(integer(data(&planned), "ordinal"), 1);
    assert_eq!(head(&f.book), before + 1);

    // Adjusting is already admissible in SoftClosed with Post alone. The
    // scratch capability must preserve exceptions, not require new ones.
    let adjustment = f.file("soft-adjustment.json", r#"{"class":"Adjusting","effective_date":"2026-03-12","idempotency_key":"soft-adjustment","legs":[{"side":"debit","account":"1000","amount":"2.00 USD"},{"side":"credit","account":"4000","amount":"2.00 USD"}]}"#);
    let planned = ok(
        &f.book,
        &[
            "scenario",
            "run",
            "soft-review",
            "--intent",
            &adjustment,
            "--evidence",
            &f.evidence,
        ],
    );
    assert_eq!(integer(data(&planned), "ordinal"), 2);
    assert_eq!(head(&f.book), before + 2, "only scenario records publish");
    let diff = ok(
        &f.book,
        &["scenario", "diff", "soft-review", "--period", "FY2026-P03"],
    );
    let deltas: Vec<_> = rows(data(&diff), "rows")
        .iter()
        .map(|row| (text(row, "code"), text(row, "delta")))
        .collect();
    assert_eq!(deltas, [("1000", "3.00 USD"), ("4000", "-3.00 USD")]);
    let certified = certified_events(
        &f.book,
        &[
            "scenario",
            "diff",
            "soft-review",
            "--period",
            "FY2026-P03",
            "--certify",
        ],
    );
    assert_eq!(certified.len(), 2);
    assert_eq!(data(&certified[0]), data(&diff));
    let locator = format!("C:{}", text(data(&certified[1]), "oid"));

    // A later real period close does not change the scenario's historical
    // fork. Every command cold-opens the directory book, including replay.
    ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--yes",
        ],
    );
    ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    let before_replay = head(&f.book);
    let replayed = ok(&f.book, &["replay", &locator]);
    assert_eq!(data(&replayed), data(&diff));
    assert_eq!(head(&f.book), before_replay);
    let after = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    assert_eq!(data(&after).get("rows"), data(&trunk).get("rows"));
}

#[test]
fn closed_adjustment_scenarios_keep_post_closed_and_independent_approvals() {
    let f = Fixture::new();
    f.post("closed-source", "2026-03-10", "debit", "100.00", "SOURCE");
    let adjustment = f.file("closed-adjustment.json", r#"{"class":"Adjusting","effective_date":"2026-03-12","idempotency_key":"closed-adjustment","legs":[{"side":"debit","account":"1000","amount":"1.00 USD"},{"side":"credit","account":"4000","amount":"1.00 USD"}]}"#);
    let plan_path = f.dir.join("closed-adjustment.plan");
    let before_plan = head(&f.book);
    let planned = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &adjustment,
            "--evidence",
            &f.evidence,
            "--dry-run",
            "--plan-out",
            plan_path.to_str().unwrap(),
        ],
    );
    assert_eq!(head(&f.book), before_plan);
    let plan = fa::PostPlan::decode(&std::fs::read(&plan_path).unwrap()).unwrap();
    let approval = ok(
        &f.book,
        &[
            "approve",
            "--proposal",
            text(data(&planned), "proposal_digest"),
            "--as",
            "independent-close-reviewer",
            "--sign-key",
            &cli_support::signing_key(&f.book, "independent-close-reviewer"),
        ],
    );
    let approval_ref = fa_model::ApprovalRef {
        approval_vid: fgdb_types::VId(
            u128::from_str_radix(text(data(&approval), "approval_vid"), 16).unwrap(),
        ),
        approved_digest: plan.certificate().proposal_digest,
    };
    ok(&f.book, &["period", "soft-close", "FY2026-P03"]);
    ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--yes",
        ],
    );
    let forked = ok(&f.book, &["scenario", "fork", "closed-review"]);
    assert!(integer(data(&approval), "recorded_at") < integer(data(&forked), "fork_at"));
    let trunk = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    let before = head(&f.book);
    {
        // Preserve the exact sealed proposal prepared by the real CLI. A
        // JSON reconstruction would reseal it and invalidate the approval.
        // The old PostPlan is never committed: the scenario reruns the intent
        // under the now-Closed period and retains its own planning record.
        let keys = fa::BookKeys::load(&f.book.join("book.keys")).unwrap();
        let mut book = fa::Book::open_dir(&f.book, keys, fa::Entropy::production()).unwrap();
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        let principal = fa_model::principal_vid("operator");
        let intent =
            fa::PostIntent::new(plan.intent().proposal().clone(), vec![approval_ref]).unwrap();
        let missing_op =
            fa::Capability::embedded(principal, &["post", "close", "restate"]).unwrap();
        let refusal = book
            .run_in_scenario(missing_op, "closed-review", intent.clone())
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, "FA-REF-011");
        assert!(refusal.message.contains("post_closed"));
        assert_eq!(i128::from(book.head(&read_cap).unwrap().unwrap().0), before);
        let granted = fa::Capability::embedded(principal, &["post", "post_closed"]).unwrap();
        let refusal = book
            .run_in_scenario(granted.clone(), "closed-review", plan.intent().clone())
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, "FA-REF-012", "{refusal:?}");
        assert_eq!(i128::from(book.head(&read_cap).unwrap().unwrap().0), before);
        let rehearsed = book
            .run_in_scenario(granted.clone(), "closed-review", intent.clone())
            .unwrap()
            .unwrap();
        assert!(rehearsed.rehearsed.is_some());
        assert_eq!(rehearsed.ordinal, 1);
        assert_eq!(
            i128::from(book.head(&read_cap).unwrap().unwrap().0),
            before + 1
        );
        let retry = book
            .run_in_scenario(granted, "closed-review", intent)
            .unwrap()
            .unwrap();
        assert!(retry.recorded.already_recorded);
        assert_eq!(
            i128::from(book.head(&read_cap).unwrap().unwrap().0),
            before + 1
        );
    }

    let diff = ok(
        &f.book,
        &[
            "scenario",
            "diff",
            "closed-review",
            "--period",
            "FY2026-P03",
        ],
    );
    let deltas: Vec<_> = rows(data(&diff), "rows")
        .iter()
        .map(|row| (text(row, "code"), text(row, "delta")))
        .collect();
    assert_eq!(deltas, [("1000", "1.00 USD"), ("4000", "-1.00 USD")]);
    let certified = certified_events(
        &f.book,
        &[
            "scenario",
            "diff",
            "closed-review",
            "--period",
            "FY2026-P03",
            "--certify",
        ],
    );
    assert_eq!(certified.len(), 2);
    assert_eq!(data(&certified[0]), data(&diff));
    let locator = format!("C:{}", text(data(&certified[1]), "oid"));
    ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    let before_replay = head(&f.book);
    let replayed = ok(&f.book, &["replay", &locator]);
    assert_eq!(data(&replayed), data(&diff));
    assert_eq!(head(&f.book), before_replay);
    let after = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    assert_eq!(data(&after).get("rows"), data(&trunk).get("rows"));
}

#[test]
fn bank_drift_becomes_typed_recorded_findings_with_replayable_original_workpapers() {
    const PROCEDURE: &str = "recon.bank_statement_drift";
    let f = Fixture::new();
    let before = head(&f.book);
    let (exit, refused) = run(&f.book, &["finding", "record", PROCEDURE]);
    assert_eq!(
        exit, 7,
        "missing reconcile refuses even an empty bank population: {refused:?}"
    );
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-011");
    assert_eq!(head(&f.book), before);

    f.post(
        "finding-source-cash",
        "2026-03-10",
        "debit",
        "100.00",
        "SOURCE",
    );
    let imported = f.import("finding-statement.csv", "csv", &format!(
        "{CSV_HEADER}1,BANK-FINDING,USD,2026-03-15,0.00,100.00,2026-03-10,2026-03-10,CRDT,100.00,Private bank customer,SOURCE\n"
    ));
    let manifest = text(data(&imported), "manifest_oid");
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    let confirmed = confirm_selection(
        &f.book,
        &confirmation_args(&matched, 0, "finding-cash-reviewer"),
    );
    let closed = reconcile_selection(&f.book, &reconciliation_args(manifest, head(&f.book)));
    let close = data(&closed).get("reconciliation").unwrap();
    let attestation = text(close, "attestation_vid");
    let closed_at = head(&f.book).to_string();
    let clean = ok(
        &f.book,
        &[
            "finding",
            "record",
            PROCEDURE,
            "--known-at",
            &closed_at,
            "--grant",
            "reconcile",
        ],
    );
    assert_eq!(integer(data(&clean), "finding_count"), 0);
    assert_eq!(
        integer(data(&clean), "source_known_at").to_string(),
        closed_at
    );

    let late = f.file("finding-late.json", r#"{"effective_date":"2026-03-12","idempotency_key":"finding-late","legs":[{"side":"debit","account":"1000","amount":"1.00 USD"},{"side":"credit","account":"4000","amount":"1.00 USD"}]}"#);
    let posted = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &late,
            "--evidence",
            &f.evidence,
            "--grant",
            "reconcile",
        ],
    );
    let late_entry = text(data(&posted), "vid");
    let late_at = head(&f.book).to_string();
    let balance_run = ok(
        &f.book,
        &[
            "finding",
            "record",
            PROCEDURE,
            "--known-at",
            &late_at,
            "--grant",
            "reconcile",
        ],
    );
    assert_eq!(text(&balance_run, "event"), "findings_recorded");
    assert_eq!(integer(data(&balance_run), "finding_count"), 1);
    let certificate = text(data(&balance_run), "certificate");
    let published_at = integer(data(&balance_run), "recorded_at");

    let (exit, refused) = run(&f.book, &["finding", "list", "--certificate", certificate]);
    assert_eq!(
        exit, 7,
        "saved certificate grants no bank observation authority: {refused:?}"
    );
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-011");
    let listed = ok(
        &f.book,
        &[
            "finding",
            "list",
            "--certificate",
            certificate,
            "--grant",
            "reconcile",
        ],
    );
    let findings = rows(data(&listed), "findings");
    assert_eq!(findings.len(), 1);
    let finding_id = text(&findings[0], "finding_vid");
    let original_finding = findings[0].get("finding").unwrap();
    let statistic = original_finding.get("statistic").unwrap();
    assert_eq!(text(statistic, "name"), "bank_statement_balance_drift");
    assert_eq!(integer(statistic, "value"), 100);
    assert_eq!(integer(statistic, "scale"), 2);
    let citations = rows(original_finding, "cites");
    assert!(
        citations.iter().any(|cite| {
            text(cite, "kind") == "attestation"
                && cite.get("attestation") == Some(&Json::Str(attestation.into()))
                && cite.get("entry") == Some(&Json::Null)
        }),
        "the native close is a typed attestation, never a fabricated Entry"
    );
    assert!(citations.iter().any(|cite| {
        text(cite, "kind") == "entry" && cite.get("entry") == Some(&Json::Str(late_entry.into()))
    }));
    let selected = ok(
        &f.book,
        &["finding", "show", finding_id, "--grant", "reconcile"],
    );
    assert_eq!(
        data(&selected).get("row").unwrap().get("finding"),
        Some(original_finding)
    );
    assert!(!listed.render().contains("Private bank customer"));

    // An unrecorded observation is a read: a bound investigator needs
    // Reconcile, but neither Produce nor a monetary posting capability.
    let observer = LaunchAuthority::new(
        f.book.clone(),
        None,
        "bank-drift-observer",
        LaunchProfile::Preparer,
        &["read", "reconcile"],
    )
    .unwrap();
    let args = [
        "procedure",
        "run",
        PROCEDURE,
        "--known-at",
        &late_at,
        "--json",
    ]
    .map(str::to_string);
    let (exit, output) = fa_with_authority(
        &args,
        Files {
            cwd: Some(f.dir.clone()),
            stdin: Stdin::Missing,
        },
        &observer,
        true,
    );
    assert_eq!(
        exit, 0,
        "an unrecorded observation requires no Produce: {output:?}"
    );
    let observed = json::parse(output.stdout.lines().last().unwrap()).unwrap();
    assert_eq!(
        rows(data(&observed), "findings"),
        std::slice::from_ref(original_finding)
    );

    let review = ok(
        &f.book,
        &[
            "finding",
            "review",
            finding_id,
            "--action",
            "acknowledge",
            "--note",
            "The retained close predates this admitted cash correction.",
            "--as",
            "bank-drift-reviewer",
            "--grant",
            "reconcile",
            "--yes",
        ],
    );
    assert_eq!(
        text(data(&review).get("review").unwrap(), "action"),
        "acknowledge"
    );
    let reviewed_at = head(&f.book).to_string();
    let selected = ok(
        &f.book,
        &["finding", "show", finding_id, "--grant", "reconcile"],
    );
    let row = data(&selected).get("row").unwrap();
    assert_eq!(text(row, "status"), "Reviewed");
    assert_eq!(row.get("finding"), Some(original_finding));

    let reviewed_path = f.dir.join("bank-drift-review.fawp");
    ok(
        &f.book,
        &[
            "finding",
            "export",
            "--certificate",
            certificate,
            "--grant",
            "reconcile",
            "--include-reviews",
            "--known-at",
            &reviewed_at,
            "--export-format",
            "canonical",
            "--out",
            reviewed_path.to_str().unwrap(),
        ],
    );

    let packet_path = f.dir.join("bank-drift.fawp");
    let exported = ok(
        &f.book,
        &[
            "finding",
            "export",
            "--certificate",
            certificate,
            "--grant",
            "reconcile",
            "--export-format",
            "canonical",
            "--out",
            packet_path.to_str().unwrap(),
        ],
    );
    let packet_bytes = std::fs::read(&packet_path).unwrap();
    let packet = fa::findings::FindingWorkpaper::decode(&packet_bytes).unwrap();
    assert_eq!(packet.id(), text(data(&exported), "workpaper"));
    assert_eq!(i128::from(packet.recorded_at().0), published_at);
    assert!(
        packet
            .markdown()
            .contains(&format!("Attestation {attestation}"))
    );
    assert!(packet.jsonl().contains(&format!(
        "\"kind\":\"attestation\",\"vid\":\"{attestation}\""
    )));
    assert!(!packet.markdown().contains("Private bank customer"));
    let source = fa::ProcedureCertificate::decode(packet.certificate_bytes()).unwrap();
    assert_eq!(source.known_at().0.to_string(), late_at);
    assert_eq!(source.report().findings.len(), 1);
    let native_attestation = fgdb_types::VId(u128::from_str_radix(attestation, 16).unwrap());
    assert!(
        source.report().findings[0]
            .cites
            .contains(&fa_lantern::Cite::Attestation(native_attestation))
    );
    let artifact_path = f.dir.join("bank-drift-procedure.fac");
    std::fs::write(&artifact_path, packet.certificate_bytes()).unwrap();

    // Returning the cash amount to its original value does not erase the
    // changed contribution set. Releasing a match is a separate exact drift.
    let offset = f.file("finding-offset.json", r#"{"effective_date":"2026-03-12","idempotency_key":"finding-offset","legs":[{"side":"credit","account":"1000","amount":"1.00 USD"},{"side":"debit","account":"6000","amount":"1.00 USD"}]}"#);
    let offset_posted = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &offset,
            "--evidence",
            &f.evidence,
            "--grant",
            "reconcile",
        ],
    );
    let mut release = unmatch_args(&confirmed);
    release.push("--yes".into());
    ok(
        &f.book,
        &release.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let changed_at = head(&f.book).to_string();
    let changed = ok(
        &f.book,
        &[
            "finding",
            "record",
            PROCEDURE,
            "--known-at",
            &changed_at,
            "--grant",
            "reconcile",
        ],
    );
    assert_eq!(integer(data(&changed), "finding_count"), 2);
    let changed_certificate = text(data(&changed), "certificate");
    let changes = ok(
        &f.book,
        &[
            "finding",
            "list",
            "--certificate",
            changed_certificate,
            "--grant",
            "reconcile",
        ],
    );
    let changes = rows(data(&changes), "findings");
    let changed_value = |name: &str| {
        changes
            .iter()
            .map(|row| row.get("finding").unwrap())
            .find(|finding| text(finding.get("statistic").unwrap(), "name") == name)
            .expect(name)
    };
    let contribution = changed_value("bank_statement_contribution_drift");
    assert_eq!(integer(contribution.get("statistic").unwrap(), "value"), 2);
    for entry in [late_entry, text(data(&offset_posted), "vid")] {
        assert!(rows(contribution, "cites").iter().any(|cite| {
            text(cite, "kind") == "entry" && cite.get("entry") == Some(&Json::Str(entry.into()))
        }));
    }
    let match_drift = changed_value("bank_statement_match_drift");
    assert_eq!(integer(match_drift.get("statistic").unwrap(), "value"), 1);
    for finding in [contribution, match_drift] {
        assert!(rows(finding, "cites").iter().any(|cite| {
            text(cite, "kind") == "attestation"
                && cite.get("attestation") == Some(&Json::Str(attestation.into()))
        }));
    }
    assert!(changes.iter().all(|row| {
        text(
            row.get("finding").unwrap().get("statistic").unwrap(),
            "name",
        ) != "bank_statement_balance_drift"
    }));
    let net_packet_path = f.dir.join("bank-net-zero-drift.fawp");
    ok(
        &f.book,
        &[
            "finding",
            "export",
            "--certificate",
            changed_certificate,
            "--grant",
            "reconcile",
            "--export-format",
            "canonical",
            "--out",
            net_packet_path.to_str().unwrap(),
        ],
    );

    // A further lawful cash change cannot rewrite either original observation.
    let later = f.file("finding-later.json", r#"{"effective_date":"2026-03-14","idempotency_key":"finding-later","legs":[{"side":"debit","account":"1000","amount":"2.00 USD"},{"side":"credit","account":"4000","amount":"2.00 USD"}]}"#);
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &later,
            "--evidence",
            &f.evidence,
            "--grant",
            "reconcile",
        ],
    );
    let frontier = head(&f.book);
    let (exit, refused) = run(&f.book, &["finding", "runs"]);
    assert_eq!(
        exit, 7,
        "inventory returns no partial bank page: {refused:?}"
    );
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-011");
    let inventory = ok(&f.book, &["finding", "runs", "--grant", "reconcile"]);
    assert_eq!(integer(data(&inventory), "total_recorded_runs"), 3);
    assert_eq!(integer(data(&inventory), "page_count"), 3);
    assert!(
        rows(data(&inventory), "runs")
            .iter()
            .all(|run| text(run, "procedure") == PROCEDURE)
    );
    let (exit, refused) = run(
        &f.book,
        &["finding", "replay", packet_path.to_str().unwrap()],
    );
    assert_eq!(
        exit, 7,
        "portable bytes do not confer bank authority: {refused:?}"
    );
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-011");
    for (path, expected_count, expected_at) in [
        (&packet_path, 1, late_at.as_str()),
        (&net_packet_path, 2, changed_at.as_str()),
    ] {
        let replayed = ok(
            &f.book,
            &[
                "finding",
                "replay",
                path.to_str().unwrap(),
                "--grant",
                "reconcile",
            ],
        );
        assert_eq!(text(&replayed, "event"), "finding_replayed");
        assert_eq!(integer(data(&replayed), "finding_count"), expected_count);
        assert_eq!(
            integer(data(&replayed), "source_known_at").to_string(),
            expected_at
        );
    }
    let reviewed = ok(
        &f.book,
        &[
            "finding",
            "replay",
            reviewed_path.to_str().unwrap(),
            "--grant",
            "reconcile",
            "--certificate",
            certificate,
            "--known-at",
            &reviewed_at,
        ],
    );
    assert_eq!(integer(data(&reviewed), "finding_count"), 1);
    assert_eq!(
        integer(data(&reviewed), "source_known_at").to_string(),
        late_at
    );
    assert_eq!(
        integer(data(&reviewed), "review_known_at").to_string(),
        reviewed_at
    );
    assert_eq!(
        data(&reviewed).get("includes_reviews"),
        Some(&Json::Bool(true))
    );
    let analytic = ok(
        &f.book,
        &[
            "replay",
            artifact_path.to_str().unwrap(),
            "--grant",
            "reconcile",
        ],
    );
    assert_eq!(text(&analytic, "event"), "procedure_run");
    assert_eq!(integer(data(&analytic), "known_at").to_string(), late_at);
    assert_eq!(
        rows(data(&analytic), "findings"),
        std::slice::from_ref(original_finding)
    );
    let retry = ok(
        &f.book,
        &[
            "finding",
            "record",
            "--certificate",
            certificate,
            "--grant",
            "reconcile",
        ],
    );
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(integer(data(&retry), "recorded_at"), published_at);
    let second_path = f.dir.join("bank-drift-again.fawp");
    ok(
        &f.book,
        &[
            "finding",
            "export",
            "--certificate",
            certificate,
            "--grant",
            "reconcile",
            "--export-format",
            "canonical",
            "--out",
            second_path.to_str().unwrap(),
        ],
    );
    assert_eq!(std::fs::read(second_path).unwrap(), packet_bytes);
    assert_eq!(
        head(&f.book),
        frontier,
        "read, replay, export and exact retry publish no new history"
    );
}

#[test]
fn bank_drift_admission_precedes_open_and_read_only_procedures_keep_their_authority() {
    const PROCEDURE: &str = "recon.bank_statement_drift";
    let f = Fixture::new();
    let missing = f.dir.join("bank-procedure-no-book");
    let producer_without_reconcile = LaunchAuthority::new(
        missing.clone(),
        None,
        "bank-drift-denied",
        LaunchProfile::Preparer,
        &["read", "produce"],
    )
    .unwrap();
    for args in [
        ["procedure", "run", PROCEDURE, "--json"],
        ["finding", "record", PROCEDURE, "--json"],
    ] {
        let (exit, output) = fa_with_authority(
            &args.map(str::to_string),
            Files {
                cwd: Some(f.dir.clone()),
                stdin: Stdin::Missing,
            },
            &producer_without_reconcile,
            true,
        );
        assert_eq!(
            exit, 7,
            "missing Reconcile must precede a cold open: {output:?}"
        );
        let refused = json::parse(output.stdout.lines().last().unwrap()).unwrap();
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-011");
        assert_eq!(refused.get("book"), Some(&Json::Null));
    }
    assert!(!missing.exists());

    let before = head(&f.book);
    let reader = LaunchAuthority::new(
        f.book.clone(),
        None,
        "ordinary-procedure-reader",
        LaunchProfile::Preparer,
        &["read"],
    )
    .unwrap();
    let args = ["procedure", "run", "jet.weekend", "--json"].map(str::to_string);
    let (exit, output) = fa_with_authority(
        &args,
        Files {
            cwd: Some(f.dir.clone()),
            stdin: Stdin::Missing,
        },
        &reader,
        true,
    );
    assert_eq!(
        exit, 0,
        "ordinary procedures do not gain a Reconcile requirement: {output:?}"
    );
    let observed = json::parse(output.stdout.lines().last().unwrap()).unwrap();
    assert_eq!(integer(data(&observed), "finding_count"), 0);
    assert_eq!(
        head(&f.book),
        before + access_events_since(&f.book, before),
        "only the token session's AccessEvents were written"
    );
}

#[test]
fn bank_reconciliation_refuses_unmatched_stale_unbalanced_and_postdated_closes() {
    let f = Fixture::new();
    f.post("unclosed-sale", "2026-03-10", "debit", "100.00", "UNCLOSED");
    let imported = f.import("unclosed.csv", "csv", &format!(
        "{CSV_HEADER}1,BANK-UNCLOSED,USD,2026-03-15,0.00,100.00,2026-03-10,2026-03-10,CRDT,100.00,Customer,UNCLOSED\n"
    ));
    let manifest = text(data(&imported), "manifest_oid");
    let before = head(&f.book);
    let args = reconciliation_args(manifest, before);
    let (exit, refused) = run_privileged(
        &f.book,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(exit, 3, "{refused:?}");
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-168");
    assert!(text(data(&refused), "message").contains("active confirmation"));
    assert_eq!(head(&f.book), before);
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    confirm_selection(
        &f.book,
        &confirmation_args(&matched, 0, "statement-confirmer"),
    );
    let (exit, refused) = run_privileged(
        &f.book,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(
        exit, 6,
        "a new close cannot borrow an old reviewed prefix: {refused:?}"
    );
    f.post(
        "unreported-cash",
        "2026-03-11",
        "debit",
        "1.00",
        "DIFFERENCE",
    );
    let before = head(&f.book);
    let args = reconciliation_args(manifest, before);
    let (exit, refused) = run_privileged(
        &f.book,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(exit, 3, "{refused:?}");
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-168");
    assert!(text(data(&refused), "message").contains("cumulative posted cash"));
    assert_eq!(head(&f.book), before);
    let status = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    assert_eq!(integer(data(&status), "reconciliation_count"), 0);
    assert_eq!(data(&status).get("reconciled_through"), Some(&Json::Null));

    // The cumulative amount happens to tie, but the matched leg itself is
    // effective after the close. A matching date window cannot authorize it.
    let f = Fixture::new();
    f.post("earlier-cash", "2026-03-01", "debit", "100.00", "EARLIER");
    f.post(
        "postdated-cash",
        "2026-03-16",
        "debit",
        "100.00",
        "POSTDATED",
    );
    let imported = f.import("postdated.csv", "csv", &format!(
        "{CSV_HEADER}1,BANK-POSTDATED,USD,2026-03-15,0.00,100.00,2026-03-15,2026-03-15,CRDT,100.00,Customer,POSTDATED\n"
    ));
    let manifest = text(data(&imported), "manifest_oid");
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    confirm_selection(
        &f.book,
        &confirmation_args(&matched, 0, "postdate-confirmer"),
    );
    let before = head(&f.book);
    let args = reconciliation_args(manifest, before);
    let (exit, refused) = run_privileged(
        &f.book,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(exit, 3, "{refused:?}");
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-168");
    assert!(text(data(&refused), "message").contains("after the statement close date"));
    assert_eq!(head(&f.book), before);
}

#[test]
fn exact_confirmations_reopen_and_retry_without_changing_cash_or_reconciliation_state() {
    let f = Fixture::new();
    f.post("confirmed-sale", "2026-03-05", "debit", "150.00", "SALE-1");
    f.post("confirmed-bill", "2026-03-06", "credit", "50.00", "BILL-1");
    let imported = f.import("confirmation.csv", "csv", &statement_csv("95.00"));
    let manifest = text(data(&imported), "manifest_oid");
    let before_tb = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    let matched = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            manifest,
            "--as",
            "bank-preparer",
        ],
    );
    let proposals = rows(data(&matched), "proposals");
    let proposer = format!("{:032x}", fa_model::principal_vid("bank-preparer").0);
    for proposal in &proposals[..2] {
        assert_eq!(text(proposal, "proposer"), proposer);
        let command = text(proposal, "confirmation_command");
        assert!(command.contains("bank confirm"));
        assert!(command.contains(text(proposal, "proposal_digest")));
        assert!(command.contains(&proposer));
    }
    assert_eq!(proposals[2].get("confirmation_command"), Some(&Json::Null));
    let source_known_at = integer(data(&matched), "known_at");
    let before = head(&f.book);
    let args = confirmation_args(&matched, 0, "bank-reviewer");
    let confirmed = confirm_selection(&f.book, &args);
    assert_eq!(text(&confirmed, "event"), "bank_match_confirmed");
    let receipt = data(&confirmed);
    assert_eq!(receipt.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(integer(receipt, "recorded_at"), before + 1);
    assert_eq!(head(&f.book), before + 1);
    assert_eq!(text(receipt, "manifest_oid"), manifest);
    assert_eq!(
        integer(receipt, "line_ordinal"),
        integer(&proposals[0], "line_ordinal")
    );
    assert_eq!(
        text(receipt, "bank_line_oid"),
        text(&proposals[0], "bank_line_id")
    );
    assert_eq!(
        text(receipt, "line_document_oid"),
        text(&proposals[0], "line_document_oid")
    );
    assert_eq!(receipt.get("entry_ref"), proposals[0].get("entry_ref"));
    assert_eq!(receipt.get("leg_ordinal"), proposals[0].get("leg_ordinal"));
    assert_eq!(integer(receipt, "source_known_at"), source_known_at);
    assert_eq!(
        text(receipt, "proposal_digest"),
        text(&proposals[0], "proposal_digest")
    );
    assert_eq!(text(receipt, "proposer"), proposer);
    assert_eq!(
        text(receipt, "confirmed_by"),
        format!("{:032x}", fa_model::principal_vid("bank-reviewer").0)
    );
    assert_eq!(text(receipt, "match_vid").len(), 32);
    assert_eq!(text(receipt, "match_digest").len(), 64);
    assert_eq!(
        text(confirmed.get("authority").unwrap(), "principal"),
        "bank-reviewer"
    );

    // Every helper starts a fresh process. A different authorized caller must
    // recover the original decision and attribution after reopening the book.
    let after = head(&f.book);
    let retry = confirm_selection(
        &f.book,
        &confirmation_args(&matched, 0, "bank-retry-operator"),
    );
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    for key in [
        "match_vid",
        "match_digest",
        "recorded_at",
        "manifest_oid",
        "line_ordinal",
        "line_document_oid",
        "bank_line_oid",
        "entry_ref",
        "leg_ordinal",
        "proposer",
        "confirmed_by",
        "source_known_at",
        "proposal_digest",
    ] {
        assert_eq!(data(&retry).get(key), receipt.get(key), "retained {key}");
    }
    assert_eq!(
        text(retry.get("authority").unwrap(), "principal"),
        "bank-retry-operator"
    );
    assert_eq!(head(&f.book), after);

    let status = ok_privileged(&f.book, &["bank", "status", "--import", manifest]);
    assert_eq!(text(&status, "event"), "bank_confirmation_status");
    let inventory = data(&status);
    assert_eq!(text(inventory, "scope"), "recorded_confirmations");
    assert_eq!(integer(inventory, "line_count"), 3);
    assert_eq!(integer(inventory, "confirmed_lines"), 1);
    assert_eq!(integer(inventory, "remaining_lines"), 2);
    assert_eq!(inventory.get("reconciled_through"), Some(&Json::Null));
    let saved = rows(inventory, "confirmations");
    assert_eq!(saved.len(), 1);
    for key in [
        "match_vid",
        "match_digest",
        "recorded_at",
        "confirmed_by",
        "entry_ref",
        "leg_ordinal",
    ] {
        assert_eq!(saved[0].get(key), receipt.get(key), "inventory {key}");
    }
    let historical = ok_privileged(
        &f.book,
        &[
            "bank",
            "status",
            "--import",
            manifest,
            "--as-known-at",
            &source_known_at.to_string(),
        ],
    );
    assert_eq!(integer(data(&historical), "known_at"), source_known_at);
    assert_eq!(
        integer(historical.get("coordinate").unwrap(), "known_at"),
        source_known_at
    );
    assert_eq!(integer(data(&historical), "confirmed_lines"), 0);
    assert_eq!(integer(data(&historical), "remaining_lines"), 3);
    assert!(rows(data(&historical), "confirmations").is_empty());
    assert_eq!(head(&f.book), after);

    // The original report also authorizes its distinct outflow selection. Its
    // unmatched bank fee remains a missing posting, never an automatic entry.
    let bill = confirm_selection(&f.book, &confirmation_args(&matched, 1, "bank-reviewer"));
    assert_eq!(data(&bill).get("entry_ref"), proposals[1].get("entry_ref"));
    let status = ok_privileged(&f.book, &["bank", "status", "--import", manifest]);
    assert_eq!(integer(data(&status), "confirmed_lines"), 2);
    assert_eq!(integer(data(&status), "remaining_lines"), 1);
    assert_eq!(data(&status).get("reconciled_through"), Some(&Json::Null));
    let after_tb = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    for key in ["rows", "unit_totals", "pending_unit_totals", "balanced"] {
        assert_eq!(
            data(&after_tb).get(key),
            data(&before_tb).get(key),
            "unchanged {key}"
        );
    }
}

#[test]
fn confirmation_identity_preserves_two_cash_leg_ordinals_in_one_entry() {
    let f = Fixture::new();
    let intent = f.file(
        "two-confirmable-legs.json",
        r#"{"effective_date":"2026-03-05","idempotency_key":"two-confirmable-legs","legs":[{"side":"debit","account":"1000","amount":"60.00 USD","memo":"A"},{"side":"debit","account":"1000","amount":"40.00 USD","memo":"B"},{"side":"credit","account":"4000","amount":"100.00 USD"}]}"#,
    );
    ok(
        &f.book,
        &["post", "--intent", &intent, "--evidence", &f.evidence],
    );
    let raw = format!(
        "{CSV_HEADER}1,BANK-123,USD,2026-03-31,0.00,100.00,2026-03-05,2026-03-05,CRDT,40.00,Customer,B\n1,BANK-123,USD,2026-03-31,0.00,100.00,2026-03-05,2026-03-05,CRDT,60.00,Customer,A\n"
    );
    let imported = f.import("two-confirmable-legs.csv", "csv", &raw);
    let manifest = text(data(&imported), "manifest_oid");
    let before_tb = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    let matched = ok_privileged(
        &f.book,
        &["bank", "match", "--import", manifest, "--date-window", "0"],
    );
    let proposals = rows(data(&matched), "proposals");
    assert_eq!(proposals[0].get("entry_ref"), proposals[1].get("entry_ref"));
    assert_eq!(integer(&proposals[0], "leg_ordinal"), 1);
    assert_eq!(integer(&proposals[1], "leg_ordinal"), 0);
    let first = confirm_selection(&f.book, &confirmation_args(&matched, 0, "bank-reviewer"));
    let second = confirm_selection(&f.book, &confirmation_args(&matched, 1, "bank-reviewer"));
    assert_eq!(
        data(&first).get("entry_ref"),
        data(&second).get("entry_ref")
    );
    assert_eq!(integer(data(&first), "leg_ordinal"), 1);
    assert_eq!(integer(data(&second), "leg_ordinal"), 0);
    assert_ne!(
        text(data(&first), "match_vid"),
        text(data(&second), "match_vid")
    );
    assert_ne!(
        text(data(&first), "match_digest"),
        text(data(&second), "match_digest")
    );
    let status = ok_privileged(&f.book, &["bank", "status", "--import", manifest]);
    assert_eq!(integer(data(&status), "confirmed_lines"), 2);
    assert_eq!(integer(data(&status), "remaining_lines"), 0);
    assert_eq!(data(&status).get("reconciled_through"), Some(&Json::Null));
    let mut ordinals: Vec<_> = rows(data(&status), "confirmations")
        .iter()
        .map(|row| integer(row, "leg_ordinal"))
        .collect();
    ordinals.sort_unstable();
    assert_eq!(ordinals, [0, 1]);
    let after_tb = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    assert_eq!(data(&after_tb).get("rows"), data(&before_tb).get("rows"));
}

#[test]
fn different_statements_cannot_confirm_the_same_cash_leg_twice() {
    let f = Fixture::new();
    f.post("single-claimed-leg", "2026-03-05", "debit", "100.00", "ONE");
    let raw = format!(
        "{CSV_HEADER}1,BANK-123,USD,2026-03-31,0.00,100.00,2026-03-05,2026-03-05,CRDT,100.00,Customer,ONE\n"
    );
    let first = f.import("first-claim.csv", "csv", &raw);
    let second = f.import(
        "second-claim.csv",
        "csv",
        &raw.replace("\n1,BANK-123", "\n2,BANK-123"),
    );
    let first_manifest = text(data(&first), "manifest_oid");
    let second_manifest = text(data(&second), "manifest_oid");
    assert_ne!(first_manifest, second_manifest);
    let first_match = ok_privileged(&f.book, &["bank", "match", "--import", first_manifest]);
    let second_match = ok_privileged(&f.book, &["bank", "match", "--import", second_manifest]);
    let first_proposal = &rows(data(&first_match), "proposals")[0];
    let second_proposal = &rows(data(&second_match), "proposals")[0];
    assert_eq!(
        first_proposal.get("entry_ref"),
        second_proposal.get("entry_ref")
    );
    assert_eq!(
        first_proposal.get("leg_ordinal"),
        second_proposal.get("leg_ordinal")
    );
    assert_eq!(integer(first_proposal, "eligible_candidate_count"), 1);
    assert_eq!(integer(second_proposal, "eligible_candidate_count"), 1);
    let recorded = confirm_selection(
        &f.book,
        &confirmation_args(&first_match, 0, "first-reviewer"),
    );
    let before = head(&f.book);
    let conflicting = confirmation_args(&second_match, 0, "second-reviewer");
    let (status, refusal) = run_privileged(
        &f.book,
        &conflicting.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(status, 6, "{}", refusal.render());
    assert_eq!(
        text(data(&refusal), "refusal_id"),
        fa_journal::refusal::code::IDEMPOTENCY_CONFLICT
    );
    assert_eq!(head(&f.book), before);
    let first_status = ok_privileged(&f.book, &["bank", "status", "--import", first_manifest]);
    assert_eq!(integer(data(&first_status), "confirmed_lines"), 1);
    assert_eq!(
        rows(data(&first_status), "confirmations")[0].get("match_digest"),
        data(&recorded).get("match_digest")
    );
    let second_status = ok_privileged(&f.book, &["bank", "status", "--import", second_manifest]);
    assert_eq!(integer(data(&second_status), "confirmed_lines"), 0);
    assert_eq!(integer(data(&second_status), "remaining_lines"), 1);
    assert!(rows(data(&second_status), "confirmations").is_empty());
    assert_eq!(head(&f.book), before);
}

#[test]
fn confirmation_refuses_unprivileged_forged_and_historically_unavailable_selections() {
    let f = Fixture::new();
    let raw = format!(
        "{CSV_HEADER}1,BANK-123,USD,2026-03-31,0.00,25.00,2026-03-05,2026-03-05,CRDT,25.00,Customer,PAY-25\n"
    );
    let imported = f.import("selection-boundary.csv", "csv", &raw);
    let imported_at = head(&f.book);
    f.post("later-known-cash", "2026-03-04", "debit", "25.00", "PAY-25");
    let manifest = text(data(&imported), "manifest_oid");
    let matched = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            manifest,
            "--as",
            "bank-preparer",
        ],
    );
    assert_eq!(integer(data(&matched), "proposed_count"), 1);
    let args = confirmation_args(&matched, 0, "bank-reviewer");
    let before = head(&f.book);
    let (status, refusal) = run(
        &f.book,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(status, 3, "{}", refusal.render());
    assert_eq!(text(data(&refusal), "refusal_id"), "FA-REF-142");
    assert!(!refusal.render().contains("PAY-25"));
    assert_eq!(head(&f.book), before);

    let digest = text(&rows(data(&matched), "proposals")[0], "proposal_digest");
    let forged_digest = format!(
        "{}{}",
        if digest.starts_with('0') { '1' } else { '0' },
        &digest[1..]
    );
    for (flag, value) in [
        ("--proposal-digest", forged_digest),
        ("--source-known-at", imported_at.to_string()),
        ("--date-window", "0".into()),
    ] {
        let mut forged = args.clone();
        if let Some(position) = forged.iter().position(|arg| arg == flag) {
            forged[position + 1] = value;
        } else {
            forged.extend([flag.into(), value]);
        }
        let (status, refusal) = run_privileged(
            &f.book,
            &forged.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        assert_eq!(status, 3, "{flag}: {}", refusal.render());
        assert_eq!(text(data(&refusal), "refusal_id"), "FA-REF-168", "{flag}");
        assert_eq!(
            head(&f.book),
            before,
            "{flag} must claim neither line nor leg"
        );
    }
    let recorded = confirm_selection(&f.book, &args);
    assert_eq!(
        data(&recorded).get("already_recorded"),
        Some(&Json::Bool(false))
    );
    assert_eq!(integer(data(&recorded), "recorded_at"), before + 1);
}

#[test]
fn import_is_atomic_keeps_source_and_line_closure_and_is_content_idempotent() {
    let f = Fixture::new();
    let raw = statement_csv("95.00");
    let before = head(&f.book);
    let imported = f.import("statement.csv", "csv", &raw);
    assert_eq!(text(&imported, "event"), "bank_imported");
    let result = data(&imported);
    assert_eq!(integer(result, "line_count"), 3);
    assert_eq!(text(result, "closing_balance"), "95.00 USD");
    assert_eq!(
        head(&f.book),
        before + 1,
        "source, lines and manifest are one commit"
    );
    let source = ok_privileged(
        &f.book,
        &["document", "read", text(result, "statement_oid")],
    );
    assert_eq!(text(data(&source), "kind"), "BankStatement");
    assert_eq!(
        text(data(&source).get("text").unwrap(), "untrusted_content"),
        raw
    );
    for oid in rows(result, "line_oids") {
        let line = ok(&f.book, &["document", "read", oid.as_str().unwrap()]);
        assert_eq!(
            text(data(&line), "grade"),
            "AgentUpload",
            "derived text never upgrades provenance"
        );
        assert_eq!(
            text(data(&line), "mime"),
            "application/vnd.frankenaccounting.bank-line"
        );
    }
    let after = head(&f.book);
    let repeated = f.import("repeat.csv", "csv", &raw);
    assert_eq!(
        data(&repeated).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        text(data(&repeated), "manifest_oid"),
        text(result, "manifest_oid")
    );
    assert_eq!(
        text(data(&repeated), "receipt_hash"),
        text(result, "receipt_hash")
    );
    assert_eq!(head(&f.book), after);
    let other_path = f.file("other-uploader.csv", &raw);
    let other = ok(
        &f.book,
        &[
            "bank",
            "import",
            &other_path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--as",
            "second-uploader",
        ],
    );
    assert_eq!(
        data(&other).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        head(&f.book),
        after,
        "another authorized uploader does not duplicate an import"
    );
    ok(&f.book, &["verify", "registers", "--fiscal-year", "2026"]);
}

#[test]
fn exact_matches_reopen_with_bound_account_and_parser_and_never_confirm_or_post_fees() {
    let f = Fixture::new();
    f.post("sale", "2026-03-05", "debit", "150.00", "SALE-1");
    f.post("bill", "2026-03-06", "credit", "50.00", "BILL-1");
    f.post("in-transit", "2026-03-10", "debit", "20.00", "NEXT-STMT");
    let before_import = head(&f.book);
    let imported = f.import("match.csv", "csv", &statement_csv("95.00"));
    let manifest = text(data(&imported), "manifest_oid");
    let before = head(&f.book);
    let (status, unavailable) = run_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            manifest,
            "--as-known-at",
            &before_import.to_string(),
        ],
    );
    assert_eq!(status, 2, "{}", unavailable.render());
    assert_eq!(text(data(&unavailable), "refusal_id"), "FA-REF-103");
    assert_eq!(head(&f.book), before);
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    let result = data(&matched);
    assert_eq!(text(&matched, "event"), "bank_matches_proposed");
    assert_eq!(result.get("confirmed"), Some(&Json::Bool(false)));
    assert_eq!(integer(result, "proposed_count"), 2);
    assert_eq!(integer(result, "unmatched_count"), 1);
    assert_eq!(integer(result, "outstanding_count"), 1);
    assert_eq!(text(result, "candidate_from"), "2026-03-02");
    assert_eq!(text(result, "candidate_through"), "2026-04-03");
    assert_eq!(
        text(result, "outstanding_scope"),
        "unmatched_cash_legs_in_candidate_window"
    );
    assert_eq!(result.get("outstanding_complete"), Some(&Json::Bool(false)));
    assert_eq!(text(result, "book_closing_balance"), "120.00 USD");
    assert_eq!(text(result, "closing_difference"), "-25.00 USD");
    assert_progress(
        &matched,
        [
            ("0.00", "0.00"),
            ("0.00", "0.00"),
            ("150.00", "55.00"),
            ("150.00", "50.00"),
            ("0.00", "5.00"),
            ("20.00", "0.00"),
        ],
        3,
        false,
        false,
    );
    let proposals = rows(result, "proposals");
    assert_eq!(text(&proposals[0], "direction"), "inflow");
    assert_eq!(text(&proposals[1], "direction"), "outflow");
    assert_eq!(text(&proposals[2], "status"), "unmatched");
    for row in &proposals[..2] {
        assert_eq!(text(row, "status"), "proposed");
        assert!(
            row.get("entry_ref")
                .is_some_and(|value| value != &Json::Null)
        );
        assert_eq!(text(row, "decision_card_digest").len(), 64);
        assert!(!text(row, "decision_card").is_empty());
    }
    // A person reads the command that confirms each proposal, and none for the
    // unmatched line.
    let (status, printed, _) = cli_support::fa(
        Some(&f.book),
        &[
            "bank",
            "match",
            "--import",
            manifest,
            "--grant",
            "privileged",
        ],
    );
    assert_eq!(status, 0, "{printed}");
    let command =
        |index: usize| text(&proposals[index], "confirmation_command").trim_end_matches(" --json");
    let shown: Vec<_> = printed
        .lines()
        .filter(|line| line.contains("fa bank confirm "))
        .map(str::trim_start)
        .collect();
    assert_eq!(
        shown,
        [
            format!("line 1, 2026-03-05, inflow 150.00 USD: {}", command(0)),
            format!("line 2, 2026-03-06, outflow 50.00 USD: {}", command(1)),
        ],
        "{printed}"
    );
    assert!(!printed.contains("Without a command"), "{printed}");
    assert_eq!(head(&f.book), before);
    let replay = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    assert_eq!(
        matched, replay,
        "same retained inputs and prefix yield identical proposals"
    );
    f.post("late-booking", "2026-03-07", "credit", "5.00", "FEE-1");
    let original = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            manifest,
            "--as-known-at",
            &before.to_string(),
        ],
    );
    assert_eq!(integer(data(&original), "proposed_count"), 2);
    assert_eq!(
        integer(original.get("coordinate").unwrap(), "known_at"),
        before
    );
    let current = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    assert_eq!(integer(data(&current), "proposed_count"), 3);
    assert_eq!(integer(data(&current), "unmatched_count"), 0);
}

/// `--grant` is refused beside a token, so the command must not carry it there
/// (fa-cd41). Only a line that one entry fits has a command, and the text says so.
#[test]
fn a_token_session_gets_a_confirmation_command_that_its_token_may_run() {
    let f = Fixture::new();
    f.post("sale", "2026-03-05", "debit", "40.00", "SALE-1");
    f.post("same-one", "2026-03-05", "debit", "100.00", "ONE");
    f.post("same-two", "2026-03-05", "debit", "100.00", "TWO");
    let line = "1,BANK-123,USD,2026-03-31,0.00,140.00,2026-03-05,2026-03-05,CRDT";
    let raw = format!("{CSV_HEADER}{line},40.00,,\n{line},100.00,,\n");
    let imported = f.import("march.csv", "csv", &raw);
    let manifest = text(data(&imported), "manifest_oid");
    let token = f.dir.join("clerk.token").display().to_string();
    let mut issue = vec!["capability", "issue", "--holder", "clerk"];
    issue.extend(["--profile", "human", "--out", &token]);
    issue.extend(["--grant", "issue_capability"]);
    for op in ["read", "reconcile", "privileged"] {
        issue.extend(["--op", op, "--grant", op]);
    }
    ok(&f.book, &issue);

    // A token's read is journaled, so the head moves between the two calls.
    let at = head(&f.book).to_string();
    let mut session = vec!["--token", &token, "bank", "match"];
    session.extend(["--import", manifest, "--as-known-at", &at]);
    let matched = ok(&f.book, &session);
    let report = data(&matched);
    assert_eq!(integer(report, "proposed_count"), 2);
    let commands: Vec<_> = rows(report, "proposals")
        .iter()
        .filter_map(|row| row.get("confirmation_command")?.as_str())
        .collect();
    assert_eq!(commands.len(), 1, "{}", matched.render());
    let (status, printed, _) = cli_support::fa(Some(&f.book), &session);
    assert_eq!(status, 0, "{printed}");
    let typed = commands[0].trim_end_matches(" --json");
    assert!(printed.contains(typed), "{printed}");
    assert!(printed.contains("to run with the same token"), "{printed}");
    assert!(printed.contains("Without a command: 1."), "{printed}");

    let mut confirm = vec!["--token", &token];
    confirm.extend(typed.split_whitespace().skip(1));
    let confirmed = ok(&f.book, &confirm);
    assert_eq!(text(&confirmed, "event"), "bank_match_confirmed");
}

/// The commands for the open lines carry no `--grant` beside a token either,
/// and the text names the one that looks for older cash (fa-1lnf).
#[test]
fn a_token_session_looks_further_back_and_selects_with_the_printed_commands() {
    let f = Fixture::new();
    f.post("rent", "2026-03-01", "credit", "40.00", "CHEQUE 118");
    f.post("repair", "2026-03-02", "credit", "25.00", "Roof repair");
    let statement = march_statement(&[
        (-4_000, "CHEQUE 118"),
        (-2_500, "CHQ 0000119"),
        (15_000, "UNKNOWN"),
    ]);
    let imported = f.import("march.csv", "csv", &statement);
    let manifest = text(data(&imported), "manifest_oid");
    let token = f.dir.join("clerk.token").display().to_string();
    let mut issue = vec!["capability", "issue", "--holder", "clerk"];
    issue.extend(["--profile", "human", "--out", &token]);
    issue.extend(["--grant", "issue_capability"]);
    for op in ["read", "post", "reconcile", "privileged"] {
        issue.extend(["--op", op, "--grant", op]);
    }
    ok(&f.book, &issue);
    let clerk = |command: &str, filled: &[(&str, &str)]| {
        assert!(!command.contains("--grant"), "{command}");
        let mut args = vec!["--token".to_string(), token.clone()];
        args.extend(typed(command, filled));
        ok(
            &f.book,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    };

    let matched = clerk(&format!("fa bank match --import {manifest}"), &[]);
    let [cheque] = rows(offered(&matched, 0), "same_amount") else {
        panic!("the cheque: {}", matched.render());
    };
    let look = text(cheque, "match_command");
    let session = ["--token", &token, "bank", "match", "--import", manifest];
    let (status, printed, _) = cli_support::fa(Some(&f.book), &session);
    assert_eq!(status, 0, "{printed}");
    for expected in [
        "Only the date is in the way of 1 open line: one entry fits otherwise, at most 9 days away.",
        look.trim_end_matches(" --json"),
    ] {
        assert!(printed.contains(expected), "{expected}\n{printed}");
    }

    let wider = clerk(look, &[]);
    let line = &rows(data(&wider), "proposals")[0];
    assert_eq!(text(line, "status"), "proposed", "{}", line.render());
    let roof = only_command(offered(&wider, 1), "same_amount");
    let recorded = clerk(roof, &[WHY]);
    assert_eq!(text(&recorded, "event"), "bank_proposal_recorded");
}

#[test]
fn invalid_balances_float_syntax_and_wrong_account_unit_publish_nothing() {
    let f = Fixture::new();
    let cases = [
        ("unbalanced.csv", statement_csv("96.00"), "1000"),
        (
            "float.csv",
            statement_csv("95.00").replace("150.00", "1.5e2"),
            "1000",
        ),
        (
            "currency.csv",
            statement_csv("95.00").replace("USD", "EUR"),
            "1000",
        ),
        ("revenue.csv", statement_csv("95.00"), "4000"),
    ];
    let before = head(&f.book);
    for (name, raw, account) in cases {
        let path = f.file(name, &raw);
        let (status, output) = run(
            &f.book,
            &[
                "bank",
                "import",
                &path,
                "--bank-format",
                "csv",
                "--account",
                account,
            ],
        );
        assert!(status == 2 || status == 3, "{name}: {}", output.render());
        assert_eq!(text(&output, "event"), "error");
        assert_eq!(
            head(&f.book),
            before,
            "{name}: a refused statement leaves no document or import receipt"
        );
    }
}

#[test]
fn bank_instrument_resolves_before_files_or_connector_and_reuses_account_receipt() {
    let f = close_run::portfolio_fixture();
    close_run::register_bank(&f, "OPERATING", "1000");
    let at = head(&f.book);
    let missing = ["bank", "import", "missing.csv", "--bank-format", "csv"];
    for flags in [
        vec![],
        vec!["--instrument", " "],
        vec!["--account", "1000", "--instrument", "OPERATING"],
        vec!["--instrument", "OPERATING", "--instrument", "OPERATING"],
    ] {
        let (code, out) = run(&f.book, &[&missing[..], &flags].concat());
        assert_eq!(code, 2, "{}", out.render());
    }
    for args in [
        vec![
            "bank",
            "import",
            "missing.csv",
            "--bank-format",
            "csv",
            "--layout",
            "missing.json",
            "--instrument",
            "ABSENT",
        ],
        vec![
            "bank",
            "fetch",
            "--connector",
            "plaid",
            "--connector-account",
            "unused",
            "--since",
            "2026-03-01",
            "--instrument",
            "ABSENT",
        ],
    ] {
        let (code, out) = run(&f.book, &args);
        assert_eq!(code, 3, "{}", out.render());
        assert_eq!(text(data(&out), "refusal_id"), "FA-REF-004");
        assert!(out.render().contains("no such BankAccount"));
    }
    assert_eq!(head(&f.book), at);
    let path = f.file("march-instrument.csv", &statement_csv("95.00"));
    let by_bank = [
        "bank",
        "import",
        &path,
        "--bank-format",
        "csv",
        "--instrument",
        "OPERATING",
    ];
    let first = ok(&f.book, &by_bank);
    assert_eq!(text(data(&first), "account"), "1000");
    assert_eq!(text(data(&first), "unit"), "USD");
    assert_eq!(integer(data(&first), "line_count"), 3);
    assert_eq!(head(&f.book), at + 1);
    let direct = ok(
        &f.book,
        &[
            "bank",
            "import",
            &path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
        ],
    );
    for key in ["manifest_oid", "statement_oid", "line_oids", "receipt_hash"] {
        assert_eq!(
            data(&first).get(key).unwrap(),
            data(&direct).get(key).unwrap()
        );
    }
    assert_eq!(
        data(&direct).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), at + 1);
    close_run::register_bank(&f, "DUPLICATE", "1000");
    let ambiguous_at = head(&f.book);
    let (code, out) = run(&f.book, &by_bank);
    assert_eq!(code, 3, "{}", out.render());
    assert!(out.render().contains("unique account and unit"));
    assert_eq!(head(&f.book), ambiguous_at);
}

#[test]
fn instrument_currency_limits_even_an_existing_multicurrency_account_receipt() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Bank","type":"Asset","unit":"any"}]}"#,
    );
    close_run::register_bank(&f, "USD-BANK", "1000");
    let euro = statement_csv("95.00").replace(",USD,", ",EUR,");
    let path = f.file("euro.csv", &euro);
    let select = [
        "bank",
        "import",
        &path,
        "--bank-format",
        "csv",
        "--instrument",
        "USD-BANK",
    ];
    let refuse = || {
        let before = head(&f.book);
        let (code, out) = run(&f.book, &select);
        assert_eq!(code, 3, "{}", out.render());
        assert!(out.render().contains("registered bank instrument"));
        assert_eq!(head(&f.book), before);
    };
    refuse();
    let direct = f.import("euro-by-account.csv", "csv", &euro);
    assert_eq!(text(data(&direct), "unit"), "EUR");
    refuse();
}

#[test]
fn missing_authority_and_agent_import_refuse_before_reading_missing_input() {
    let f = Fixture::new();
    let before = head(&f.book);
    for (profile, ops, expected) in [
        (LaunchProfile::Preparer, &["post"][..], "FA-REF-011"),
        (
            LaunchProfile::Agent,
            &["read", "post", "reconcile"][..],
            "FA-REF-013",
        ),
    ] {
        let authority =
            LaunchAuthority::new(f.book.clone(), None, "bank-bound-agent", profile, ops).unwrap();
        for words in [
            &[
                "bank",
                "import",
                "-",
                "--bank-format",
                "csv",
                "--account",
                "1000",
                "--json",
            ][..],
            &["import", "qbo", "-", "--account", "1000", "--json"][..],
            &[
                "bank",
                "import",
                "-",
                "--bank-format",
                "csv",
                "--instrument",
                "ABSENT",
                "--json",
            ][..],
        ] {
            let args: Vec<_> = words.iter().map(|word| (*word).to_string()).collect();
            let (code, captured) = fa_with_authority(
                &args,
                Files {
                    cwd: Some(f.dir.clone()),
                    stdin: Stdin::Missing,
                },
                &authority,
                true,
            );
            assert_eq!(code, 7, "{captured:?}");
            let output = json::parse(captured.stdout.lines().last().unwrap()).unwrap();
            assert_eq!(text(data(&output), "refusal_id"), expected);
            assert!(!captured.stdout.contains("no input reached the daemon"));
            assert_eq!(head(&f.book), before);
        }
    }
}

#[test]
fn governed_sources_need_explicit_privilege_and_redacted_views_never_enable_matching() {
    let f = Fixture::new();
    let raw = statement_csv("95.00");
    let imported = f.import("governed.csv", "csv", &raw);
    let source = text(data(&imported), "statement_oid");
    let manifest = text(data(&imported), "manifest_oid");
    let before = head(&f.book);
    for args in [
        vec!["document", "read", source],
        vec!["bank", "match", "--import", manifest],
    ] {
        let (status, refused) = run(&f.book, &args);
        assert_eq!(status, 3, "{}", refused.render());
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-142");
        assert!(!refused.render().contains("BANK-123"));
        assert!(!refused.render().contains("SALE-1"));
        if args[0] == "bank" {
            assert!(text(data(&refused), "fix").contains("--grant privileged"));
        }
        assert_eq!(head(&f.book), before);
    }

    ok(&f.book, &["document", "redact", source]);
    let after_view = head(&f.book);
    let redacted = ok(&f.book, &["document", "read", source]);
    assert_eq!(text(data(&redacted), "view"), "redacted");
    assert_eq!(data(&redacted).get("bytes_hex"), Some(&Json::Null));
    assert_eq!(data(&redacted).get("text"), Some(&Json::Null));
    let (status, refused) = run(&f.book, &["bank", "match", "--import", manifest]);
    assert_eq!(status, 7, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-011");
    assert!(text(data(&refused), "fix").contains("--grant privileged"));

    for profile in [LaunchProfile::Agent, LaunchProfile::Preparer] {
        assert!(
            LaunchAuthority::new(
                f.book.clone(),
                None,
                "bank-template",
                profile,
                &["read", "reconcile", "privileged"],
            )
            .is_err(),
            "matching must not broaden a launch template's privilege ceiling"
        );
        let authority = LaunchAuthority::new(
            f.book.clone(),
            None,
            "bank-template",
            profile,
            &["read", "reconcile"],
        )
        .unwrap();
        let args = ["bank", "match", "--import", manifest, "--json"].map(str::to_string);
        let before_match = head(&f.book);
        let (status, captured) = fa_with_authority(
            &args,
            Files {
                cwd: Some(f.dir.clone()),
                stdin: Stdin::Missing,
            },
            &authority,
            true,
        );
        assert_eq!(status, 7, "{captured:?}");
        let refused = json::parse(captured.stdout.lines().last().unwrap()).unwrap();
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-011");
        assert!(!captured.stdout.contains("SALE-1"));
        assert_eq!(access_events_since(&f.book, before_match), 1);
        assert_eq!(
            head(&f.book),
            before_match + 1,
            "only the attempted read is published"
        );

        // The same session reads the governed source through its derived
        // view (fa-0x0): a document read is read admission, never the
        // trunk-write rule an Agent's posts meet.
        let args = ["document", "read", source, "--json"].map(str::to_string);
        let before_read = head(&f.book);
        let (status, captured) = fa_with_authority(
            &args,
            Files {
                cwd: Some(f.dir.clone()),
                stdin: Stdin::Missing,
            },
            &authority,
            true,
        );
        assert_eq!(status, 0, "{profile:?}: {captured:?}");
        let read = json::parse(captured.stdout.lines().last().unwrap()).unwrap();
        assert_eq!(text(data(&read), "view"), "redacted", "{profile:?}");
        assert_eq!(data(&read).get("text"), Some(&Json::Null));
        assert!(!captured.stdout.contains("BANK-123"));
        assert_eq!(access_events_since(&f.book, before_read), 1);
        assert_eq!(
            head(&f.book),
            before_read + 1,
            "redacted delivery is audited too"
        );
    }
    assert_eq!(access_events_since(&f.book, after_view), 4);
    let after_bound_reads = head(&f.book);

    let full = ok_privileged(&f.book, &["document", "read", source]);
    assert_eq!(text(data(&full), "view"), "full");
    assert_eq!(
        text(data(&full).get("text").unwrap(), "untrusted_content"),
        raw
    );
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    assert_eq!(integer(data(&matched), "line_count"), 3);
    assert_eq!(data(&matched).get("confirmed"), Some(&Json::Bool(false)));
    assert_eq!(head(&f.book), after_bound_reads);
}

#[test]
fn one_entry_with_multiple_cash_legs_preserves_each_selected_ordinal() {
    let f = Fixture::new();
    let intent = f.file("two-cash-legs.json", r#"{"effective_date":"2026-03-05","idempotency_key":"two-cash","legs":[{"side":"debit","account":"1000","amount":"60.00 USD","memo":"A"},{"side":"debit","account":"1000","amount":"40.00 USD","memo":"B"},{"side":"credit","account":"4000","amount":"100.00 USD"}]}"#);
    ok(
        &f.book,
        &["post", "--intent", &intent, "--evidence", &f.evidence],
    );
    let raw = format!(
        "{CSV_HEADER}1,BANK-123,USD,2026-03-31,0.00,100.00,2026-03-05,2026-03-05,CRDT,40.00,Customer,B\n1,BANK-123,USD,2026-03-31,0.00,100.00,2026-03-05,2026-03-05,CRDT,60.00,Customer,A\n"
    );
    let imported = f.import("split.csv", "csv", &raw);
    let matched = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            text(data(&imported), "manifest_oid"),
        ],
    );
    assert_eq!(integer(data(&matched), "proposed_count"), 2);
    let proposals = rows(data(&matched), "proposals");
    assert_eq!(integer(&proposals[0], "leg_ordinal"), 1);
    assert_eq!(integer(&proposals[1], "leg_ordinal"), 0);
    assert_eq!(proposals[0].get("entry_ref"), proposals[1].get("entry_ref"));
}

/// fa-d22b: one statement, a 125.00 USD wire credited on 2026-03-05, imports
/// through the real binary in every registered bank format and profile and
/// matches the one posted cash leg it records: csv, camt053, camt052, bai2
/// (the standard bank profile and the ISO profile), ofx, and mt940 (the
/// SWIFT profile and the pipe profile).
#[test]
fn every_format_imports_via_cli() {
    fn named_import<'a>(selector: &'a str, path: &'a str, profiles: &[&'a str]) -> Vec<&'a str> {
        let mut argv = vec!["import", selector, path, "--account", "1000"];
        for profile in profiles {
            argv.extend(["--bank-format", *profile]);
        }
        argv
    }

    let f = Fixture::new();
    f.post("wire-sale", "2026-03-05", "debit", "125.00", "WIRE-125");
    let camt = r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
  <BkToCstmrStmt><Stmt><Id>March</Id><ElctrncSeqNb>1</ElctrncSeqNb>
    <Acct><Id><IBAN>GB29NWBK60161331926819</IBAN></Id><Ccy>USD</Ccy></Acct>
    <Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">0.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-01</Dt></Dt></Bal>
    <Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">125.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-31</Dt></Dt></Bal>
    <Ntry><Amt Ccy="USD">125.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>
      <BookgDt><Dt>2026-03-05</Dt></BookgDt><ValDt><Dt>2026-03-05</Dt></ValDt><AcctSvcrRef>WIRE-125</AcctSvcrRef>
    </Ntry>
  </Stmt></BkToCstmrStmt>
</Document>"#;
    let camt052 = camt
        .replace("camt.053", "camt.052")
        .replace("BkToCstmrStmt", "BkToCstmrAcctRpt")
        .replace("<Stmt>", "<Rpt>")
        .replace("</Stmt>", "</Rpt>")
        .replace("CLBD", "ITBD");
    let csv = format!(
        "{CSV_HEADER}1,GB29NWBK60161331926819,USD,2026-03-31,0.00,125.00,2026-03-05,2026-03-05,CRDT,125.00,Customer,WIRE-125\n"
    );
    // A bank's BAI2 file: account control 0 + 12500 + 12500 (03) + 12500
    // (16) = 37500 over 3 records; group 5 records; file 7.
    let bai2 = "01,BANKID,CUSTID,260305,0600,1,,,2/\n\
02,CUSTID,BANKID,1,260305,2359,USD,2/\n\
03,GB29NWBK60161331926819,USD,010,0,,,015,12500,,,100,12500,1,Z/\n\
16,195,12500,V,260305,,WIRE-125,,Customer/\n\
49,37500,3/\n\
98,37500,1,5/\n\
99,37500,1,7/\n";
    let bai2_iso = "02,OWNER,BANK,1,2026-03-05,2359,USD,1/\n\
03,GB29NWBK60161331926819,USD,010,0,015,12500/\n\
16,195,12500,2026-03-05,WIRE-125,Customer/\n";
    let ofx = "<OFX><TRNUID>1</TRNUID><CURDEF>USD</CURDEF><ACCTID>GB29NWBK60161331926819</ACCTID>\
<OPENBAL>0.00</OPENBAL>\
<STMTTRN><DTPOSTED>2026-03-05</DTPOSTED><TRNAMT>125.00</TRNAMT><FITID>WIRE-125</FITID><NAME>Customer</NAME></STMTTRN>\
<LEDGERBAL><BALAMT>125.00</BALAMT><DTASOF>2026-03-31</DTASOF></LEDGERBAL></OFX>";
    let mt940 = ":20:MARCH\n:25:GB29NWBK60161331926819\n:28C:1\n\
:60F:C260301USD0,\n\
:61:2603050305C125,NTRFWIRE-125\n\
:86:Customer\n\
:62F:C260331USD125,\n";
    let mt940_pipe = ":20:MARCH\n:25:GB29NWBK60161331926819\n:28C:1/1\n\
:60F:C|2026-03-01|USD|0.00\n\
:61:2026-03-05|C|125.00|WIRE-125|Customer\n\
:62F:C|2026-03-31|USD|125.00\n";
    let mt940_with_note =
        format!("{mt940}:86:NAME ACCOUNT OWNER: Demo\nACCOUNT DESCRIPTION: CURRENT ACCOUNT\n");
    for (name, format, raw) in [
        ("statement.csv", "csv", csv.as_str()),
        ("statement.camt053.xml", "camt053", camt),
        ("statement.camt052.xml", "camt052", camt052.as_str()),
        ("statement.bai2", "bai2", bai2),
        ("statement-iso.bai2", "bai2", bai2_iso),
        ("statement.ofx", "ofx", ofx),
        ("statement.mt940", "mt940", mt940),
        ("statement-note.mt940", "mt940", mt940_with_note.as_str()),
        ("statement-pipe.mt940", "mt940", mt940_pipe),
    ] {
        let imported = if matches!(format, "ofx" | "bai2" | "camt052" | "camt053") {
            let path = f.file(name, raw);
            let before = head(&f.book);
            let refused = |words: &[&str], refusal: Option<&str>| {
                let (status, error) = run(&f.book, words);
                assert_eq!(status, 2, "{words:?}: {}", error.render());
                assert_eq!(
                    data(&error).get("refusal_id").and_then(Json::as_str),
                    refusal,
                    "{words:?}: {}",
                    error.render()
                );
                assert_eq!(head(&f.book), before);
            };
            let received = if matches!(format, "camt052" | "camt053") {
                let wrong = if format == "camt052" {
                    "camt053"
                } else {
                    "camt052"
                };
                refused(&named_import("camt", &path, &[]), None);
                refused(&named_import("camt", &path, &["ofx"]), None);
                refused(&named_import("camt", &path, &[format, wrong]), None);
                refused(&named_import("camt", &path, &[wrong]), Some("FA-REF-083"));
                ok(&f.book, &named_import("camt", &path, &[format]))
            } else {
                let wrong = if format == "ofx" { "bai2" } else { "ofx" };
                refused(&named_import(format, &path, &["csv"]), None);
                refused(&named_import(wrong, &path, &[]), Some("FA-REF-083"));
                if format == "ofx" {
                    refused(&["import", "unknown-format", &path], None);
                    refused(&named_import("qbo", &path, &["csv"]), None);
                    for selector in ["bai2", "ofx", "qbo", "camt"] {
                        let (code, error) = run(
                            &f.book,
                            &[
                                "import",
                                selector,
                                "--account",
                                "1000",
                                "--bank-format",
                                "camt053",
                            ],
                        );
                        assert_eq!(code, 2, "{}", error.render());
                        assert!(
                            text(data(&error), "message").contains("requires a statement file"),
                            "{}",
                            error.render()
                        );
                    }
                    assert_eq!(head(&f.book), before);
                    let qbo = f.file("statement.qbo", raw);
                    let receipt = ok(&f.book, &["import", "qbo", &qbo, "--account", "1000"]);
                    let repeated = ok(&f.book, &["import", "ofx", &path, "--account", "1000"]);
                    assert_eq!(
                        text(data(&receipt), "manifest_oid"),
                        text(data(&repeated), "manifest_oid")
                    );
                    assert_eq!(
                        data(&repeated).get("already_recorded"),
                        Some(&Json::Bool(true))
                    );
                    receipt
                } else {
                    ok(&f.book, &["import", format, &path, "--account", "1000"])
                }
            };
            assert_eq!(
                data(&received).get("already_recorded"),
                Some(&Json::Bool(false))
            );
            let replay = f.import(name, format, raw);
            assert_eq!(
                data(&replay).get("already_recorded"),
                Some(&Json::Bool(true))
            );
            assert_eq!(
                text(data(&replay), "manifest_oid"),
                text(data(&received), "manifest_oid")
            );
            received
        } else {
            f.import(name, format, raw)
        };
        println!("import {name} {format}: {}", imported.render());
        assert_eq!(text(data(&imported), "bank_format"), format, "{name}");
        let before = head(&f.book);
        let matched = ok_privileged(
            &f.book,
            &[
                "bank",
                "match",
                "--import",
                text(data(&imported), "manifest_oid"),
                "--date-window",
                "0",
            ],
        );
        let report = data(&matched);
        assert_eq!(
            integer(report, "proposed_count"),
            1,
            "{name}: {}",
            matched.render()
        );
        assert_eq!(integer(report, "unmatched_count"), 0, "{name}");
        assert_eq!(text(report, "closing_difference"), "0.00 USD", "{name}");
        let row = &rows(report, "proposals")[0];
        assert_eq!(text(row, "booking_date"), "2026-03-05", "{name}");
        assert_eq!(text(row, "value_date"), "2026-03-05", "{name}");
        assert_eq!(head(&f.book), before, "{name}: matching writes nothing");
    }
    let declared_csv = "Date;Description;Amount\r\n05/03/2026;WIRE-125;125,00\r\n";
    let declared_layout = r#"{"version":1,"name":"wire-125-v1","headers":["Date","Description","Amount"],"delimiter":";","decimal_separator":",","date_format":"DD/MM/YYYY","booking_date":"Date","reference":"Description","amount":{"column":"Amount","positive":"credit"},"statement":{"instrument_id":"GB29NWBK60161331926819","sequence_number":1,"currency":"USD","statement_date":"2026-03-31","opening_balance":"0,00","closing_balance":"125,00"}}"#;
    let declared_source = f.file("declared.csv", declared_csv);
    let declared_imported = ok(
        &f.book,
        &[
            "bank",
            "import",
            &declared_source,
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--layout",
            declared_layout,
        ],
    );
    assert_eq!(text(data(&declared_imported), "layout_name"), "wire-125-v1");
    let projections = ok(&f.book, &["verify", "projections"]);
    assert!(
        rows(data(&projections), "drift").is_empty(),
        "{projections:?}"
    );
}

#[test]
fn mt940_physical_information_limits_preserve_valid_replay_and_refuse_before_publication() {
    let f = Fixture::new();
    f.post(
        "mt940-physical",
        "2026-03-05",
        "debit",
        "125.00",
        "WIRE-125",
    );
    let boundary = std::iter::repeat_n(format!(" {} ", "x".repeat(63)), 6)
        .collect::<Vec<_>>()
        .join("\n");
    let source = format!(
        ":20:MARCH\n:25:ACCOUNT-1\n:28C:1\n:60F:C260301USD0,\n\
         :61:2603050305C125,NTRFWIRE-125\n:86:  Customer  \n  Deposit  \n\
         :62F:C260331USD125,\n:86:{boundary}\n"
    );
    let imported = f.import("physical-valid.mt940", "mt940", &source);
    let receipt = data(&imported);
    let published = head(&f.book);
    let retained = ok_privileged(
        &f.book,
        &["document", "read", text(receipt, "statement_oid")],
    );
    assert_eq!(
        text(data(&retained).get("text").unwrap(), "untrusted_content"),
        source
    );
    let matched = ok_privileged(
        &f.book,
        &["bank", "match", "--import", text(receipt, "manifest_oid")],
    );
    let proposals = rows(data(&matched), "proposals");
    assert_eq!(proposals.len(), 1);
    assert_eq!(text(&proposals[0], "amount"), "125.00 USD");
    assert_eq!(
        text(
            proposals[0].get("counterparty").unwrap(),
            "untrusted_content"
        ),
        "Customer\nDeposit"
    );
    for (index, note) in [
        "\tInformation".to_owned(),
        "Information\t".to_owned(),
        "First\n\tSecond".to_owned(),
        format!(" {}", "x".repeat(65)),
        format!("{} ", "x".repeat(65)),
        "First\n\nSecond".to_owned(),
        "First\n   \nSecond".to_owned(),
        "1\n2\n3\n\n4\n5\n6".to_owned(),
    ]
    .iter()
    .enumerate()
    {
        let transaction =
            source.replace(":86:  Customer  \n  Deposit  \n", &format!(":86:{note}\n"));
        let final_note = source.replace(&format!(":86:{boundary}\n"), &format!(":86:{note}\n"));
        for (location, invalid) in [("transaction", transaction), ("final", final_note)] {
            let path = f.file(
                &format!("physical-invalid-{location}-{index}.mt940"),
                &invalid,
            );
            let (status, refused) = run(
                &f.book,
                &[
                    "bank",
                    "import",
                    &path,
                    "--bank-format",
                    "mt940",
                    "--account",
                    "1000",
                ],
            );
            assert_eq!(status, 2, "{location}/{index}: {}", refused.render());
            assert_eq!(head(&f.book), published);
        }
    }
    let retry = f.import("physical-valid-retry.mt940", "mt940", &source);
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    for field in ["manifest_oid", "statement_oid", "line_oids", "recorded_at"] {
        assert_eq!(data(&retry).get(field), receipt.get(field));
    }
    assert_eq!(head(&f.book), published);
}

/// Real saved-statement intake selects the economic role at the scoped CAMT
/// path, retains raw evidence, and refuses attribution it cannot represent.
#[test]
fn camt_counterparty_roles_survive_native_import_and_ambiguous_inputs_refuse() {
    let incoming = "<NtryDtls><TxDtls>\
        <RltdAgts><DbtrAgt><FinInstnId><Nm>Incoming agent</Nm></FinInstnId></DbtrAgt></RltdAgts>\
        <RltdPties><Cdtr><Pty><Nm>Our Company</Nm></Pty></Cdtr>\
        <DbtrAcct><Nm>Account label</Nm></DbtrAcct>\
        <UltmtDbtr><Pty><Nm>Ultimate debtor</Nm></Pty></UltmtDbtr>\
        <Dbtr><Pty><Nm>Customer &#xE9; &amp; &#x1F680;</Nm></Pty></Dbtr>\
        </RltdPties></TxDtls></NtryDtls>";
    let outgoing = "<NtryDtls><TxDtls>\
        <RltdAgts><CdtrAgt><FinInstnId><Nm>Outgoing agent</Nm></FinInstnId></CdtrAgt></RltdAgts>\
        <RltdPties><Dbtr><Nm>Our Company</Nm></Dbtr>\
        <UltmtCdtr><Nm>Ultimate creditor</Nm></UltmtCdtr>\
        <CdtrAcct><Nm>Account label</Nm></CdtrAcct>\
        <Cdtr><Nm>Payee &quot;Europe&quot; &#x20AC;</Nm></Cdtr>\
        </RltdPties></TxDtls></NtryDtls>";
    let statement = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
  <BkToCstmrStmt><Stmt><Id>Role selection</Id><ElctrncSeqNb>1</ElctrncSeqNb>
    <Acct><Id><IBAN>GB29NWBK60161331926819</IBAN></Id><Ccy>USD</Ccy></Acct>
    <Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">1000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-01</Dt></Dt></Bal>
    <Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">1250.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-31</Dt></Dt></Bal>
    <Ntry><Amt Ccy="USD">500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts>BOOK</Sts>
      <BookgDt><Dt>2026-03-10</Dt></BookgDt><ValDt><Dt>2026-03-11</Dt></ValDt><AcctSvcrRef>INV-100</AcctSvcrRef>{incoming}
    </Ntry>
    <Ntry><Amt Ccy="USD">250.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts>BOOK</Sts>
      <BookgDt><Dt>2026-03-15</Dt></BookgDt><ValDt><Dt>2026-03-16</Dt></ValDt><AcctSvcrRef>BILL-200</AcctSvcrRef>{outgoing}
    </Ntry>
  </Stmt></BkToCstmrStmt>
</Document>"#
    );
    let intraday = statement
        .replace("camt.053", "camt.052")
        .replace("BkToCstmrStmt", "BkToCstmrAcctRpt")
        .replace("<Stmt>", "<Rpt>")
        .replace("</Stmt>", "</Rpt>")
        .replace("<Cd>CLBD</Cd>", "<Cd>ITBD</Cd>");
    for (format, raw) in [("camt053", statement), ("camt052", intraday)] {
        let f = Fixture::new();
        let before = head(&f.book);
        let imported = f.import(&format!("{format}-roles.xml"), format, &raw);
        let receipt = data(&imported);
        assert_eq!(integer(receipt, "line_count"), 2);
        assert_eq!(text(receipt, "opening_balance"), "1000.00 USD");
        assert_eq!(text(receipt, "closing_balance"), "1250.00 USD");
        assert_eq!(receipt.get("already_recorded"), Some(&Json::Bool(false)));
        let published = head(&f.book);
        assert_eq!(published, before + 1);
        assert_eq!(integer(receipt, "recorded_at"), published);
        let source = ok_privileged(
            &f.book,
            &["document", "read", text(receipt, "statement_oid")],
        );
        assert_eq!(
            text(data(&source).get("text").unwrap(), "untrusted_content"),
            raw
        );
        let manifest = text(receipt, "manifest_oid");
        let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
        let lines = rows(data(&matched), "proposals");
        assert_eq!(integer(data(&matched), "line_count"), 2);
        assert_eq!(lines.len(), 2);
        let line_oids = rows(receipt, "line_oids");
        assert_eq!(line_oids.len(), 2);
        for (index, (name, direction, amount, reference)) in [
            ("Customer é & 🚀", "inflow", "500.00 USD", "INV-100"),
            ("Payee \"Europe\" €", "outflow", "250.00 USD", "BILL-200"),
        ]
        .into_iter()
        .enumerate()
        {
            let line = &lines[index];
            assert_eq!(
                integer(line, "line_ordinal"),
                i128::try_from(index + 1).unwrap()
            );
            assert_eq!(text(line, "direction"), direction);
            assert_eq!(text(line, "amount"), amount);
            assert_eq!(
                text(line.get("counterparty").unwrap(), "untrusted_content"),
                name
            );
            assert_eq!(
                text(line.get("reference").unwrap(), "untrusted_content"),
                reference
            );
            assert_eq!(
                text(line, "line_document_oid"),
                line_oids[index].as_str().unwrap()
            );
            assert_eq!(
                text(line.get("counterparty").unwrap(), "source"),
                format!("D:{}", text(line, "line_document_oid"))
            );
        }
        let repeated = f.import(&format!("{format}-roles-retry.xml"), format, &raw);
        assert_eq!(
            data(&repeated).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        for field in [
            "manifest_oid",
            "statement_oid",
            "statement_commit",
            "line_oids",
            "receipt_hash",
            "recorded_at",
            "line_count",
        ] {
            assert_eq!(
                data(&repeated).get(field),
                receipt.get(field),
                "retry {field}"
            );
        }
        assert_eq!(
            head(&f.book),
            published,
            "reads and exact retries publish nothing"
        );
        let held = ok(&f.book, &["document", "list"]);
        let distinct = outgoing.replace(
            "</NtryDtls>",
            "<TxDtls><RltdPties><Cdtr><Nm>Different payee</Nm></Cdtr>\
             </RltdPties></TxDtls></NtryDtls>",
        );
        let partial = outgoing.replace("<NtryDtls>", "<NtryDtls><Btch><NbOfTxs>2</NbOfTxs></Btch>");
        for (name, invalid, reason) in [
            (
                "distinct-parties.xml",
                raw.replace(outgoing, &distinct),
                "complete common counterparty",
            ),
            (
                "partial-batch.xml",
                raw.replace(outgoing, &partial),
                "batch transaction count",
            ),
            (
                "reversal.xml",
                raw.replacen("<NtryDtls>", "<RvslInd>true</RvslInd><NtryDtls>", 1),
                "reversal entries require",
            ),
            (
                "return.xml",
                raw.replacen(
                    "</TxDtls>",
                    "<RtrInf><Rsn><Cd>AC01</Cd></Rsn></RtrInf></TxDtls>",
                    1,
                ),
                "return information requires",
            ),
        ] {
            assert_ne!(invalid, raw, "{name}: source mutation applies");
            let path = f.file(name, &invalid);
            let (exit, refused) = run(
                &f.book,
                &[
                    "bank",
                    "import",
                    &path,
                    "--bank-format",
                    format,
                    "--account",
                    "1000",
                ],
            );
            assert_eq!(exit, 2, "{format}/{name}: {}", refused.render());
            assert!(refused.render().contains(reason), "{}", refused.render());
            assert_eq!(head(&f.book), published, "{name}: no partial import");
            let after = ok(&f.book, &["document", "list"]);
            assert_eq!(
                data(&after),
                data(&held),
                "{name}: retained document census"
            );
            let reopened = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
            assert_eq!(
                rows(data(&reopened), "proposals"),
                lines,
                "{name}: original bank lines"
            );
            assert_eq!(head(&f.book), published);
        }
    }
}

#[test]
fn real_camt_date_choices_and_currency_attributes_import_and_match() {
    let f = Fixture::new();
    // These unresolved cash legs precede the first bank line and cancel in
    // the closing balance. A zero candidate count cannot attest that they
    // have been reconciled or that the outstanding inventory is complete.
    f.post("earlier-inflow", "2026-03-01", "debit", "20.00", "EARLY-IN");
    f.post(
        "earlier-outflow",
        "2026-03-01",
        "credit",
        "20.00",
        "EARLY-OUT",
    );
    f.post("camt-sale", "2026-03-05", "debit", "125.00", "WIRE-125");
    let statement = r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
  <BkToCstmrStmt><Stmt><Id>March bank statement</Id><ElctrncSeqNb>1</ElctrncSeqNb>
    <Acct><Id><IBAN>GB29NWBK60161331926819</IBAN></Id><Ccy>USD</Ccy></Acct>
    <Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">0.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-01</Dt></Dt></Bal>
    <Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">125.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-31</Dt></Dt></Bal>
    <Ntry><Amt Ccy="USD">125.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>
      <BookgDt><Dt>2026-03-05</Dt></BookgDt><ValDt><Dt>2026-03-05</Dt></ValDt><AcctSvcrRef>WIRE-125</AcctSvcrRef>
      <NtryDtls><TxDtls><RltdPties><Dbtr><Pty><Nm>Customer &amp; Co</Nm></Pty></Dbtr></RltdPties></TxDtls></NtryDtls>
    </Ntry>
  </Stmt></BkToCstmrStmt>
</Document>"#;
    let intraday = statement
        .replace("camt.053", "camt.052")
        .replace("BkToCstmrStmt", "BkToCstmrAcctRpt")
        .replace("<Stmt>", "<Rpt>")
        .replace("</Stmt>", "</Rpt>")
        .replace("CLBD", "ITBD");
    for (format, raw) in [("camt053", statement), ("camt052", intraday.as_str())] {
        let imported = f.import(&format!("{format}.xml"), format, raw);
        assert_eq!(text(data(&imported), "bank_format"), format);
        let after_import = head(&f.book);
        let matched = ok_privileged(
            &f.book,
            &[
                "bank",
                "match",
                "--import",
                text(data(&imported), "manifest_oid"),
                "--date-window",
                "0",
            ],
        );
        let report = data(&matched);
        assert_eq!(integer(report, "proposed_count"), 1);
        assert_eq!(integer(report, "unmatched_count"), 0);
        assert_eq!(integer(report, "outstanding_count"), 0);
        assert_eq!(text(report, "candidate_from"), "2026-03-05");
        assert_eq!(text(report, "candidate_through"), "2026-03-31");
        assert_eq!(
            text(report, "outstanding_scope"),
            "unmatched_cash_legs_in_candidate_window"
        );
        assert_eq!(report.get("outstanding_complete"), Some(&Json::Bool(false)));
        assert_eq!(report.get("confirmed"), Some(&Json::Bool(false)));
        assert_eq!(text(report, "closing_difference"), "0.00 USD");
        assert_eq!(head(&f.book), after_import);
        let row = &rows(report, "proposals")[0];
        assert_eq!(text(row, "booking_date"), "2026-03-05");
        assert_eq!(text(row, "value_date"), "2026-03-05");
    }
    let entry_start = statement.find("<Ntry>").unwrap();
    let entry_end = statement.find("</Ntry>").unwrap() + "</Ntry>".len();
    let empty = format!("{}{}", &statement[..entry_start], &statement[entry_end..]).replace(
        "<Amt Ccy=\"USD\">0.00</Amt>",
        "<Amt Ccy=\"USD\">125.00</Amt>",
    );
    let imported = f.import("empty-camt053.xml", "camt053", &empty);
    let after_import = head(&f.book);
    let matched = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            text(data(&imported), "manifest_oid"),
        ],
    );
    let report = data(&matched);
    assert_eq!(integer(report, "line_count"), 0);
    assert_eq!(integer(report, "proposed_count"), 0);
    assert_eq!(integer(report, "outstanding_count"), 0);
    assert_eq!(report.get("candidate_from"), Some(&Json::Null));
    assert_eq!(report.get("candidate_through"), Some(&Json::Null));
    assert_eq!(
        text(report, "outstanding_scope"),
        "unmatched_cash_legs_in_candidate_window"
    );
    assert_eq!(report.get("outstanding_complete"), Some(&Json::Bool(false)));
    assert_eq!(report.get("confirmed"), Some(&Json::Bool(false)));
    assert_eq!(text(report, "closing_difference"), "0.00 USD");
    assert_eq!(head(&f.book), after_import);
}

#[test]
fn an_ambiguous_candidate_set_cannot_emit_an_undecodable_decision_card() {
    let f = Fixture::new();
    let mut legs = vec![r#"{"side":"debit","account":"1000","amount":"1.00 USD"}"#; 43];
    legs.push(r#"{"side":"credit","account":"4000","amount":"43.00 USD"}"#);
    let intent = f.file(
        "many-candidates.json",
        &format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"many-candidates","legs":[{}]}}"#,
            legs.join(",")
        ),
    );
    ok(
        &f.book,
        &["post", "--intent", &intent, "--evidence", &f.evidence],
    );
    let raw = format!(
        "{CSV_HEADER}1,BANK-123,USD,2026-03-31,0.00,1.00,2026-03-05,2026-03-05,CRDT,1.00,Customer,\n"
    );
    let imported = f.import("ambiguous.csv", "csv", &raw);
    let before = head(&f.book);
    let (code, output) = run_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            text(data(&imported), "manifest_oid"),
        ],
    );
    assert_eq!(code, 2, "{}", output.render());
    assert_eq!(text(data(&output), "refusal_id"), "FA-REF-083");
    assert!(output.render().contains("decision card"));
    assert_eq!(head(&f.book), before);
}

#[test]
fn missing_bank_descriptions_remain_valid_robot_data_and_present_text_cites_its_document() {
    let f = Fixture::new();
    let raw = format!(
        "{CSV_HEADER}1,BANK-123,USD,2026-03-31,0.00,1.00,2026-03-05,2026-03-05,CRDT,1.00,,\n"
    );
    let imported = f.import("no-descriptions.csv", "csv", &raw);
    let before = head(&f.book);
    let matched = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            text(data(&imported), "manifest_oid"),
        ],
    );
    let proposal = &rows(data(&matched), "proposals")[0];
    assert_eq!(proposal.get("counterparty"), Some(&Json::Null));
    assert_eq!(proposal.get("reference"), Some(&Json::Null));
    assert_eq!(head(&f.book), before);

    let imported = f.import("described.csv", "csv", &statement_csv("95.00"));
    let matched = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            text(data(&imported), "manifest_oid"),
        ],
    );
    for proposal in rows(data(&matched), "proposals") {
        let expected_source = format!("D:{}", text(proposal, "line_document_oid"));
        for field in ["counterparty", "reference"] {
            assert_eq!(
                text(proposal.get(field).unwrap(), "source"),
                expected_source
            );
        }
    }
}

#[test]
fn bank_ties_are_explicit_and_reference_selection_can_resolve_them() {
    let f = Fixture::new();
    f.post("same-one", "2026-03-05", "debit", "100.00", "ONE");
    f.post("same-two", "2026-03-05", "debit", "100.00", "TWO");
    let raw = format!(
        "{CSV_HEADER}1,BANK-123,USD,2026-03-31,0.00,100.00,2026-03-05,2026-03-05,CRDT,100.00,,\n"
    );
    let imported = f.import("tie.csv", "csv", &raw);
    let before = head(&f.book);
    let matched = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            text(data(&imported), "manifest_oid"),
            "--date-window",
            "0",
        ],
    );
    let report = data(&matched);
    assert_eq!(integer(report, "ambiguous_count"), 1);
    assert_eq!(integer(report, "proposed_count"), 1);
    assert_eq!(report.get("confirmed"), Some(&Json::Bool(false)));
    let row = &rows(report, "proposals")[0];
    assert_eq!(integer(row, "eligible_candidate_count"), 2);
    assert_eq!(row.get("ambiguous"), Some(&Json::Bool(true)));
    assert_eq!(row.get("competing_bank_lines"), Some(&Json::Bool(false)));
    assert_eq!(row.get("counterparty"), Some(&Json::Null));
    assert_eq!(row.get("reference"), Some(&Json::Null));
    assert_eq!(row.get("confirmation_command"), Some(&Json::Null));
    let selection = confirmation_args(&matched, 0, "tie-reviewer");
    let (status, refused) = run_privileged(
        &f.book,
        &selection.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-168");
    assert_eq!(
        head(&f.book),
        before,
        "diagnostics and an ambiguous confirmation do not write"
    );

    let selective = raw.replace("100.00,,\n", "100.00,,one\n");
    let imported = f.import("specific-reference.csv", "csv", &selective);
    let matched = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            text(data(&imported), "manifest_oid"),
            "--date-window",
            "0",
        ],
    );
    let row = &rows(data(&matched), "proposals")[0];
    assert_eq!(integer(data(&matched), "ambiguous_count"), 0);
    assert_eq!(integer(row, "eligible_candidate_count"), 1);
    assert_eq!(row.get("ambiguous"), Some(&Json::Bool(false)));
    assert!(text(row, "confirmation_command").contains("bank confirm"));
}

// Two identical bank observations can exchange both cash legs. A one-cent
// difference cannot consume the independent leg, even with its reference.
fn cycle_statements(f: &Fixture) -> Vec<String> {
    let mut lines = [
        "100.00,,REPEAT",
        "100.00,,REPEAT",
        "25.00,,ONLY",
        "25.01,,ONLY",
    ];
    let mut manifests = Vec::new();
    for sequence in [1, 2] {
        let mut csv = CSV_HEADER.to_string();
        for line in lines {
            csv.push_str(&format!("{sequence},BANK-CYCLE,USD,2026-03-31,0.00,250.01,2026-03-05,2026-03-05,CRDT,{line}\n"));
        }
        let imported = f.import(&format!("cycle-{sequence}.csv"), "csv", &csv);
        manifests.push(text(data(&imported), "manifest_oid").to_owned());
        lines.reverse();
    }
    manifests
}

#[test]
fn equal_amount_cycle_keeps_identity_ambiguous_and_forced_pair_separate() {
    let f = Fixture::new();
    let left = f.post("cycle-a", "2026-03-05", "debit", "100.00", "REPEAT");
    let right = f.post("cycle-b", "2026-03-05", "debit", "100.00", "REPEAT");
    let single = f.post("unrelated", "2026-03-05", "debit", "25.00", "ONLY");
    let mut expected = [text(data(&left), "vid"), text(data(&right), "vid")];
    expected.sort_unstable();
    assert_ne!(expected[0], expected[1]);

    let manifests = cycle_statements(&f);
    let before = head(&f.book);
    let mut reviews = Vec::new();
    assert_ne!(manifests[0], manifests[1]);
    let amounts = ["100.00 USD", "100.00 USD", "25.00 USD", "25.01 USD"];
    for (order, manifest) in manifests.iter().enumerate() {
        let args = ["bank", "match", "--import", manifest, "--date-window", "0"];
        let (exit, refused) = run(&f.book, &args);
        assert_eq!(exit, 3);
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-142");
        assert!(!refused.render().contains("REPEAT"));
        assert!(expected.iter().all(|vid| !refused.render().contains(vid)));
        let matched = ok_privileged(&f.book, &args);
        assert_eq!(matched, ok_privileged(&f.book, &args));
        let report = data(&matched);
        assert_eq!(text(report, "manifest_oid"), manifest);
        assert_eq!(integer(report, "known_at"), before);
        assert_eq!(integer(report, "date_window"), 0);
        assert_eq!(integer(report, "ambiguous_count"), 2);
        assert_eq!(integer(report, "proposed_count"), 3);
        assert_eq!(integer(report, "unmatched_count"), 1);
        assert_eq!(integer(report, "confirmed_count"), 0);
        let mut seen = Vec::new();
        let proposals = rows(report, "proposals");
        assert_eq!(proposals.len(), 4);
        for (index, row) in proposals.iter().enumerate() {
            let source = if order == 0 {
                index
            } else {
                amounts.len() - 1 - index
            };
            assert_eq!(
                integer(row, "line_ordinal"),
                i128::try_from(index + 1).unwrap()
            );
            assert_eq!(text(row, "amount"), amounts[source]);
            assert_eq!(text(row, "decision_card_digest").len(), 64);
            assert!(!text(row, "decision_card").is_empty());
            // In original row order against [left, right, single, absent],
            // the reference graph has row masks 3, 3, 4 and 0.
            eprintln!(
                "bank reference_mask=0x0433 order={order} prefix={before} window=0 manifest={manifest} source={source} eligible={} competing={:?} proposed={:?} card={}",
                integer(row, "eligible_candidate_count"),
                row.get("competing_bank_lines"),
                row.get("candidate_ordinal"),
                text(row, "decision_card_digest")
            );
            match text(row, "amount") {
                "100.00 USD" => {
                    assert_eq!(text(row, "status"), "proposed");
                    assert_eq!(integer(row, "eligible_candidate_count"), 2);
                    assert_eq!(row.get("ambiguous"), Some(&Json::Bool(true)));
                    assert_eq!(row.get("competing_bank_lines"), Some(&Json::Bool(true)));
                    assert_eq!(row.get("confirmation_command"), Some(&Json::Null));
                    seen.push(text(row.get("entry_ref").unwrap(), "vid"));
                    let review = confirmation_args(&matched, index, "cycle-reviewer");
                    let (exit, error) = run_privileged(
                        &f.book,
                        &review.iter().map(String::as_str).collect::<Vec<_>>(),
                    );
                    assert_eq!(exit, 3, "{error:?}");
                    assert_eq!(text(data(&error), "refusal_id"), "FA-REF-168");
                }
                "25.00 USD" => {
                    assert_eq!(integer(row, "eligible_candidate_count"), 1);
                    assert_eq!(row.get("ambiguous"), Some(&Json::Bool(false)));
                    assert_eq!(
                        text(row.get("entry_ref").unwrap(), "vid"),
                        text(data(&single), "vid")
                    );
                    assert!(text(row, "confirmation_command").contains("bank confirm"));
                    reviews.push(confirmation_args(&matched, index, "cycle-reviewer"));
                }
                amount => {
                    assert_eq!(amount, "25.01 USD");
                    assert_eq!(text(row, "status"), "unmatched");
                    assert_eq!(integer(row, "eligible_candidate_count"), 0);
                    assert_eq!(row.get("entry_ref"), Some(&Json::Null));
                    assert_eq!(row.get("confirmation_command"), Some(&Json::Null));
                }
            }
        }
        seen.sort_unstable();
        assert_eq!(seen, expected);
        assert_eq!(head(&f.book), before);
    }
    assert_eq!(reviews.len(), 2);
    let confirmed = confirm_selection(&f.book, &reviews[0]);
    assert_eq!(
        text(data(&confirmed).get("entry_ref").unwrap(), "vid"),
        text(data(&single), "vid")
    );
    let (exit, conflict) = run_privileged(
        &f.book,
        &reviews[1].iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(exit, 6, "{conflict:?}");
    assert_eq!(text(data(&conflict), "refusal_id"), "FA-REF-032");
    let occupied = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            &manifests[1],
            "--date-window",
            "0",
        ],
    );
    assert_eq!(integer(data(&occupied), "ambiguous_count"), 2);
    let prior = rows(data(&occupied), "proposals")
        .iter()
        .find(|row| text(row, "amount") == "25.00 USD")
        .unwrap();
    assert_eq!(integer(prior, "eligible_candidate_count"), 0);
    assert_eq!(text(prior, "status"), "unmatched");
    assert_eq!(prior.get("entry_ref"), Some(&Json::Null));
    assert_eq!(prior.get("confirmation_command"), Some(&Json::Null));
    assert_eq!(head(&f.book), before + 1);
}

#[test]
fn a_consumed_cash_leg_does_not_hide_competition_between_statement_lines() {
    let f = Fixture::new();
    f.post("one-cash-leg", "2026-03-05", "debit", "100.00", "ONE");
    let raw = format!(
        "{CSV_HEADER}1,BANK-123,USD,2026-03-31,0.00,200.00,2026-03-05,2026-03-05,CRDT,100.00,,\n1,BANK-123,USD,2026-03-31,0.00,200.00,2026-03-05,2026-03-05,CRDT,100.00,,\n"
    );
    let imported = f.import("competing-lines.csv", "csv", &raw);
    let before = head(&f.book);
    let matched = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            text(data(&imported), "manifest_oid"),
            "--date-window",
            "0",
        ],
    );
    let report = data(&matched);
    assert_eq!(integer(report, "ambiguous_count"), 2);
    assert_eq!(integer(report, "proposed_count"), 1);
    assert_eq!(integer(report, "unmatched_count"), 1);
    assert_eq!(text(report, "closing_difference"), "100.00 USD");
    let proposals = rows(report, "proposals");
    assert_eq!(text(&proposals[0], "status"), "proposed");
    assert_eq!(text(&proposals[1], "status"), "unmatched");
    for row in proposals {
        assert_eq!(integer(row, "eligible_candidate_count"), 1);
        assert_eq!(row.get("ambiguous"), Some(&Json::Bool(true)));
        assert_eq!(row.get("competing_bank_lines"), Some(&Json::Bool(true)));
        assert_eq!(row.get("confirmation_command"), Some(&Json::Null));
    }
    let selection = confirmation_args(&matched, 0, "competition-reviewer");
    let (status, refused) = run_privileged(
        &f.book,
        &selection.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-168");
    assert_eq!(head(&f.book), before);
}

#[test]
fn quoted_csv_descriptions_survive_retention_reopen_and_exact_matching() {
    let f = Fixture::new();
    f.post("quoted-reference", "2026-03-05", "debit", "1.00", "SALE,1");
    let raw = format!(
        "{CSV_HEADER}1,BANK-123,USD,2026-03-31,0.00,1.00,2026-03-05,2026-03-05,CRDT,1.00,\"Acme,\n\"\"Ltd\"\"\",\"SALE,1\"\n"
    );
    let imported = f.import("quoted-fields.csv", "csv", &raw);
    let manifest = text(data(&imported), "manifest_oid");
    assert_eq!(integer(data(&imported), "line_count"), 1);
    let after_import = head(&f.book);
    let source = ok_privileged(
        &f.book,
        &["document", "read", text(data(&imported), "statement_oid")],
    );
    assert_eq!(
        text(data(&source).get("text").unwrap(), "untrusted_content"),
        raw,
    );
    let matched = ok_privileged(
        &f.book,
        &["bank", "match", "--import", manifest, "--date-window", "0"],
    );
    assert_eq!(integer(data(&matched), "proposed_count"), 1);
    assert_eq!(integer(data(&matched), "ambiguous_count"), 0);
    assert_eq!(text(data(&matched), "closing_difference"), "0.00 USD");
    let row = &rows(data(&matched), "proposals")[0];
    assert_eq!(
        text(row.get("counterparty").unwrap(), "untrusted_content"),
        "Acme,\n\"Ltd\"",
    );
    assert_eq!(
        text(row.get("reference").unwrap(), "untrusted_content"),
        "SALE,1",
    );
    let source = format!("D:{}", text(row, "line_document_oid"));
    assert_eq!(text(row.get("counterparty").unwrap(), "source"), source);
    assert_eq!(text(row.get("reference").unwrap(), "source"), source);
    assert_eq!(head(&f.book), after_import);
    let repeated = f.import("quoted-fields-again.csv", "csv", &raw);
    assert_eq!(text(data(&repeated), "manifest_oid"), manifest);
    assert_eq!(
        data(&repeated).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), after_import);
}

fn continuity_csv(
    sequence: u64,
    bank: &str,
    date: &str,
    opening: &str,
    closing: &str,
    reference: &str,
) -> String {
    format!(
        "{CSV_HEADER}{sequence},{bank},USD,{date},{opening},{closing},{date},{date},CRDT,25.00,Customer,{reference}\n"
    )
}

fn linked_import(f: &Fixture, name: &str, raw: &str, previous: &str) -> Json {
    let path = f.file(name, raw);
    ok_privileged(
        &f.book,
        &[
            "bank",
            "import",
            &path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--previous-import",
            previous,
        ],
    )
}

#[test]
fn explicit_predecessors_bind_original_receipts_and_replay_the_retained_chain() {
    let f = Fixture::new();
    let first = f.import(
        "chain-first.csv",
        "csv",
        &continuity_csv(10, "BANK-CHAIN", "2026-03-31", "0.00", "25.00", "FIRST"),
    );
    let first_data = data(&first);
    let first_oid = text(first_data, "manifest_oid");
    assert_eq!(text(first_data, "continuity"), "unlinked");
    assert_eq!(integer(first_data, "verified_predecessors"), 0);
    assert_eq!(first_data.get("predecessor"), Some(&Json::Null));

    let second_raw = continuity_csv(11, "BANK-CHAIN", "2026-04-30", "25.00", "50.00", "SECOND");
    let before = head(&f.book);
    let path = f.file("second-unprivileged.csv", &second_raw);
    let (status, refusal) = run(
        &f.book,
        &[
            "bank",
            "import",
            &path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--previous-import",
            first_oid,
        ],
    );
    assert_ne!(
        status, 0,
        "replaying retained source requires explicit disclosure authority"
    );
    assert!(refusal.render().contains("privileged"));
    assert_eq!(head(&f.book), before);

    let second = linked_import(&f, "chain-second.csv", &second_raw, first_oid);
    let second_data = data(&second);
    assert_eq!(
        head(&f.book),
        before + 1,
        "link, documents, native provenance and import publish together"
    );
    assert_eq!(text(second_data, "continuity"), "verified_predecessor");
    assert_eq!(integer(second_data, "verified_predecessors"), 1);
    let predecessor = second_data.get("predecessor").unwrap();
    assert_eq!(text(predecessor, "manifest_oid"), first_oid);
    assert_eq!(
        text(predecessor, "statement_oid"),
        text(first_data, "statement_oid")
    );
    assert_eq!(
        text(predecessor, "statement_commit"),
        text(first_data, "statement_commit")
    );
    assert_eq!(
        text(predecessor, "receipt_hash"),
        text(first_data, "receipt_hash")
    );
    assert_eq!(
        integer(predecessor, "recorded_at"),
        integer(first_data, "recorded_at")
    );
    assert_eq!(integer(predecessor, "sequence_number"), 10);
    assert_eq!(text(predecessor, "closing_balance"), "25.00 USD");

    let after = head(&f.book);
    let other_path = f.file("chain-second-retry.csv", &second_raw);
    let repeated = ok_privileged(
        &f.book,
        &[
            "bank",
            "import",
            &other_path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--previous-import",
            first_oid,
            "--as",
            "another-authorized-uploader",
        ],
    );
    assert_eq!(
        data(&repeated).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        text(data(&repeated), "manifest_oid"),
        text(second_data, "manifest_oid")
    );
    assert_eq!(
        text(data(&repeated), "receipt_hash"),
        text(second_data, "receipt_hash")
    );
    assert_eq!(
        data(&repeated).get("predecessor"),
        second_data.get("predecessor")
    );
    assert_eq!(head(&f.book), after);

    let third = linked_import(
        &f,
        "chain-third.csv",
        &continuity_csv(12, "BANK-CHAIN", "2026-05-31", "50.00", "75.00", "THIRD"),
        text(second_data, "manifest_oid"),
    );
    assert_eq!(integer(data(&third), "verified_predecessors"), 2);
    let before_match = head(&f.book);
    let matched = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            text(data(&third), "manifest_oid"),
        ],
    );
    assert_eq!(integer(data(&matched), "verified_predecessors"), 2);
    assert_eq!(text(data(&matched), "continuity"), "verified_predecessor");
    assert_eq!(data(&matched).get("confirmed"), Some(&Json::Bool(false)));
    assert_eq!(
        head(&f.book),
        before_match,
        "continuity replay does not confirm reconciliation"
    );
    let original = ok_privileged(&f.book, &["bank", "match", "--import", first_oid]);
    assert_eq!(
        text(data(&original), "continuity"),
        "unlinked",
        "v1 remains explicitly readable"
    );
    assert_eq!(integer(data(&original), "verified_predecessors"), 0);
}

#[test]
fn predecessor_mismatches_refuse_without_publishing_any_new_import() {
    let f = Fixture::new();
    let first_raw = continuity_csv(20, "BANK-STRICT", "2026-03-31", "0.00", "25.00", "FIRST");
    let first = f.import("strict-first.csv", "csv", &first_raw);
    let previous = text(data(&first), "manifest_oid");
    let before = head(&f.book);
    for (name, raw) in [
        (
            "gap",
            continuity_csv(22, "BANK-STRICT", "2026-04-30", "25.00", "50.00", "NEXT"),
        ),
        (
            "opening",
            continuity_csv(21, "BANK-STRICT", "2026-04-30", "20.00", "45.00", "NEXT"),
        ),
        (
            "date",
            continuity_csv(21, "BANK-STRICT", "2026-03-20", "25.00", "50.00", "NEXT"),
        ),
        (
            "bank",
            continuity_csv(21, "DIFFERENT-BANK", "2026-04-30", "25.00", "50.00", "NEXT"),
        ),
        ("self", first_raw),
    ] {
        let path = f.file(&format!("strict-{name}.csv"), &raw);
        let (status, refusal) = run_privileged(
            &f.book,
            &[
                "bank",
                "import",
                &path,
                "--bank-format",
                "csv",
                "--account",
                "1000",
                "--previous-import",
                previous,
            ],
        );
        assert_eq!(status, 3, "{name}: {}", refusal.render());
        assert_eq!(
            text(data(&refusal), "refusal_id"),
            "FA-REF-165",
            "{name}: a continuity failure is an accounting refusal, not a malformed upload"
        );
        assert_eq!(
            head(&f.book),
            before,
            "{name} must not record its source, manifest or run"
        );
    }
    let overflow = f.import(
        "overflow-first.csv",
        "csv",
        &continuity_csv(
            u64::MAX,
            "BANK-OVERFLOW",
            "2026-03-31",
            "0.00",
            "25.00",
            "LAST",
        ),
    );
    let overflow_head = head(&f.book);
    let path = f.file(
        "overflow-next.csv",
        &continuity_csv(
            0,
            "BANK-OVERFLOW",
            "2026-04-30",
            "25.00",
            "50.00",
            "WRAPPED",
        ),
    );
    let (status, refusal) = run_privileged(
        &f.book,
        &[
            "bank",
            "import",
            &path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--previous-import",
            text(data(&overflow), "manifest_oid"),
        ],
    );
    assert_eq!(
        status,
        3,
        "sequence addition must not wrap: {}",
        refusal.render()
    );
    assert_eq!(text(data(&refusal), "refusal_id"), "FA-REF-165");
    assert_eq!(head(&f.book), overflow_head);
}

#[test]
fn a_valid_alternative_predecessor_cannot_fork_an_already_linked_statement() {
    let f = Fixture::new();
    let left = f.import(
        "fork-left.csv",
        "csv",
        &continuity_csv(1, "BANK-FORK", "2026-03-31", "0.00", "25.00", "LEFT"),
    );
    let right = f.import(
        "fork-right.csv",
        "csv",
        &continuity_csv(1, "BANK-FORK", "2026-03-31", "0.00", "25.00", "RIGHT"),
    );
    let raw = continuity_csv(2, "BANK-FORK", "2026-04-30", "25.00", "50.00", "NEXT");
    let selected = linked_import(&f, "fork-next.csv", &raw, text(data(&left), "manifest_oid"));
    let before = head(&f.book);
    let path = f.file("fork-conflict.csv", &raw);
    let (status, refusal) = run_privileged(
        &f.book,
        &[
            "bank",
            "import",
            &path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--previous-import",
            text(data(&right), "manifest_oid"),
            "--as",
            "different-uploader",
        ],
    );
    assert_ne!(status, 0);
    assert_eq!(
        text(data(&refusal), "refusal_id"),
        fa_journal::refusal::code::IDEMPOTENCY_CONFLICT
    );
    assert!(
        refusal
            .render()
            .contains(text(data(&selected), "manifest_oid"))
    );
    assert_eq!(head(&f.book), before);

    let (status, refusal) = run(
        &f.book,
        &[
            "bank",
            "import",
            &path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
        ],
    );
    assert_ne!(
        status, 0,
        "omitting the predecessor cannot replace a recorded choice"
    );
    assert_eq!(
        text(data(&refusal), "refusal_id"),
        fa_journal::refusal::code::IDEMPOTENCY_CONFLICT
    );
    assert_eq!(head(&f.book), before);
}

#[test]
fn an_unlinked_import_recorded_before_its_statement_was_linked_retries_to_its_receipt() {
    // Import unlinked first and link later (the continuity refusal's fix
    // offers exactly that). An exact repeat of the original unlinked import
    // is still the recorded import, not a competing choice: it returns the
    // original receipt and publishes nothing. A new unlinked import of a
    // linked statement stays refused (the fork test above).
    let f = Fixture::new();
    let first = f.import(
        "retry-first.csv",
        "csv",
        &continuity_csv(30, "BANK-RETRY", "2026-03-31", "0.00", "25.00", "FIRST"),
    );
    let raw = continuity_csv(31, "BANK-RETRY", "2026-04-30", "25.00", "50.00", "NEXT");
    let unlinked = f.import("retry-next.csv", "csv", &raw);
    assert_eq!(text(data(&unlinked), "continuity"), "unlinked");
    let linked = linked_import(
        &f,
        "retry-next-linked.csv",
        &raw,
        text(data(&first), "manifest_oid"),
    );
    assert_eq!(text(data(&linked), "continuity"), "verified_predecessor");
    assert_ne!(
        text(data(&linked), "manifest_oid"),
        text(data(&unlinked), "manifest_oid")
    );
    let after = head(&f.book);
    let repeated = f.import("retry-next-again.csv", "csv", &raw);
    assert_eq!(
        data(&repeated).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        text(data(&repeated), "manifest_oid"),
        text(data(&unlinked), "manifest_oid")
    );
    assert_eq!(
        text(data(&repeated), "receipt_hash"),
        text(data(&unlinked), "receipt_hash")
    );
    assert_eq!(text(data(&repeated), "continuity"), "unlinked");
    assert_eq!(head(&f.book), after);

    // The same source, account and parsed line have two valid receipts. Only
    // the predecessor binding distinguishes their confirmation histories.
    let original = text(data(&unlinked), "manifest_oid");
    let successor = text(data(&linked), "manifest_oid");
    ok(&f.book, &["period", "open", "FY2026-P04"]);
    f.post("next", "2026-04-30", "debit", "25.00", "NEXT");
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", successor]);
    let decision = confirm_selection(&f.book, &confirmation_args(&matched, 0, "reviewer"));
    let recorded = head(&f.book);
    let linked_status = ok_privileged(&f.book, &["bank", "status", "--import", successor]);
    assert_eq!(integer(data(&linked_status), "confirmed_lines"), 1);
    assert_eq!(
        rows(data(&linked_status), "confirmations")[0].get("match_vid"),
        data(&decision).get("match_vid")
    );
    let earlier = ok_privileged(&f.book, &["bank", "status", "--import", original]);
    assert_eq!(integer(data(&earlier), "confirmed_lines"), 0);
    assert_eq!(integer(data(&earlier), "remaining_lines"), 1);
    assert!(rows(data(&earlier), "confirmations").is_empty());
    let occupied = ok_privileged(&f.book, &["bank", "match", "--import", original]);
    assert_eq!(integer(data(&occupied), "occupied_count"), 1);
    assert_eq!(integer(data(&occupied), "proposed_count"), 0);
    assert_eq!(head(&f.book), recorded);
}

const RELEASE_REASON: &str = "the receipt belongs to another statement line";

fn unmatch_args(confirmed: &Json) -> Vec<String> {
    let recorded = data(confirmed);
    vec![
        "bank".into(),
        "unmatch".into(),
        "--match".into(),
        text(recorded, "match_vid").into(),
        "--digest".into(),
        text(recorded, "match_digest").into(),
        "--reason".into(),
        RELEASE_REASON.into(),
    ]
}

#[test]
fn explicit_unmatch_retains_history_retries_and_allows_a_fresh_confirmation() {
    let f = Fixture::new();
    f.post("release-sale", "2026-03-05", "debit", "100.00", "RELEASE");
    let source = format!(
        "{CSV_HEADER}1,BANK-RELEASE,USD,2026-03-31,0.00,100.00,2026-03-05,2026-03-05,CRDT,100.00,Customer,RELEASE\n"
    );
    let imported = f.import("release.csv", "csv", &source);
    let manifest = text(data(&imported), "manifest_oid");
    let money_before = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    let available_progress = [
        ("0.00", "0.00"),
        ("0.00", "0.00"),
        ("100.00", "0.00"),
        ("100.00", "0.00"),
        ("0.00", "0.00"),
        ("0.00", "0.00"),
    ];
    let confirmed_progress = [
        ("100.00", "0.00"),
        ("0.00", "0.00"),
        ("0.00", "0.00"),
        ("0.00", "0.00"),
        ("0.00", "0.00"),
        ("0.00", "0.00"),
    ];
    assert_progress(&matched, available_progress, 1, false, true);
    let initial_proposal = &rows(data(&matched), "proposals")[0];
    let original_args = confirmation_args(&matched, 0, "release-reviewer");
    let first = confirm_selection(&f.book, &original_args);
    let first_at = integer(data(&first), "recorded_at");
    let before = head(&f.book);

    // History is an authorized metadata fold; full source status keeps its
    // separate governed disclosure requirement.
    let history = ok(&f.book, &["bank", "history", "--import", manifest]);
    assert_eq!(text(&history, "event"), "bank_match_history");
    assert_eq!(text(data(&history), "scope"), "match_history");
    assert_eq!(integer(data(&history), "confirmation_count"), 1);
    assert_eq!(integer(data(&history), "unmatch_count"), 0);
    assert_eq!(integer(data(&history), "active_count"), 1);
    assert_eq!(
        rows(data(&history), "active")[0].get("match_vid"),
        data(&first).get("match_vid")
    );
    let (status, _) = run(&f.book, &["bank", "status", "--import", manifest]);
    assert_ne!(
        status, 0,
        "full-source status still requires governed disclosure"
    );
    assert_eq!(head(&f.book), before);

    let claimed = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    assert_eq!(integer(data(&claimed), "confirmed_count"), 1);
    assert_eq!(integer(data(&claimed), "unmatched_count"), 0);
    assert_eq!(integer(data(&claimed), "outstanding_count"), 0);
    assert_progress(&claimed, confirmed_progress, 0, true, true);
    let retained = &rows(data(&claimed), "proposals")[0];
    assert_eq!(text(retained, "status"), "confirmed");
    assert_eq!(retained.get("confirmation_command"), Some(&Json::Null));
    for key in [
        "entry_ref",
        "leg_ordinal",
        "candidate_ordinal",
        "decision_card",
        "decision_card_digest",
        "proposal_digest",
        "proposer",
    ] {
        assert_eq!(
            retained.get(key),
            initial_proposal.get(key),
            "original {key}"
        );
    }
    assert_eq!(
        retained.get("confirmed_match").unwrap().get("match_vid"),
        data(&first).get("match_vid")
    );

    let args = unmatch_args(&first);
    let argv: Vec<_> = args.iter().map(String::as_str).collect();
    let (status, refusal) = run(&f.book, &argv);
    assert_ne!(status, 0, "unmatch must be explicitly acknowledged");
    assert!(refusal.render().contains("--yes"));
    assert_eq!(head(&f.book), before);
    let (status, refusal) = run(
        &f.book,
        &[
            "bank",
            "unmatch",
            "--match",
            text(data(&first), "match_vid"),
            "--digest",
            text(data(&first), "match_digest"),
            "--yes",
        ],
    );
    assert_ne!(status, 0, "a release says why the match was wrong");
    assert!(
        refusal.render().contains("--reason"),
        "{}",
        refusal.render()
    );
    assert_eq!(head(&f.book), before);
    let wrong_digest = "ab".repeat(32);
    let (status, _) = run(
        &f.book,
        &[
            "bank",
            "unmatch",
            "--match",
            text(data(&first), "match_vid"),
            "--digest",
            &wrong_digest,
            "--reason",
            RELEASE_REASON,
            "--yes",
        ],
    );
    assert_ne!(
        status, 0,
        "a release must bind the exact original match digest"
    );
    assert_eq!(head(&f.book), before);

    let mut release_args = args.clone();
    release_args.push("--yes".into());
    let release_argv: Vec<_> = release_args.iter().map(String::as_str).collect();
    let release = ok(&f.book, &release_argv);
    assert_eq!(text(&release, "event"), "bank_match_unmatched");
    let released = data(&release);
    assert_eq!(integer(released, "recorded_at"), before + 1);
    assert_eq!(released.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(
        released.get("target").unwrap().get("vid"),
        data(&first).get("match_vid")
    );
    assert_eq!(
        released.get("target").unwrap().get("digest"),
        data(&first).get("match_digest")
    );
    let released_at = head(&f.book);
    let retry = ok(&f.book, &release_argv);
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    for key in [
        "unmatch_vid",
        "unmatch_digest",
        "recorded_at",
        "target",
        "unmatched_by",
    ] {
        assert_eq!(
            data(&retry).get(key),
            released.get(key),
            "release retry {key}"
        );
    }
    assert_eq!(head(&f.book), released_at);

    let original_retry = confirm_selection(&f.book, &original_args);
    assert_eq!(
        data(&original_retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        data(&original_retry).get("match_vid"),
        data(&first).get("match_vid")
    );
    assert_eq!(head(&f.book), released_at);
    let released_history = ok(&f.book, &["bank", "history", "--import", manifest]);
    assert_eq!(integer(data(&released_history), "confirmation_count"), 1);
    assert_eq!(integer(data(&released_history), "unmatch_count"), 1);
    assert_eq!(integer(data(&released_history), "active_count"), 0);
    let historical = ok(
        &f.book,
        &[
            "bank",
            "history",
            "--import",
            manifest,
            "--as-known-at",
            &first_at.to_string(),
        ],
    );
    assert_eq!(integer(data(&historical), "known_at"), first_at);
    assert_eq!(
        integer(historical.get("coordinate").unwrap(), "known_at"),
        first_at
    );
    assert_eq!(integer(data(&historical), "active_count"), 1);
    assert_eq!(integer(data(&historical), "unmatch_count"), 0);
    let historical_match = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            manifest,
            "--as-known-at",
            &first_at.to_string(),
        ],
    );
    assert_progress(&historical_match, confirmed_progress, 0, true, true);

    let fresh = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    assert_progress(&fresh, available_progress, 1, false, true);
    assert_eq!(integer(data(&fresh), "confirmed_count"), 0);
    assert_eq!(
        text(&rows(data(&fresh), "proposals")[0], "status"),
        "proposed"
    );
    let second = confirm_selection(&f.book, &confirmation_args(&fresh, 0, "fresh-reviewer"));
    assert_ne!(
        data(&second).get("match_vid"),
        data(&first).get("match_vid")
    );
    assert!(integer(data(&second), "source_known_at") >= released_at);
    let history = ok(&f.book, &["bank", "history", "--import", manifest]);
    assert_eq!(integer(data(&history), "confirmation_count"), 2);
    assert_eq!(integer(data(&history), "unmatch_count"), 1);
    assert_eq!(integer(data(&history), "active_count"), 1);
    assert_eq!(
        rows(data(&history), "active")[0].get("match_vid"),
        data(&second).get("match_vid")
    );
    let rematched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    assert_progress(&rematched, confirmed_progress, 0, true, true);
    let historical_release = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            manifest,
            "--as-known-at",
            &released_at.to_string(),
        ],
    );
    assert_progress(&historical_release, available_progress, 1, false, true);

    let current_head = head(&f.book);
    let retry_old_release = ok(&f.book, &release_argv);
    assert_eq!(
        data(&retry_old_release).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), current_head);
    let source_status = ok_privileged(&f.book, &["bank", "status", "--import", manifest]);
    assert_eq!(
        text(data(&source_status), "scope"),
        "recorded_confirmations"
    );
    assert_eq!(integer(data(&source_status), "line_count"), 1);
    assert_eq!(integer(data(&source_status), "confirmed_lines"), 1);
    assert_eq!(integer(data(&source_status), "remaining_lines"), 0);
    assert_eq!(rows(data(&source_status), "confirmations").len(), 2);
    assert_eq!(
        data(&source_status).get("reconciled_through"),
        Some(&Json::Null)
    );
    let money_after = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    for key in ["rows", "unit_totals", "pending_unit_totals", "balanced"] {
        assert_eq!(
            data(&money_after).get(key),
            data(&money_before).get(key),
            "unchanged {key}"
        );
    }
}

#[test]
fn reports_exclude_other_statements_cash_claims_until_an_explicit_release() {
    let f = Fixture::new();
    f.post("global-cash", "2026-03-05", "debit", "50.00", "GLOBAL");
    let source = |sequence| {
        format!(
            "{CSV_HEADER}{sequence},BANK-GLOBAL,USD,2026-03-31,0.00,50.00,2026-03-05,2026-03-05,CRDT,50.00,Customer,GLOBAL\n"
        )
    };
    let first_import = f.import("global-first.csv", "csv", &source(1));
    let second_import = f.import("global-second.csv", "csv", &source(2));
    let first_manifest = text(data(&first_import), "manifest_oid");
    let second_manifest = text(data(&second_import), "manifest_oid");
    let first_report = ok_privileged(&f.book, &["bank", "match", "--import", first_manifest]);
    let second_report = ok_privileged(&f.book, &["bank", "match", "--import", second_manifest]);
    let stale_args = confirmation_args(&second_report, 0, "other-reviewer");
    let first = confirm_selection(
        &f.book,
        &confirmation_args(&first_report, 0, "first-reviewer"),
    );

    let occupied = ok_privileged(&f.book, &["bank", "match", "--import", second_manifest]);
    let row = &rows(data(&occupied), "proposals")[0];
    assert_eq!(text(row, "status"), "unmatched");
    assert_eq!(integer(row, "eligible_candidate_count"), 0);
    assert_eq!(row.get("confirmation_command"), Some(&Json::Null));
    assert_eq!(integer(data(&occupied), "confirmed_count"), 0);
    assert_eq!(integer(data(&occupied), "outstanding_count"), 0);
    // A cash leg used by another statement makes this line unmatched. It
    // does not confirm or occupy this distinct retained source identity.
    assert_progress(
        &occupied,
        [
            ("0.00", "0.00"),
            ("0.00", "0.00"),
            ("50.00", "0.00"),
            ("0.00", "0.00"),
            ("50.00", "0.00"),
            ("0.00", "0.00"),
        ],
        1,
        false,
        true,
    );
    let mut release_args = unmatch_args(&first);
    release_args.push("--yes".into());
    ok(
        &f.book,
        &release_args.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let before = head(&f.book);
    let (status, _) = run_privileged(
        &f.book,
        &stale_args.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_ne!(
        status, 0,
        "the new cash generation requires a post-release review"
    );
    assert_eq!(head(&f.book), before);

    let fresh = ok_privileged(&f.book, &["bank", "match", "--import", second_manifest]);
    assert_progress(
        &fresh,
        [
            ("0.00", "0.00"),
            ("0.00", "0.00"),
            ("50.00", "0.00"),
            ("50.00", "0.00"),
            ("0.00", "0.00"),
            ("0.00", "0.00"),
        ],
        1,
        false,
        true,
    );
    assert_eq!(
        integer(
            &rows(data(&fresh), "proposals")[0],
            "eligible_candidate_count"
        ),
        1
    );
    let second = confirm_selection(&f.book, &confirmation_args(&fresh, 0, "other-reviewer"));
    assert_eq!(
        data(&second).get("entry_ref"),
        data(&first).get("entry_ref")
    );
    assert_eq!(
        data(&second).get("leg_ordinal"),
        data(&first).get("leg_ordinal")
    );
    let first_history = ok(&f.book, &["bank", "history", "--import", first_manifest]);
    assert_eq!(integer(data(&first_history), "confirmation_count"), 1);
    assert_eq!(integer(data(&first_history), "unmatch_count"), 1);
    assert_eq!(integer(data(&first_history), "active_count"), 0);
    let second_history = ok(&f.book, &["bank", "history", "--import", second_manifest]);
    assert_eq!(integer(data(&second_history), "confirmation_count"), 1);
    assert_eq!(integer(data(&second_history), "unmatch_count"), 0);
    assert_eq!(integer(data(&second_history), "active_count"), 1);
    let all_history = ok(&f.book, &["bank", "history", "--account", "1000"]);
    assert_eq!(text(data(&all_history), "account"), "1000");
    assert_eq!(integer(data(&all_history), "confirmation_count"), 2);
    assert_eq!(integer(data(&all_history), "unmatch_count"), 1);
    assert_eq!(integer(data(&all_history), "active_count"), 1);
}

#[test]
fn equal_closing_balances_do_not_clear_offsetting_unconfirmed_flows() {
    let f = Fixture::new();
    f.post("offset-in", "2026-03-05", "debit", "10.00", "OFFSET-IN");
    f.post("offset-out", "2026-03-06", "credit", "10.00", "OFFSET-OUT");
    let source = format!(
        "{CSV_HEADER}1,BANK-OFFSET,USD,2026-03-31,0.00,0.00,2026-03-05,2026-03-05,CRDT,10.00,Customer,OFFSET-IN\n1,BANK-OFFSET,USD,2026-03-31,0.00,0.00,2026-03-06,2026-03-06,DBIT,10.00,Vendor,OFFSET-OUT\n"
    );
    let imported = f.import("offset.csv", "csv", &source);
    let manifest = text(data(&imported), "manifest_oid");
    let money_before = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    let before_confirmation = integer(data(&matched), "known_at");
    assert_eq!(
        text(data(&matched), "statement_closing_balance"),
        "0.00 USD"
    );
    assert_eq!(text(data(&matched), "book_closing_balance"), "0.00 USD");
    assert_eq!(text(data(&matched), "closing_difference"), "0.00 USD");
    assert_progress(
        &matched,
        [
            ("0.00", "0.00"),
            ("0.00", "0.00"),
            ("10.00", "10.00"),
            ("10.00", "10.00"),
            ("0.00", "0.00"),
            ("0.00", "0.00"),
        ],
        2,
        false,
        true,
    );

    confirm_selection(&f.book, &confirmation_args(&matched, 0, "inflow-reviewer"));
    let partial = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    assert_progress(
        &partial,
        [
            ("10.00", "0.00"),
            ("0.00", "0.00"),
            ("0.00", "10.00"),
            ("0.00", "10.00"),
            ("0.00", "0.00"),
            ("0.00", "0.00"),
        ],
        1,
        false,
        true,
    );
    confirm_selection(&f.book, &confirmation_args(&partial, 1, "outflow-reviewer"));
    let complete = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    assert_progress(
        &complete,
        [
            ("10.00", "10.00"),
            ("0.00", "0.00"),
            ("0.00", "0.00"),
            ("0.00", "0.00"),
            ("0.00", "0.00"),
            ("0.00", "0.00"),
        ],
        0,
        true,
        true,
    );
    let historical = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            manifest,
            "--as-known-at",
            &before_confirmation.to_string(),
        ],
    );
    assert_eq!(
        data(&historical).get("progress"),
        data(&matched).get("progress")
    );
    assert_eq!(integer(data(&historical), "remaining_count"), 2);
    let money_after = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    for key in ["rows", "unit_totals", "pending_unit_totals", "balanced"] {
        assert_eq!(data(&money_after).get(key), data(&money_before).get(key));
    }
}

#[test]
fn the_same_statement_under_another_cash_mapping_remains_occupied_until_release() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1010","name":"Alternate cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Expenses","type":"Expense","unit":"USD"}]}"#,
    );
    f.post("mapped-cash", "2026-03-05", "debit", "40.00", "MAPPED");
    let alternate = f.file(
        "alternate-cash.json",
        r#"{"effective_date":"2026-03-05","idempotency_key":"alternate-cash","legs":[{"side":"debit","account":"1010","amount":"40.00 USD","memo":"MAPPED"},{"side":"credit","account":"4000","amount":"40.00 USD"}]}"#,
    );
    ok(
        &f.book,
        &["post", "--intent", &alternate, "--evidence", &f.evidence],
    );
    let source = format!(
        "{CSV_HEADER}1,BANK-MAPPED,USD,2026-03-31,0.00,40.00,2026-03-05,2026-03-05,CRDT,40.00,Customer,MAPPED\n"
    );
    let original_import = f.import("original-mapping.csv", "csv", &source);
    let alternate_source = f.file("alternate-mapping.csv", &source);
    let alternate_import = ok(
        &f.book,
        &[
            "bank",
            "import",
            &alternate_source,
            "--bank-format",
            "csv",
            "--account",
            "1010",
        ],
    );
    let original_manifest = text(data(&original_import), "manifest_oid");
    let alternate_manifest = text(data(&alternate_import), "manifest_oid");
    assert_ne!(original_manifest, alternate_manifest);
    assert_eq!(
        text(data(&original_import), "statement_oid"),
        text(data(&alternate_import), "statement_oid")
    );
    let money_before = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    let original = ok_privileged(&f.book, &["bank", "match", "--import", original_manifest]);
    let alternate = ok_privileged(&f.book, &["bank", "match", "--import", alternate_manifest]);
    let available_progress = [
        ("0.00", "0.00"),
        ("0.00", "0.00"),
        ("40.00", "0.00"),
        ("40.00", "0.00"),
        ("0.00", "0.00"),
        ("0.00", "0.00"),
    ];
    let occupied_progress = [
        ("0.00", "0.00"),
        ("40.00", "0.00"),
        ("40.00", "0.00"),
        ("0.00", "0.00"),
        ("0.00", "0.00"),
        ("40.00", "0.00"),
    ];
    assert_progress(&alternate, available_progress, 1, false, true);
    let original_at = integer(data(&alternate), "known_at");
    let first = confirm_selection(
        &f.book,
        &confirmation_args(&original, 0, "original-reviewer"),
    );
    // Occupancy follows the source line across mappings. Recorded decisions
    // belong to the specific interpretation that was actually confirmed.
    let first_at = head(&f.book);
    let status = |manifest: &str, at: i128| {
        ok_privileged(
            &f.book,
            &[
                "bank",
                "status",
                "--import",
                manifest,
                "--as-known-at",
                &at.to_string(),
            ],
        )
    };
    let empty = status(alternate_manifest, first_at);
    assert_eq!(integer(data(&empty), "confirmed_lines"), 0);
    assert_eq!(integer(data(&empty), "remaining_lines"), 1);
    assert!(rows(data(&empty), "confirmations").is_empty());
    assert_eq!(head(&f.book), first_at);
    let occupied = ok_privileged(&f.book, &["bank", "match", "--import", alternate_manifest]);
    assert_eq!(text(data(&occupied), "account"), "1010");
    assert_eq!(integer(data(&occupied), "confirmed_count"), 0);
    assert_eq!(integer(data(&occupied), "occupied_count"), 1);
    assert_eq!(integer(data(&occupied), "proposed_count"), 0);
    assert_eq!(integer(data(&occupied), "unmatched_count"), 0);
    assert_eq!(integer(data(&occupied), "outstanding_count"), 1);
    let row = &rows(data(&occupied), "proposals")[0];
    assert_eq!(text(row, "status"), "occupied");
    assert_eq!(row.get("confirmation_command"), Some(&Json::Null));
    assert_progress(&occupied, occupied_progress, 1, false, true);
    let historical = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            alternate_manifest,
            "--as-known-at",
            &original_at.to_string(),
        ],
    );
    assert_progress(&historical, available_progress, 1, false, true);

    let mut release_args = unmatch_args(&first);
    release_args.push("--yes".into());
    ok(
        &f.book,
        &release_args.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let available = ok_privileged(&f.book, &["bank", "match", "--import", alternate_manifest]);
    assert_progress(&available, available_progress, 1, false, true);
    let second = confirm_selection(
        &f.book,
        &confirmation_args(&available, 0, "alternate-reviewer"),
    );
    assert_ne!(
        data(&first).get("entry_ref"),
        data(&second).get("entry_ref")
    );
    let occupied_original =
        ok_privileged(&f.book, &["bank", "match", "--import", original_manifest]);
    assert_progress(&occupied_original, occupied_progress, 1, false, true);
    let second_at = head(&f.book);
    for (manifest, decision) in [(original_manifest, &first), (alternate_manifest, &second)] {
        let recorded = status(manifest, second_at);
        assert_eq!(integer(data(&recorded), "confirmed_lines"), 1);
        assert_eq!(integer(data(&recorded), "remaining_lines"), 0);
        let confirmations = rows(data(&recorded), "confirmations");
        assert_eq!(confirmations.len(), 1);
        assert_eq!(text(&confirmations[0], "manifest_oid"), manifest);
        assert_eq!(
            text(&confirmations[0], "match_vid"),
            text(data(decision), "match_vid")
        );
    }
    assert_eq!(data(&status(alternate_manifest, first_at)), data(&empty));
    assert_eq!(head(&f.book), second_at);
    let money_after = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    for key in ["rows", "unit_totals", "pending_unit_totals", "balanced"] {
        assert_eq!(data(&money_after).get(key), data(&money_before).get(key));
    }
}

/// fa-lzrn: a saved `fwc plaid transactions_sync` robot payload imports with
/// `--bank-format plaid-sync`. It is retained as the BankStatement, its two
/// lines parse with exact amounts, an exact repeat returns the original
/// receipt, and its lines propose exact matches against posted cash like any
/// statement's. A payload whose activity does not reach its closing balance,
/// or that another connector produced, is refused with nothing written.
#[test]
fn a_plaid_transactions_sync_payload_imports_and_matches_like_a_statement() {
    const PLAID: &str =
        include_str!("../../fa-formats/corpora/fwc_plaid_transactions_sync_fixture.json");
    let f = Fixture::new();
    f.post("plaid-sale", "2026-03-10", "debit", "500.00", "INV-100");
    f.post("plaid-bill", "2026-03-15", "credit", "250.00", "BILL-200");
    let before = head(&f.book);
    for (name, payload) in [
        (
            "unbalanced.json",
            PLAID.replace(
                "\"closing_balance\": \"1250.00\"",
                "\"closing_balance\": \"1300.00\"",
            ),
        ),
        (
            "other-connector.json",
            PLAID.replace("\"connector\": \"plaid\"", "\"connector\": \"stripe\""),
        ),
    ] {
        assert_ne!(payload, PLAID, "{name}: the planted change applies");
        let path = f.file(name, &payload);
        let (exit, refused) = run(
            &f.book,
            &[
                "bank",
                "import",
                &path,
                "--bank-format",
                "plaid-sync",
                "--account",
                "1000",
            ],
        );
        assert_eq!(exit, 2, "{name}: {}", refused.render());
        assert_eq!(head(&f.book), before, "{name}: nothing is written");
    }
    let imported = f.import("plaid.json", "plaid-sync", PLAID);
    let report = data(&imported);
    assert_eq!(text(report, "bank_format"), "plaid-sync");
    assert_eq!(integer(report, "line_count"), 2);
    assert_eq!(text(report, "opening_balance"), "1000.00 USD");
    assert_eq!(text(report, "closing_balance"), "1250.00 USD");
    assert_eq!(text(report, "statement_date"), "2026-03-31");
    assert_eq!(report.get("already_recorded"), Some(&Json::Bool(false)));
    let manifest = text(report, "manifest_oid").to_string();
    let again = f.import("plaid-again.json", "plaid-sync", PLAID);
    assert_eq!(
        data(&again).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(text(data(&again), "manifest_oid"), manifest);
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", &manifest]);
    assert_eq!(
        rows(data(&matched), "proposals").len(),
        2,
        "{}",
        matched.render()
    );
}

/// A saved normalized fwc.robot.v1 response keeps decoded bank-line text and
/// its original escaped source bytes through real native import and reopen.
/// This tests the saved-envelope boundary; it does not invoke a live connector.
#[test]
fn plaid_json_escaped_text_survives_native_retention_retry_and_structural_refusals() {
    const PLAID: &str =
        include_str!("../../fa-formats/corpora/fwc_plaid_transactions_sync_fixture.json");
    let payload = PLAID
        .replace(
            r#""Acme Corp""#,
            r#""Acme \"Holdings\" \u00e9 \ud83d\ude80 } { [ ]""#,
        )
        .replace(
            r#""INV-100""#,
            r#""INV\\archive\/\u0037\" [transactions] } {""#,
        )
        .replace(r#""Cloud Hosting Inc""#, r#""Cloud {region} \"EU\"""#)
        .replace(r#""BILL-200""#, r#""BILL\n200\t\u20ac""#);
    assert_ne!(payload, PLAID, "the legal escaped source changes apply");
    let f = Fixture::new();
    let before = head(&f.book);
    let imported = f.import("escaped-plaid.json", "plaid-sync", &payload);
    let receipt = data(&imported);
    assert_eq!(text(&imported, "event"), "bank_imported");
    assert_eq!(text(receipt, "bank_format"), "plaid-sync");
    assert_eq!(integer(receipt, "line_count"), 2);
    assert_eq!(text(receipt, "opening_balance"), "1000.00 USD");
    assert_eq!(text(receipt, "closing_balance"), "1250.00 USD");
    assert_eq!(receipt.get("already_recorded"), Some(&Json::Bool(false)));
    let published = head(&f.book);
    assert_eq!(
        published,
        before + 1,
        "the complete import is one publication"
    );
    assert_eq!(integer(receipt, "recorded_at"), published);
    let line_oids = rows(receipt, "line_oids");
    assert_eq!(line_oids.len(), 2);
    assert_ne!(line_oids[0], line_oids[1]);
    let manifest = text(receipt, "manifest_oid");

    let source = ok_privileged(
        &f.book,
        &["document", "read", text(receipt, "statement_oid")],
    );
    assert_eq!(text(data(&source), "kind"), "BankStatement");
    assert_eq!(
        text(data(&source).get("text").unwrap(), "untrusted_content"),
        payload,
        "cold readback preserves the original escaped JSON bytes"
    );
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
    assert_eq!(integer(data(&matched), "line_count"), 2);
    let bank_lines = rows(data(&matched), "proposals");
    assert_eq!(
        bank_lines.len(),
        2,
        "every source transaction survives reopen"
    );
    for (index, (date, value_date, direction, amount, counterparty, reference)) in [
        (
            "2026-03-10",
            "2026-03-11",
            "inflow",
            "500.00 USD",
            "Acme \"Holdings\" é 🚀 } { [ ]",
            "INV\\archive/7\" [transactions] } {",
        ),
        (
            "2026-03-15",
            "2026-03-16",
            "outflow",
            "250.00 USD",
            "Cloud {region} \"EU\"",
            "BILL\n200\t€",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let row = &bank_lines[index];
        assert_eq!(
            integer(row, "line_ordinal"),
            i128::try_from(index + 1).unwrap()
        );
        assert_eq!(text(row, "booking_date"), date);
        assert_eq!(text(row, "value_date"), value_date);
        assert_eq!(text(row, "direction"), direction);
        assert_eq!(text(row, "amount"), amount);
        assert_eq!(
            text(row, "line_document_oid"),
            line_oids[index].as_str().unwrap()
        );
        let line_source = format!("D:{}", text(row, "line_document_oid"));
        for (field, expected) in [("counterparty", counterparty), ("reference", reference)] {
            let value = row.get(field).unwrap();
            assert_eq!(text(value, "untrusted_content"), expected);
            assert_eq!(text(value, "source"), line_source);
        }
    }
    assert_eq!(
        head(&f.book),
        published,
        "source and bank-line reads do not publish"
    );

    let repeated = f.import("escaped-plaid-retry.json", "plaid-sync", &payload);
    assert_eq!(
        data(&repeated).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    for field in [
        "manifest_oid",
        "statement_oid",
        "statement_commit",
        "line_oids",
        "line_count",
        "receipt_hash",
        "recorded_at",
    ] {
        assert_eq!(
            data(&repeated).get(field),
            receipt.get(field),
            "stable retry {field}"
        );
    }
    assert_eq!(
        head(&f.book),
        published,
        "exact retry publishes no new history"
    );
    let held = ok(&f.book, &["document", "list"]);
    for (name, invalid, expected_error) in [
        (
            "duplicate-plaid-field.json",
            payload.replace(
                r#""amount": "500.00""#,
                r#""amount": "500.00", "\u0061mount": "500.00""#,
            ),
            "duplicate",
        ),
        (
            "trailing-plaid-data.json",
            format!("{payload} true"),
            "trailing characters",
        ),
        (
            "extra-plaid-array-member.json",
            payload.replace(r#""transactions": ["#, r#""transactions": [null,"#),
            "transaction 1 must be a JSON object",
        ),
    ] {
        assert_ne!(invalid, payload, "{name}: the planted change applies");
        let path = f.file(name, &invalid);
        let (exit, refused) = run(
            &f.book,
            &[
                "bank",
                "import",
                &path,
                "--bank-format",
                "plaid-sync",
                "--account",
                "1000",
            ],
        );
        assert_eq!(exit, 2, "{name}: {}", refused.render());
        assert!(
            refused.render().contains(expected_error),
            "{name}: {}",
            refused.render()
        );
        assert_eq!(
            head(&f.book),
            published,
            "{name}: refusal publishes nothing"
        );
        let after = ok(&f.book, &["document", "list"]);
        assert_eq!(
            data(&after),
            data(&held),
            "{name}: original document census is unchanged"
        );
        let reopened = ok_privileged(&f.book, &["bank", "match", "--import", manifest]);
        assert_eq!(
            rows(data(&reopened), "proposals"),
            bank_lines,
            "{name}: native bank-line census is unchanged"
        );
        assert_eq!(
            head(&f.book),
            published,
            "{name}: verification is read-only"
        );
    }
}

/// fa-lzrn: `fa bank fetch --connector plaid` runs the host's `fwc` (here a
/// stand-in on a private PATH that checks its exact argv) after admission,
/// and retains its payload as a plaid-sync statement. Importing the same
/// payload from a file afterwards is the recorded receipt, so the fetched
/// bytes are what was retained. Planted: with no `fwc` on PATH, or an `fwc`
/// that fails, the fetch did not run (exit 4) and nothing is written; a
/// connector without a bank feed parser is a usage error.
#[cfg(unix)]
#[test]
fn bank_fetch_runs_the_hosts_fwc_and_retains_its_payload() {
    use std::os::unix::fs::PermissionsExt;
    const PLAID: &str =
        include_str!("../../fa-formats/corpora/fwc_plaid_transactions_sync_fixture.json");
    let f = Fixture::new();
    let payload = f.file("plaid-payload.json", PLAID);
    let bin = f.dir.join("bin");
    let empty = f.dir.join("empty");
    std::fs::create_dir(&bin).unwrap();
    std::fs::create_dir(&empty).unwrap();
    let fake = |dir: &Path, body: &str| {
        let path = dir.join("fwc");
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    fake(
        &bin,
        &format!(
            "#!/bin/sh\nPATH=/usr/bin:/bin\n[ \"$*\" = 'robot invoke --connector plaid --operation transactions_sync --account plaid-acct-chk-1010 --since 2026-03-01' ] || exit 9\ncat '{payload}'\n"
        ),
    );
    let failing = f.dir.join("failing");
    std::fs::create_dir(&failing).unwrap();
    fake(
        &failing,
        "#!/bin/sh\necho 'plaid: item login required' >&2\nexit 3\n",
    );
    let fetch = |path: &Path, connector: &str| -> (i32, Json) {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .arg("--book")
            .arg(&f.book)
            .args([
                "bank",
                "fetch",
                "--connector",
                connector,
                "--connector-account",
                "plaid-acct-chk-1010",
                "--since",
                "2026-03-01",
                "--account",
                "1000",
                "--json",
            ])
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .env("PATH", path)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let line = stdout.lines().last().unwrap_or_default();
        fa_cli::verbs::registry()
            .unwrap()
            .check_line(line)
            .unwrap_or_else(|error| panic!("{error}\n{stdout}"));
        (output.status.code().unwrap(), json::parse(line).unwrap())
    };
    let before = head(&f.book);
    for (path, connector, exit) in [
        (&empty, "plaid", 4),
        (&failing, "plaid", 4),
        (&bin, "stripe", 2),
    ] {
        let (code, refused) = fetch(path, connector);
        assert_eq!(code, exit, "{}: {}", path.display(), refused.render());
        assert_eq!(head(&f.book), before, "nothing is written");
    }
    let (code, fetched) = fetch(&bin, "plaid");
    assert_eq!(code, 0, "{}", fetched.render());
    let report = data(&fetched);
    assert_eq!(text(report, "bank_format"), "plaid-sync");
    assert_eq!(integer(report, "line_count"), 2);
    assert_eq!(text(report, "closing_balance"), "1250.00 USD");
    assert_eq!(report.get("already_recorded"), Some(&Json::Bool(false)));
    let imported = f.import("plaid-again.json", "plaid-sync", PLAID);
    assert_eq!(
        data(&imported).get("already_recorded"),
        Some(&Json::Bool(true)),
        "the fetched bytes are the payload"
    );
    assert_eq!(
        text(data(&imported), "manifest_oid"),
        text(report, "manifest_oid")
    );
}

/// fa-lzrn: `fa export warehouse` runs the host's `fwc` (`fwc robot export`)
/// after admission and report-certificate verification, writes the canonical
/// `WarehouseExportReceipt` control record, and `fa verify export warehouse`
/// re-reads and verifies it against the book. Planted: missing or failing
/// `fwc` (exit 4), unknown or mismatched connector (exit 2), unverified
/// certificate (exit 8), and tampered receipt file (exit 8).
#[cfg(unix)]
#[test]
fn warehouse_export_runs_the_hosts_fwc_and_verifies_its_receipt() {
    use std::os::unix::fs::PermissionsExt;
    let f = kiting::matched_two_bank_cycle();
    let tb_events = certified_events(&f.book, &["tb", "--period", "FY2026-P03", "--certify"]);
    let tb = &tb_events[0];
    let cert_oid = text(tb, "certificate").to_string();
    let receipt_hash = "ab".repeat(32);

    let bin = f.dir.join("wh-bin");
    let empty = f.dir.join("wh-empty");
    let failing = f.dir.join("wh-failing");
    let mismatch = f.dir.join("wh-mismatch");
    for d in [&bin, &empty, &failing, &mismatch] {
        std::fs::create_dir(d).unwrap();
    }
    let fake = |dir: &Path, body: &str| {
        let path = dir.join("fwc");
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    let receipt_adapter = |dir: &Path, digest: &str, destination: &str| {
        fake(
            dir,
            &format!(
                "#!/bin/sh\nPATH=/usr/bin:/bin\n[ \"$*\" = 'robot export --connector snowflake --destination {destination} --certificate {digest}' ] || exit 9\nprintf '{{\"robot_schema_version\":\"fwc.robot.v1\",\"connector\":\"snowflake\",\"receipt_hash\":\"{receipt_hash}\"}}\\n'\n"
            ),
        );
    };
    receipt_adapter(&bin, &cert_oid, "analytics.gl.tb");
    fake(
        &failing,
        "#!/bin/sh\necho 'snowflake: warehouse suspended' >&2\nexit 3\n",
    );
    fake(
        &mismatch,
        &format!(
            "#!/bin/sh\nprintf '{{\"robot_schema_version\":\"fwc.robot.v1\",\"connector\":\"bigquery\",\"receipt_hash\":\"{receipt_hash}\"}}\\n'\n"
        ),
    );

    let run_wh = |path: &Path, args: &[&str]| -> (i32, Json) {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&f.dir)
            .arg("--book")
            .arg(&f.book)
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .env("PATH", path)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let line = stdout.lines().last().unwrap_or_default();
        fa_cli::verbs::registry()
            .unwrap()
            .check_line(line)
            .unwrap_or_else(|error| panic!("{error}\n{stdout}"));
        (output.status.code().unwrap(), json::parse(line).unwrap())
    };

    let refused_out = f.dir.join("refused-receipt.toml");
    let refused_out_str = refused_out.to_str().unwrap();
    let zero_cert = format!("C:{}", "00".repeat(32));
    for (path, connector, cert, expected_exit) in [
        (&empty, "snowflake", cert_oid.as_str(), 4),
        (&failing, "snowflake", cert_oid.as_str(), 4),
        (&bin, "postgres", cert_oid.as_str(), 2),
        (&mismatch, "snowflake", cert_oid.as_str(), 2),
        (&bin, "snowflake", zero_cert.as_str(), 8),
    ] {
        let (code, refused) = run_wh(
            path,
            &[
                "export",
                "warehouse",
                "--connector",
                connector,
                "--destination",
                "analytics.gl.tb",
                "--report",
                cert,
                "--out",
                refused_out_str,
            ],
        );
        assert_eq!(code, expected_exit, "{}", refused.render());
        assert!(
            !refused_out.exists(),
            "refused export must not create --out"
        );
    }

    let receipt_path = f.dir.join("warehouse-receipt.toml");
    let receipt_path_str = receipt_path.to_str().unwrap();
    let (code, exported) = run_wh(
        &bin,
        &[
            "export",
            "warehouse",
            "--connector",
            "snowflake",
            "--destination",
            "analytics.gl.tb",
            "--report",
            &cert_oid,
            "--out",
            receipt_path_str,
        ],
    );
    assert_eq!(code, 0, "{}", exported.render());
    let exp_data = data(&exported);
    assert_eq!(text(exp_data, "format"), "warehouse");
    assert_eq!(text(exp_data, "certificate_digest"), cert_oid);
    let control_oid = text(exp_data, "content_digest").to_string();
    assert!(receipt_path.exists());

    let (v_code, verified) = run_wh(&bin, &["verify", "export", "warehouse", receipt_path_str]);
    assert_eq!(v_code, 0, "{}", verified.render());
    let ver_data = data(&verified);
    assert_eq!(text(ver_data, "format"), "warehouse");
    assert_eq!(text(ver_data, "reread"), "receipt");
    assert_eq!(text(ver_data, "certificate_digest"), cert_oid);
    assert_eq!(text(ver_data, "content_digest"), control_oid);

    let mut tampered = std::fs::read_to_string(&receipt_path).unwrap();
    tampered = tampered.replacen("analytics.gl.tb", "analytics.gl.tx", 1);
    let tampered_path = f.dir.join("warehouse-receipt-tampered.toml");
    let tampered_str = tampered_path.to_str().unwrap();
    std::fs::write(&tampered_path, tampered).unwrap();
    let (t_code, t_out) = run_wh(&bin, &["verify", "export", "warehouse", tampered_str]);
    assert_eq!(t_code, 8, "{}", t_out.render());

    let recorded = ok_privileged(
        &f.book,
        &["finding", "record", "graph.kiting", "--grant", "reconcile"],
    );
    assert_eq!(integer(data(&recorded), "finding_count"), 1);

    // Forging outer TOML coordinate fields (`known_at_seq` or `effective_through`)
    // on a `--report` warehouse receipt must fail verification (exit 8) even when
    // the forged sequence exists on this book and `canonical_hex` is untouched.
    let orig_receipt = std::fs::read_to_string(&receipt_path).unwrap();
    let orig_seq = integer(exp_data, "known_at");
    let later_seq = head(&f.book);
    assert!(later_seq > orig_seq);
    let forged_seq_receipt = orig_receipt.replacen(
        &format!("known_at_seq = {orig_seq}"),
        &format!("known_at_seq = {later_seq}"),
        1,
    );
    assert_ne!(forged_seq_receipt, orig_receipt);
    let forged_seq_path = f.dir.join("warehouse-receipt-forged-seq.toml");
    std::fs::write(&forged_seq_path, forged_seq_receipt).unwrap();
    let (fs_code, fs_out) = run_wh(
        &bin,
        &[
            "verify",
            "export",
            "warehouse",
            forged_seq_path.to_str().unwrap(),
        ],
    );
    assert_eq!(fs_code, 8, "{}", fs_out.render());
    assert!(
        text(data(&fs_out), "message").contains("known_at_seq"),
        "{}",
        fs_out.render()
    );

    let orig_through = text(exp_data, "effective_through");
    let forged_date_receipt = orig_receipt.replacen(
        &format!("effective_through = \"{orig_through}\""),
        "effective_through = \"2099-12-31\"",
        1,
    );
    assert_ne!(forged_date_receipt, orig_receipt);
    let forged_date_path = f.dir.join("warehouse-receipt-forged-date.toml");
    std::fs::write(&forged_date_path, forged_date_receipt).unwrap();
    let (fd_code, fd_out) = run_wh(
        &bin,
        &[
            "verify",
            "export",
            "warehouse",
            forged_date_path.to_str().unwrap(),
        ],
    );
    assert_eq!(fd_code, 8, "{}", fd_out.render());
    assert!(
        text(data(&fd_out), "message").contains("effective_through"),
        "{}",
        fd_out.render()
    );

    // Forging `report_digest` inside canonical bytes (even with recomputed
    // `canonical_hex` and `control_record_oid`) must fail verification (exit 8)
    // on both `--report` receipts and `--period` journal-stream receipts.
    let forge_report_digest = |receipt_toml: &str| -> String {
        let mut orig_report_hex = String::new();
        let mut orig_control_hex = String::new();
        let mut orig_canon_hex = String::new();
        for line in receipt_toml.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let val = v.trim().trim_matches('"');
                match k.trim() {
                    "report_digest" => orig_report_hex = val.to_string(),
                    "control_record_oid" => orig_control_hex = val.to_string(),
                    "canonical_hex" => orig_canon_hex = val.to_string(),
                    _ => {}
                }
            }
        }
        let canon_bytes: Vec<u8> = (0..orig_canon_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&orig_canon_hex[i..i + 2], 16).unwrap())
            .collect();
        let mut forged =
            fa_formats::fwc::WarehouseExportReceipt::decode_canonical(&canon_bytes).unwrap();
        forged.report_digest[0] ^= 0xff;
        let new_canon = forged.canonical_bytes().unwrap();
        let new_control = forged.control_record_digest().unwrap();
        let to_hex =
            |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        receipt_toml
            .replacen(
                &format!("report_digest = \"{orig_report_hex}\""),
                &format!("report_digest = \"{}\"", to_hex(&forged.report_digest)),
                1,
            )
            .replacen(
                &format!("control_record_oid = \"{orig_control_hex}\""),
                &format!("control_record_oid = \"{}\"", to_hex(&new_control.0)),
                1,
            )
            .replacen(
                &format!("canonical_hex = \"{orig_canon_hex}\""),
                &format!("canonical_hex = \"{}\"", to_hex(&new_canon)),
                1,
            )
    };
    let forged_report_path = f.dir.join("warehouse-receipt-forged-report-digest.toml");
    std::fs::write(&forged_report_path, forge_report_digest(&orig_receipt)).unwrap();
    let (fr_code, fr_out) = run_wh(
        &bin,
        &[
            "verify",
            "export",
            "warehouse",
            forged_report_path.to_str().unwrap(),
        ],
    );
    assert_eq!(fr_code, 8, "{}", fr_out.render());
    assert!(
        text(data(&fr_out), "message").contains("report_digest"),
        "{}",
        fr_out.render()
    );

    let period_bin = f.dir.join("wh-period");
    std::fs::create_dir(&period_bin).unwrap();
    fake(
        &period_bin,
        &format!(
            "#!/bin/sh\nprintf '{{\"robot_schema_version\":\"fwc.robot.v1\",\"connector\":\"snowflake\",\"receipt_hash\":\"{receipt_hash}\"}}\\n'\n"
        ),
    );
    let period_receipt_path = f.dir.join("warehouse-period-receipt.toml");
    let (p_code, p_exported) = run_wh(
        &period_bin,
        &[
            "export",
            "warehouse",
            "--connector",
            "snowflake",
            "--destination",
            "analytics.gl.period",
            "--period",
            "FY2026-P03",
            "--out",
            period_receipt_path.to_str().unwrap(),
        ],
    );
    assert_eq!(p_code, 0, "{}", p_exported.render());
    let (pv_code, pv_out) = run_wh(
        &period_bin,
        &[
            "verify",
            "export",
            "warehouse",
            period_receipt_path.to_str().unwrap(),
        ],
    );
    assert_eq!(pv_code, 0, "{}", pv_out.render());
    let period_toml = std::fs::read_to_string(&period_receipt_path).unwrap();
    let forged_period_path = f.dir.join("warehouse-period-forged-report-digest.toml");
    std::fs::write(&forged_period_path, forge_report_digest(&period_toml)).unwrap();
    let (fp_code, fp_out) = run_wh(
        &period_bin,
        &[
            "verify",
            "export",
            "warehouse",
            forged_period_path.to_str().unwrap(),
        ],
    );
    assert_eq!(fp_code, 8, "{}", fp_out.render());
    assert!(
        text(data(&fp_out), "message").contains("report_digest"),
        "{}",
        fp_out.render()
    );
    let digest = text(data(&recorded), "certificate");
    let kiting_bin = f.dir.join("wh-kiting");
    std::fs::create_dir(&kiting_bin).unwrap();
    receipt_adapter(&kiting_bin, digest, "analytics.gl.kiting");
    let kiting_path = f.dir.join("warehouse-kiting.toml");
    let mut export = vec![
        "export",
        "warehouse",
        "--connector",
        "snowflake",
        "--destination",
        "analytics.gl.kiting",
        "--report",
        digest,
        "--out",
        kiting_path.to_str().unwrap(),
        "--grant",
        "reconcile",
    ];
    let (code, denied) = run_wh(&kiting_bin, &export);
    assert_eq!(code, 7, "{denied:?}");
    assert!(!kiting_path.exists());
    export.extend(["--grant", "privileged"]);
    let (code, exported) = run_wh(&kiting_bin, &export);
    assert_eq!(code, 0, "{exported:?}");
    assert_eq!(text(data(&exported), "certificate_digest"), digest);
    let verify_as = |holder, ops: &[&str]| {
        let token = f.dir.join(format!("{holder}.token"));
        let token_path = token.to_str().unwrap();
        let mut issue = vec![
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            "human",
            "--grant",
            "issue_capability",
            "--out",
            token_path,
        ];
        for op in ops {
            issue.extend(["--op", op, "--grant", op]);
        }
        ok(&f.book, &issue);
        run_wh(
            &kiting_bin,
            &[
                "--token",
                token_path,
                "verify",
                "export",
                "warehouse",
                "warehouse-kiting.toml",
            ],
        )
    };
    let (code, denied) = verify_as("limited", &["read", "verify", "privileged"]);
    assert_eq!(code, 7, "{denied:?}");
    assert_eq!(
        text(data(&denied).get("refusal").unwrap(), "code"),
        "FA-REF-011"
    );
    let (code, verified) = verify_as("examiner", &["read", "verify", "reconcile", "privileged"]);
    assert_eq!(code, 0, "{verified:?}");
    assert_eq!(text(data(&verified), "certificate_digest"), digest);
    assert_eq!(
        text(data(&verified), "content_digest"),
        text(data(&exported), "content_digest")
    );

    // The report's coordinate is fixed: opening every period that ends the
    // year later on takes no day out of the export, new or already verified.
    assert_eq!(orig_through, "2026-12-31");
    for period in ["FY2026-P12", "FY2026-A1", "FY2026-CLOSE"] {
        ok(&f.book, &["period", "open", period]);
    }
    let (code, verified) = run_wh(&bin, &["verify", "export", "warehouse", receipt_path_str]);
    assert_eq!(code, 0, "{}", verified.render());
    let (code, again) = run_wh(
        &bin,
        &[
            "export",
            "warehouse",
            "--connector",
            "snowflake",
            "--destination",
            "analytics.gl.tb",
            "--report",
            &cert_oid,
            "--out",
            f.dir.join("warehouse-receipt-again.toml").to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{}", again.render());
    assert_eq!(text(data(&again), "effective_through"), orig_through);
}

#[test]
fn bank_human_writers_and_known_at_reads_refuse_pre_stamp_and_pin_coordinate() {
    let f = Fixture::new();
    f.post("sale-1", "2026-03-05", "debit", "150.00", "SALE-1");
    let imported = f.import("march.csv", "csv", &statement_csv("95.00"));
    let manifest_oid = text(data(&imported), "manifest_oid").to_string();
    let matched = ok_privileged(&f.book, &["bank", "match", "--import", &manifest_oid]);
    let pin = integer(matched.get("coordinate").unwrap(), "known_at");
    let pin_str = pin.to_string();
    let confirm_base = confirmation_args(&matched, 0, "reviewer");
    let _confirm_first = confirm_selection(&f.book, &confirm_base);
    // Advance HEAD beyond `pin` so coordinate leaks to HEAD are distinguishable.
    f.post("sale-after-pin", "2026-03-10", "debit", "25.00", "LATER-1");
    assert!(head(&f.book) > pin);

    let issue = |name: &str, extra: &[&str]| -> String {
        let path = f.dir.join(format!("{name}.token"));
        let path_str = path.to_str().unwrap().to_string();
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            name,
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "read",
            "--op",
            "reconcile",
            "--grant",
            "reconcile",
            "--grant",
            "issue_capability",
            "--out",
            &path_str,
        ];
        args.extend_from_slice(extra);
        ok(&f.book, &args);
        path_str
    };
    let dry_run_token = issue("bank-dry-run", &["--requires-dry-run"]);
    let agent_token = issue("bank-agent", &["--operator-kind", "agent"]);
    let pinned_token = issue("bank-pinned", &["--known-at-most", &pin_str]);
    let full_token = issue("bank-full", &[]);

    let run_in_dir = |args: &[&str]| -> (i32, Json) {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&f.dir)
            .arg("--book")
            .arg(&f.book)
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let lines: Vec<_> = stdout.lines().collect();
        assert_eq!(lines.len(), 1, "{args:?}: {stdout}");
        fa_cli::verbs::registry()
            .unwrap()
            .check_line(lines[0])
            .unwrap();
        (
            output.status.code().unwrap(),
            json::parse(lines[0]).unwrap(),
        )
    };

    // Strip `--as reviewer` from confirmation args when presenting `--token`.
    let confirm_without_as: Vec<&str> = confirm_base
        .iter()
        .enumerate()
        .filter_map(|(idx, arg)| {
            if arg == "--as" || (idx > 0 && confirm_base[idx - 1] == "--as") {
                None
            } else {
                Some(arg.as_str())
            }
        })
        .collect();

    for (label, token) in [
        ("dry-run", dry_run_token.as_str()),
        ("agent-operator", agent_token.as_str()),
    ] {
        let mut confirm_argv = vec!["--token", token];
        confirm_argv.extend_from_slice(&confirm_without_as);
        let before = head(&f.book);
        let (code, out) = run_in_dir(&confirm_argv);
        assert_eq!(code, 7, "{label} bank confirm: {}", out.render());
        assert_eq!(
            out.get("coordinate"),
            Some(&Json::Null),
            "{label} bank confirm leaked coordinate: {}",
            out.render()
        );
        assert_eq!(
            access_events_since(&f.book, before),
            0,
            "{label} bank confirm committed spurious AccessEvent"
        );
    }

    // Unresolvable instant `--as-known-at` on `bank match` / `bank status` refuses pre-stamp with zero AccessEvent.
    for (cmd_label, argv) in [
        (
            "bank match unresolvable instant",
            vec![
                "--token",
                full_token.as_str(),
                "bank",
                "match",
                "--import",
                manifest_oid.as_str(),
                "--as-known-at",
                "2026-01-01T00:00:00Z",
            ],
        ),
        (
            "bank status unresolvable instant",
            vec![
                "--token",
                full_token.as_str(),
                "bank",
                "status",
                "--import",
                manifest_oid.as_str(),
                "--as-known-at",
                "2026-01-01T00:00:00Z",
            ],
        ),
    ] {
        let before = head(&f.book);
        let (code, out) = run_in_dir(&argv);
        assert_ne!(code, 0, "{cmd_label}: {}", out.render());
        assert_eq!(
            out.get("coordinate"),
            Some(&Json::Null),
            "{cmd_label} leaked coordinate: {}",
            out.render()
        );
        assert_eq!(
            access_events_since(&f.book, before),
            0,
            "{cmd_label} committed spurious AccessEvent"
        );
    }

    // Explicit `--as-known-at <pin>` on `bank history` / `bank reconciliation` pins the
    // coordinate to `pin` (never HEAD), while a `known_at_most` token refuses pre-stamp.
    let (code, hist_ok) = run_in_dir(&[
        "--token",
        &full_token,
        "bank",
        "history",
        "--as-known-at",
        &pin_str,
    ]);
    assert_eq!(code, 0, "{}", hist_ok.render());
    assert_eq!(integer(hist_ok.get("coordinate").unwrap(), "known_at"), pin);

    let (code, recon_ok) = run_in_dir(&[
        "--token",
        &full_token,
        "bank",
        "reconciliation",
        "--import",
        &manifest_oid,
        "--as-known-at",
        &pin_str,
    ]);
    assert_eq!(code, 0, "{}", recon_ok.render());
    assert_eq!(
        integer(recon_ok.get("coordinate").unwrap(), "known_at"),
        pin
    );

    let before = head(&f.book);
    let (code, head_refused) = run_in_dir(&["--token", &pinned_token, "bank", "history"]);
    assert_eq!(code, 7, "{}", head_refused.render());
    assert_eq!(head_refused.get("coordinate"), Some(&Json::Null));
    assert_eq!(access_events_since(&f.book, before), 0);
}

/// The bank account is in euros because a book's base currency cannot be
/// versioned (fa-r8zg.18).
#[test]
fn bank_imports_verify_match_and_intake_after_unit_version() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"EUR"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"EUR"},{"code":"6000","name":"Expenses","type":"Expense","unit":"EUR"}]}"#,
    );
    let posted1 = f.post_amount("sale-1", "2026-03-05", "debit", "10.00 EUR", "SALE-1");
    let seq_before = integer(data(&posted1), "recorded_at").to_string();

    // Import a pre-cutover ISO-4217 EUR bank statement BEFORE `unit version EUR`.
    let raw1 = format!(
        "{CSV_HEADER}1,BANK-123,EUR,2026-03-31,0.00,10.00,2026-03-05,2026-03-05,CRDT,10.00,Acme,SALE-1\n"
    );
    let imported1 = f.import("march-1.csv", "csv", &raw1);
    let manifest1 = text(data(&imported1), "manifest_oid").to_string();
    assert_eq!(integer(data(&imported1), "line_count"), 1);

    // Evolve EUR from scale 2 (v0) -> scale 4 (v1) effective 2026-04-01.
    ok(
        &f.book,
        &[
            "unit",
            "version",
            "EUR",
            "--scale",
            "4",
            "--effective-from",
            "2026-04-01",
            "--law",
            "ExactPowerOfTen",
            "--key",
            "ver-eur-v1",
        ],
    );

    // 1. Pre-cutover bank import MUST still pass `verify_bank_import` and match cleanly
    //    (never failing with `closure_drift` because `EUR@v1` now exists).
    let matched1 = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            &manifest1,
            "--date-window",
            "0",
        ],
    );
    assert_eq!(integer(data(&matched1), "proposed_count"), 1);
    assert_eq!(integer(data(&matched1), "ambiguous_count"), 0);
    assert_eq!(text(data(&matched1), "closing_difference"), "0.00 EUR@v0");

    // Idempotent repeat import of raw1 still recognizes the original manifest.
    let repeat1 = f.import("march-1-repeat.csv", "csv", &raw1);
    assert_eq!(text(data(&repeat1), "manifest_oid"), manifest1);
    assert_eq!(
        data(&repeat1).get("already_recorded"),
        Some(&Json::Bool(true))
    );

    // 2. A fresh ISO-4217 March 2026 EUR bank statement MUST import and match cleanly
    //    after `unit version EUR` (parsing at standard v0 scale, not failing line-unit mismatch).
    f.post_amount("sale-2", "2026-03-06", "debit", "25.00 EUR", "SALE-2");
    let raw2 = format!(
        "{CSV_HEADER}2,BANK-123,EUR,2026-03-31,10.00,35.00,2026-03-06,2026-03-06,CRDT,25.00,Beta,SALE-2\n"
    );
    let imported2 = f.import("march-2.csv", "csv", &raw2);
    let manifest2 = text(data(&imported2), "manifest_oid").to_string();
    assert_eq!(integer(data(&imported2), "line_count"), 1);
    let matched2 = ok_privileged(
        &f.book,
        &[
            "bank",
            "match",
            "--import",
            &manifest2,
            "--date-window",
            "0",
        ],
    );
    assert_eq!(integer(data(&matched2), "proposed_count"), 1);
    assert_eq!(integer(data(&matched2), "ambiguous_count"), 0);
    assert_eq!(text(data(&matched2), "closing_difference"), "0.00 EUR@v0");

    // 3. Historical `fa assert-balance --as-known-at <seq_before> --balance "10.00 EUR"`
    //    MUST resolve bare "EUR" at seq_before to EUR@v0 and record holds=true.
    let asserted = ok(
        &f.book,
        &[
            "assert-balance",
            "--account",
            "1000",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &seq_before,
            "--balance",
            "10.00 EUR",
        ],
    );
    assert_eq!(
        data(&asserted).get("holds"),
        Some(&Json::Bool(true)),
        "{}",
        asserted.render()
    );

    // 4. Engagement `adjustment propose` resolves bare "EUR" by effective_date:
    //    pre-cutover 2026-03-31 accepts scale 2 and rejects 4 fractional digits (exit 2).
    ok(
        &f.book,
        &[
            "engagement",
            "open",
            "AUD-2026",
            "--kind",
            "audit",
            "--period",
            "FY2026-P03",
            "--overall",
            "100.00 USD@v0",
            "--performance",
            "50.00 USD@v0",
            "--clearly-trivial",
            "5.00 USD@v0",
        ],
    );
    let prop_ok = f.file(
        "prop-ok.json",
        r#"{"effective_date":"2026-03-31","description":"March accrual adjustment","legs":[{"side":"debit","account":"6000","amount":"5.00 EUR"},{"side":"credit","account":"1000","amount":"5.00 EUR"}]}"#,
    );
    ok(
        &f.book,
        &[
            "adjustment",
            "propose",
            "--engagement",
            "AUD-2026",
            "--intent",
            &prop_ok,
        ],
    );
    let prop_bad = f.file(
        "prop-bad.json",
        r#"{"effective_date":"2026-03-31","description":"Invalid pre-cutover 4-decimal adjustment","legs":[{"side":"debit","account":"6000","amount":"5.0001 EUR"},{"side":"credit","account":"1000","amount":"5.0001 EUR"}]}"#,
    );
    let (bad_code, bad_out) = run(
        &f.book,
        &[
            "adjustment",
            "propose",
            "--engagement",
            "AUD-2026",
            "--intent",
            &prop_bad,
        ],
    );
    assert_eq!(
        bad_code,
        2,
        "pre-cutover adjustment proposal must reject 4 fractional digits: {}",
        bad_out.render()
    );
}

/// One bank account's March, opened at zero: what each line moved, in cents,
/// and the bank's own words for it.
fn march_statement(lines: &[(i64, &str)]) -> String {
    use std::fmt::Write as _;

    let written = |cents: i64| {
        let sign = if cents < 0 { "-" } else { "" };
        format!("{sign}{}.{:02}", cents.abs() / 100, cents.abs() % 100)
    };
    let closing: i64 = lines.iter().map(|(cents, _)| cents).sum();
    let mut csv = CSV_HEADER.to_string();
    for (cents, words) in lines {
        let side = if *cents < 0 { "DBIT" } else { "CRDT" };
        writeln!(
            csv,
            "1,BANK-123,USD,2026-03-31,0.00,{},2026-03-10,2026-03-10,{side},{},Bank feed,{words}",
            written(closing),
            written(cents.abs()),
        )
        .unwrap();
    }
    csv
}

const WHY: (&str, &str) = (
    "<why this cash explains the line>",
    "the remittance advice names these receipts",
);
const SECOND_PERSON: (&str, &str) = ("<confirmer>", "controller");

/// A printed command as its reader types it: the placeholders filled in and
/// the quotes taken off. [`run`] adds `fa` and `--json` itself.
fn typed(command: &str, filled: &[(&str, &str)]) -> Vec<String> {
    let mut command = command.strip_prefix("fa ").expect(command).to_string();
    for (placeholder, value) in filled {
        assert!(command.contains(placeholder), "{placeholder} in {command}");
        command = command.replace(placeholder, value);
    }
    assert!(!command.contains('<'), "nothing is left open in {command}");
    let mut words = Vec::new();
    for (index, part) in command.split('"').enumerate() {
        if index % 2 == 1 {
            words.push(part.to_string());
        } else {
            words.extend(part.split_ascii_whitespace().map(str::to_string));
        }
    }
    words.retain(|word| word != "--json");
    words
}

fn run_typed(book: &Path, command: &str, filled: &[(&str, &str)]) -> (i32, Json) {
    let words = typed(command, filled);
    run(book, &words.iter().map(String::as_str).collect::<Vec<_>>())
}

fn obey(book: &Path, command: &str, filled: &[(&str, &str)]) -> Json {
    let (status, output) = run_typed(book, command, filled);
    assert_eq!(status, 0, "{command}: {}", output.render());
    output
}

fn bank_match(book: &Path, manifest: &str) -> Json {
    ok_privileged(book, &["bank", "match", "--import", manifest])
}

/// What the report offers for the open line at `index`.
fn offered(matched: &Json, index: usize) -> &Json {
    let line = &rows(data(matched), "proposals")[index];
    assert_eq!(text(line, "status"), "unmatched", "{}", line.render());
    line.get("suggestions").expect("an open line")
}

/// The one selection that `offered` prints a command for.
fn only_command<'a>(offered: &'a Json, key: &str) -> &'a str {
    let [only] = rows(offered, key) else {
        panic!("one {key}: {}", offered.render());
    };
    text(only, "proposal_command")
}

/// The recorded proposal of a `bank propose`.
fn proposal(recorded: &Json) -> &Json {
    assert_eq!(text(recorded, "event"), "bank_proposal_recorded");
    data(recorded).get("proposal").expect("the proposal")
}

/// The matches of a confirmed proposal, each selected by a person.
fn selected_matches(confirmed: &Json) -> &[Json] {
    assert_eq!(text(confirmed, "event"), "bank_proposal_confirmed");
    let matches = rows(data(confirmed), "matches");
    for one in matches {
        assert_eq!(text(one, "method"), "person_selected");
        assert_eq!(one.get("entry_ref"), Some(&Json::Null));
    }
    matches
}

fn propose_and_confirm(f: &Fixture, command: &str) -> Json {
    let recorded = obey(&f.book, command, &[WHY]);
    let confirmation = text(proposal(&recorded), "confirmation_command");
    obey(&f.book, confirmation, &[SECOND_PERSON])
}

fn selection(confirmed: &Json) -> &Json {
    confirmed.get("selection").expect("a selected match")
}

/// Each leg of a selected match: the whole leg, and the part its line takes.
fn parts(confirmed: &Json) -> Vec<(&str, &str)> {
    rows(selection(confirmed), "legs")
        .iter()
        .map(|leg| (text(leg, "leg_amount"), text(leg, "amount")))
        .collect()
}

/// A month as banks write it: one line in the ledger's words, one payment in
/// the bank's, three receipts paid in as one deposit, and a card payout short
/// by the processor's fee. Every command but the payout's is the printed one,
/// and no entry is reworded to please the statement.
#[test]
fn a_statement_with_different_text_a_batch_deposit_and_a_fee_reconciles() {
    let f = Fixture::new();
    f.post("sale", "2026-03-09", "debit", "150.00", "SALE-1");
    f.post(
        "chairs",
        "2026-03-09",
        "credit",
        "61.20",
        "Office chairs inv 88",
    );
    f.post("receipt-1", "2026-03-08", "debit", "20.00", "RCPT 41");
    f.post("receipt-2", "2026-03-09", "debit", "30.00", "RCPT 42");
    f.post("receipt-3", "2026-03-09", "debit", "45.50", "RCPT 43");
    let cards = f.post("cards", "2026-03-10", "debit", "100.00", "CARD SALES 0310");
    let imported = f.import(
        "march.csv",
        "csv",
        &march_statement(&[
            (15_000, "SALE-1"),
            (-6_120, "ACH DEBIT ACME CHAIRS 0088"),
            (9_550, "COUNTER DEPOSIT 7731"),
            (9_750, "MERCHANT PAYOUT 5512"),
        ]),
    );
    let manifest = text(data(&imported), "manifest_oid");
    let money = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    let matched = bank_match(&f.book, manifest);
    assert_eq!(integer(data(&matched), "proposed_count"), 1);
    confirm_selection(&f.book, &confirmation_args(&matched, 0, "controller"));

    // The same payment in the bank's words.
    let chairs = offered(&matched, 1);
    assert_eq!(integer(chairs, "same_amount_count"), 1);
    let why_not = rows(chairs, "same_amount")[0].get("why_not_exact").unwrap();
    for words in ["ACH DEBIT ACME CHAIRS 0088", "Office chairs inv 88"] {
        assert!(why_not.render().contains(words), "{}", why_not.render());
    }
    let recorded = obey(&f.book, only_command(chairs, "same_amount"), &[WHY]);
    let chairs = proposal(&recorded);
    assert!(chairs.get("reason").unwrap().render().contains(WHY.1));
    assert_eq!(text(&rows(chairs, "lines")[0], "amount"), "-61.20 USD");
    assert_eq!(text(&rows(chairs, "legs")[0], "amount"), "-61.20 USD");
    let waiting = bank_match(&f.book, manifest);
    assert_eq!(
        rows(data(&waiting), "open_proposals"),
        std::slice::from_ref(chairs)
    );
    assert_eq!(
        integer(data(&waiting), "confirmed_count"),
        1,
        "a proposal matches nothing by itself"
    );
    let confirmation = text(chairs, "confirmation_command");
    let confirmed = obey(&f.book, confirmation, &[SECOND_PERSON]);
    let [chairs_match] = selected_matches(&confirmed) else {
        panic!("one line: {}", confirmed.render());
    };
    assert_eq!(parts(chairs_match), [("-61.20 USD", "-61.20 USD")]);

    // Three receipts, paid in together.
    let deposit = offered(&matched, 2);
    assert_eq!(integer(deposit, "same_amount_count"), 0);
    assert_eq!(text(deposit, "combination_search"), "unique");
    assert_eq!(integer(deposit, "combination_count"), 1);
    let confirmed = propose_and_confirm(&f, only_command(deposit, "combinations"));
    let [deposit_match] = selected_matches(&confirmed) else {
        panic!("one line: {}", confirmed.render());
    };
    let mut receipts = parts(deposit_match);
    receipts.sort_unstable();
    let receipt = |amount| (amount, amount);
    assert_eq!(
        receipts,
        ["20.00 USD", "30.00 USD", "45.50 USD"].map(receipt)
    );
    assert_eq!(
        data(&ok(&f.book, &["tb", "--period", "FY2026-P03"])).get("rows"),
        data(&money).get("rows"),
        "a match posts nothing"
    );

    // The payout names no receipt and is 2.50 short. The refusal says so to
    // the cent; the fee is posted from its own evidence, not assumed.
    let payout = &rows(data(&matched), "proposals")[3];
    let line = integer(payout, "line_ordinal").to_string();
    let payout = offered(&matched, 3);
    assert_eq!(integer(payout, "same_amount_count"), 0);
    let cash_leg = |posted: &Json| format!("{}:0", text(data(posted), "vid"));
    let sales = cash_leg(&cards);
    let mut propose = vec![
        "bank", "propose", "--import", manifest, "--line", &line, "--reason", WHY.1, "--entry",
        &sales,
    ];
    let before = head(&f.book);
    let (status, refused) = run_privileged(&f.book, &propose);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-168");
    let message = text(data(&refused), "message");
    for amount in ["97.50 USD", "100.00 USD", "-2.50 USD is unexplained"] {
        assert!(message.contains(amount), "{message}");
    }
    let close = |f: &Fixture| {
        let args = reconciliation_args(manifest, head(&f.book));
        run_privileged(
            &f.book,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    };
    let (status, open) = close(&f);
    assert_eq!(status, 3, "a line is still open: {}", open.render());
    assert_eq!(head(&f.book), before);
    let fee = cash_leg(&f.post(
        "fee",
        "2026-03-10",
        "credit",
        "2.50",
        "Card processor fee 0310",
    ));
    propose.extend(["--entry", &fee]);
    let recorded = ok_privileged(&f.book, &propose);
    let confirmation = text(proposal(&recorded), "confirmation_command");
    let confirmed = obey(&f.book, confirmation, &[SECOND_PERSON]);
    let [payout_match] = selected_matches(&confirmed) else {
        panic!("one line: {}", confirmed.render());
    };
    assert_eq!(
        parts(payout_match),
        [("100.00 USD", "100.00 USD"), ("-2.50 USD", "-2.50 USD")]
    );

    let (status, closed) = close(&f);
    assert_eq!(status, 0, "{}", closed.render());
    let record = data(&closed).get("reconciliation").unwrap();
    assert_eq!(text(record, "scope"), "exact_statement_close");
    assert_eq!(text(record, "cash_balance"), "281.80 USD");
    assert_eq!(rows(record, "matches").len(), 4);
    let status = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    assert_eq!(text(data(&status), "reconciled_through"), "2026-03-31");
    let verified = reconciliation_state(&status);
    assert_eq!(
        verified.get("historical_claim_verified"),
        Some(&Json::Bool(true))
    );
    for claim in [record, verified.get("reconciliation").unwrap()] {
        assert_eq!(integer(claim, "selected_matches"), 3);
        assert_eq!(integer(claim, "self_confirmed_matches"), 0);
    }
}

/// A March with one line in the bank's words, whose payment the operator has
/// selected. It returns the import and the recorded proposal.
fn selected_payment(f: &Fixture) -> (String, Json) {
    f.post("sale", "2026-03-09", "debit", "150.00", "SALE-1");
    f.post(
        "chairs",
        "2026-03-09",
        "credit",
        "61.20",
        "Office chairs inv 88",
    );
    let imported = f.import(
        "march.csv",
        "csv",
        &march_statement(&[(15_000, "SALE-1"), (-6_120, "ACH DEBIT ACME CHAIRS 0088")]),
    );
    let manifest = text(data(&imported), "manifest_oid").to_string();
    let matched = bank_match(&f.book, &manifest);
    let command = only_command(offered(&matched, 1), "same_amount");
    let recorded = obey(&f.book, command, &[WHY]);
    (manifest, recorded)
}

#[test]
fn neither_the_proposer_nor_an_agent_can_confirm_a_selected_match() {
    let f = Fixture::new();
    let (manifest, recorded) = selected_payment(&f);
    let chairs = proposal(&recorded);
    let vid_of = |name| format!("{:032x}", fa_model::principal_vid(name).0);
    assert_eq!(text(chairs, "proposer"), vid_of("operator"));
    let confirmation = text(chairs, "confirmation_command");
    let before = head(&f.book);

    let itself = [("<confirmer>", "operator")];
    let (status, refused) = run_typed(&f.book, confirmation, &itself);
    assert_eq!(status, 7, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-008");
    assert!(
        text(data(&refused), "fix").contains("fa bank self-confirmation --allow true"),
        "a book kept by one person learns its way out: {}",
        refused.render()
    );

    let agent = LaunchAuthority::new(
        f.book.clone(),
        None,
        "reconciliation-preparer",
        LaunchProfile::Agent,
        &["read", "post", "reconcile"],
    )
    .unwrap();
    let payment = &rows(chairs, "legs")[0];
    let payment = format!(
        "{}:{}",
        text(payment.get("entry_ref").unwrap(), "vid"),
        integer(payment, "leg_ordinal")
    );
    let confirm = ["bank", "confirm", "--proposal", text(chairs, "proposal")];
    let propose = [
        "bank", "propose", "--import", &manifest, "--line", "2", "--entry", &payment, "--reason",
        WHY.1,
    ];
    for (words, refusal) in [(&confirm[..], "FA-REF-008"), (&propose[..], "FA-REF-013")] {
        let mut args: Vec<_> = words.iter().map(|word| (*word).to_string()).collect();
        args.push("--json".into());
        let files = Files {
            cwd: Some(f.dir.clone()),
            stdin: Stdin::Missing,
        };
        let (status, captured) = fa_with_authority(&args, files, &agent, true);
        assert_eq!(status, 7, "{captured:?}");
        let refused = json::parse(captured.stdout.lines().last().unwrap()).unwrap();
        assert_eq!(text(data(&refused), "refusal_id"), refusal);
        assert!(
            !captured.stdout.contains("ACME"),
            "a refusal quotes no statement: {captured:?}"
        );
    }

    // A cent less than the line is no match, whoever proposes it.
    let short = format!("{payment}=61.19 USD");
    let mut off_by_a_cent = propose;
    off_by_a_cent[7] = &short;
    let (status, refused) = run_privileged(&f.book, &off_by_a_cent);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-168");
    assert!(text(data(&refused), "message").contains("0.01 USD is unexplained"));
    assert_eq!(head(&f.book), before, "no refusal wrote anything");

    let confirmed = obey(&f.book, confirmation, &[SECOND_PERSON]);
    let [chairs_match] = selected_matches(&confirmed) else {
        panic!("one line: {}", confirmed.render());
    };
    assert_eq!(text(chairs_match, "proposer"), vid_of("operator"));
    assert_eq!(text(chairs_match, "confirmed_by"), vid_of("controller"));
    assert_eq!(
        selection(chairs_match).get("self_confirmed_under"),
        Some(&Json::Null)
    );
    let recorded_at = head(&f.book);
    let again = obey(&f.book, confirmation, &[SECOND_PERSON]);
    assert_eq!(
        data(&again).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(data(&again).get("matches"), data(&confirmed).get("matches"));
    assert_eq!(head(&f.book), recorded_at);
}

/// The bank showed a cheque come and go after the books had taken it back, and
/// a payment whose entry was replaced. Equal words alone match neither: the
/// month closes with the cheque as the two movements it was, and with the
/// entry that took the other's place.
#[test]
fn a_returned_deposit_and_a_replaced_payment_reconcile_by_the_printed_commands() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Expenses","type":"Expense","unit":"USD"},{"code":"6100","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    f.post("sale", "2026-03-09", "debit", "150.00", "SALE-1");
    let vid = |said: &Json| text(data(said), "vid").to_string();
    let cheque = vid(&f.post("cheque", "2026-03-10", "debit", "60.00", "CHEQUE 118"));
    let taken_back = vid(&ok(
        &f.book,
        &[
            "reverse",
            &cheque,
            "--reason",
            "Other",
            "--description",
            "the bank returned the cheque",
        ],
    ));
    let rent = vid(&f.post("rent", "2026-03-10", "credit", "40.00", "RENT MARCH"));
    let corrected = f.file(
        "rent-again.json",
        r#"{"legs":[{"side":"credit","account":"1000","amount":"40.00 USD","memo":"RENT MARCH"},{"side":"debit","account":"6100","amount":"40.00 USD"}]}"#,
    );
    ok(
        &f.book,
        &[
            "replace",
            &rent,
            "--reason",
            "WrongAccount",
            "--intent",
            &corrected,
            "--evidence",
            &f.evidence,
        ],
    );
    let imported = f.import(
        "march.csv",
        "csv",
        &march_statement(&[
            (15_000, "SALE-1"),
            (6_000, "CHEQUE 118"),
            (-6_000, "RETURNED CHEQUE"),
            (-4_000, "RENT MARCH"),
        ]),
    );
    let manifest = text(data(&imported), "manifest_oid");
    let matched = bank_match(&f.book, manifest);
    confirm_selection(&f.book, &confirmation_args(&matched, 0, "controller"));

    let line = |index: usize| &rows(data(&matched), "proposals")[index];
    let only_leg = |index: usize| {
        let offered = line(index).get("suggestions").expect("an open line");
        let [leg] = rows(offered, "same_amount") else {
            panic!("one way to match: {}", offered.render());
        };
        leg
    };
    let entry = |leg: &Json| text(leg.get("entry_ref").unwrap(), "vid").to_string();
    // The words agree, and nothing offers the match that would be refused.
    assert_eq!(line(1).get("confirmation_command"), Some(&Json::Null));
    assert_eq!(entry(only_leg(1)), cheque);
    assert_eq!(text(only_leg(1), "reversed_by"), taken_back);
    let why_not = only_leg(1).get("why_not_exact").unwrap().render();
    assert!(why_not.contains("the entry was reversed"), "{why_not}");
    assert_eq!(entry(only_leg(2)), taken_back);
    assert_eq!(only_leg(2).get("reversed_by"), Some(&Json::Null));
    let now = entry(only_leg(3));
    assert_ne!(now, rent, "the entry that took its place explains the line");
    assert_eq!(only_leg(3).get("reversed_by"), Some(&Json::Null));

    let before = head(&f.book);
    for index in [1, 3] {
        let exact = confirmation_args(&matched, index, "controller");
        let exact: Vec<_> = exact.iter().map(String::as_str).collect();
        let (status, refused) = run_privileged(&f.book, &exact);
        assert_eq!(status, 3, "{}", refused.render());
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-168");
    }
    assert_eq!(head(&f.book), before);

    for index in [1, 2, 3] {
        let command = text(only_leg(index), "proposal_command");
        let recorded = obey(&f.book, command, &[WHY]);
        let [leg] = rows(proposal(&recorded), "legs") else {
            panic!("one leg: {}", recorded.render());
        };
        assert_eq!(leg.get("reversed_by"), only_leg(index).get("reversed_by"));
        let confirmation = text(proposal(&recorded), "confirmation_command");
        let confirmed = obey(&f.book, confirmation, &[SECOND_PERSON]);
        assert_eq!(selected_matches(&confirmed).len(), 1);
    }
    let args = reconciliation_args(manifest, head(&f.book));
    let closed = reconcile_selection(&f.book, &args);
    let record = data(&closed).get("reconciliation").unwrap();
    assert_eq!(text(record, "scope"), "exact_statement_close");
    assert_eq!(text(record, "cash_balance"), "110.00 USD");
    assert_eq!(rows(record, "matches").len(), 4);
    assert_eq!(integer(record, "selected_matches"), 3);
    // Only the replaced entry and what reversed it are left, and say so.
    let after = bank_match(&f.book, manifest);
    let mut left: Vec<_> = rows(data(&after), "outstanding").iter().collect();
    left.sort_by_key(|leg| entry(leg) != rent);
    let [original, reversal] = left[..] else {
        panic!("two legs: {}", after.render());
    };
    assert_eq!(entry(original), rent);
    assert_eq!(text(original, "reversed_by"), entry(reversal));
    assert_eq!(reversal.get("reversed_by"), Some(&Json::Null));
}

/// A book that keeps its cash by fund books one card payout as two cash legs of
/// one entry. The bank shows one line, and both legs together explain it.
#[test]
fn one_payout_for_two_funds_is_matched_to_both_cash_legs_of_its_entry() {
    let f = Fixture::new();
    for (code, name) in [("GEN", "General"), ("ROOF", "Roof appeal")] {
        ok(&f.book, &["dimension", "add", "fund", code, "--name", name]);
    }
    let gifts = f.file(
        "gifts.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"gifts","legs":[{"side":"debit","account":"1000","amount":"60.00 USD","memo":"Card gifts","dimensions":{"fund":"GEN"}},{"side":"debit","account":"1000","amount":"40.00 USD","memo":"Card gifts","dimensions":{"fund":"ROOF"}},{"side":"credit","account":"4000","amount":"60.00 USD","dimensions":{"fund":"GEN"}},{"side":"credit","account":"4000","amount":"40.00 USD","dimensions":{"fund":"ROOF"}}]}"#,
    );
    let posted = ok(
        &f.book,
        &["post", "--intent", &gifts, "--evidence", &f.evidence],
    );
    let entry = text(data(&posted), "vid");
    let statement = march_statement(&[(10_000, "PAYOUT 7731")]);
    let imported = f.import("march.csv", "csv", &statement);
    let manifest = text(data(&imported), "manifest_oid");
    let matched = bank_match(&f.book, manifest);
    let payout = offered(&matched, 0);
    assert_eq!(text(payout, "combination_search"), "unique");
    let command = only_command(payout, "combinations");
    for leg in 0..2 {
        assert!(command.contains(&format!("{entry}:{leg}")), "{command}");
    }
    let confirmed = propose_and_confirm(&f, command);
    let [payout] = selected_matches(&confirmed) else {
        panic!("one line: {}", confirmed.render());
    };
    let mut funds = parts(payout);
    funds.sort_unstable();
    assert_eq!(
        funds,
        [("40.00 USD", "40.00 USD"), ("60.00 USD", "60.00 USD")]
    );
    let args = reconciliation_args(manifest, head(&f.book));
    let closed = reconcile_selection(&f.book, &args);
    let record = data(&closed).get("reconciliation").unwrap();
    assert_eq!(text(record, "scope"), "exact_statement_close");
    assert_eq!(text(record, "cash_balance"), "100.00 USD");
    assert_eq!(integer(record, "selected_matches"), 1);
}

/// Selling an asset, taking money in advance and collecting a foreign invoice
/// all post cash, and none of these commands has a place for the bank's words.
/// Each line still has one leg of its amount, and a person's selection closes it.
#[test]
fn cash_from_commands_that_take_no_bank_reference_is_matched_by_selection() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables in euro","type":"Asset","unit":"EUR"},{"code":"1510","name":"Vehicles","type":"Asset","unit":"USD"},{"code":"1590","name":"Accumulated depreciation","type":"Asset","unit":"USD","normal_balance":"credit"},{"code":"2400","name":"Customer deposits","type":"Liability","unit":"USD"},{"code":"3000","name":"Owner","type":"Equity","unit":"USD"},{"code":"3900","name":"FX conversion","type":"Equity","unit":"any-currency"},{"code":"4000","name":"Export sales","type":"Revenue","unit":"EUR"},{"code":"4900","name":"Gains and losses","type":"Revenue","unit":"USD"},{"code":"6700","name":"Depreciation","type":"Expense","unit":"USD"}]}"#,
    );
    let vid = |posted: &Json| text(data(posted), "vid").to_string();
    let post = |name: &str, intent: &str| {
        let intent = f.file(name, intent);
        vid(&ok(
            &f.book,
            &["post", "--intent", &intent, "--evidence", &f.evidence],
        ))
    };
    let evidence = format!("D:{}", f.evidence);

    let van = post(
        "van.json",
        r#"{"effective_date":"2026-03-02","idempotency_key":"van","legs":[{"side":"debit","account":"1510","amount":"1200.00 USD"},{"side":"credit","account":"3000","amount":"1200.00 USD"}]}"#,
    );
    let schedule = "schedule asset create VAN --kind depreciation --leg 0 --first-period FY2026-P03 --periods 10 --expense 6700 --accumulated 1590 --rounding-law HalfEven --date 2026-03-02 --key van-schedule";
    let mut schedule: Vec<&str> = schedule.split(' ').collect();
    schedule.extend(["--acquisition", &van, "--salvage", "0.00 USD"]);
    ok(&f.book, &schedule);
    let sale = "asset dispose --schedule VAN --date 2026-03-10 --final-period none --proceeds-account 1000 --gain-loss 4900 --key van-sale";
    let mut sale: Vec<&str> = sale.split(' ').collect();
    sale.extend(["--proceeds", "1100.00 USD", "--evidence", &evidence]);
    let sold = vid(&ok(&f.book, &sale));

    let mut advance: Vec<&str> = "defer --date 2026-03-10 --debit 1000 --credit 2400"
        .split(' ')
        .collect();
    advance.extend(["--amount", "300.00 USD", "--evidence", &evidence]);
    let advance = vid(&ok(&f.book, &advance));

    let customer = f.file(
        "customer.json",
        r#"{"code":"CUST","kind":"Customer","name":"Foreign customer"}"#,
    );
    ok(&f.book, &["party", "add", &customer]);
    let rate = |purpose: &str, day: &str, num: &str| {
        let quote = f.file(
            &format!("{purpose}.json"),
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{num}","rate_den":"10","rounding":"HalfEven","as_of":"{day}","retrieved_at_ns":1772712000000000000,"purpose":"{purpose}","source":"uploaded fixture"}}"#
            ),
        );
        let added = ok(&f.book, &["fx", "rate", "add", "--from-json", &quote]);
        format!("D:{}", text(data(&added), "oid"))
    };
    let spot = rate("spot_close", "2026-03-05", "11");
    let invoice = post(
        "invoice.json",
        &format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"invoice","legs":[{{"side":"debit","account":"1200","party":"CUST","amount":"100.00 EUR"}},{{"side":"credit","account":"4000","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["{spot}"]}}}}"#
        ),
    );
    let settled = rate("settlement", "2026-03-10", "12");
    let applies = format!("{invoice}:0=100.00 EUR");
    let mut receipt: Vec<&str> = "receipt --party CUST --number R-1 --date 2026-03-10 --cash 1000 --receivable 1200 --conversion 3900 --realized-fx 4900"
        .split(' ')
        .collect();
    receipt.extend(["--amount", "120.00 USD", "--applies", &applies]);
    receipt.extend(["--fx-rate", &settled, "--evidence", &evidence]);
    let collected = vid(&ok(&f.book, &receipt));

    let imported = f.import(
        "march.csv",
        "csv",
        &march_statement(&[
            (110_000, "WIRE IN VAN SALE"),
            (30_000, "ACH 4471 RETAINER"),
            (12_000, "INTL WIRE 9913"),
        ]),
    );
    let manifest = text(data(&imported), "manifest_oid");
    let matched = bank_match(&f.book, manifest);
    assert_eq!(integer(data(&matched), "proposed_count"), 0);
    for (index, entry, amount) in [
        (0, &sold, "1100.00 USD"),
        (1, &advance, "300.00 USD"),
        (2, &collected, "120.00 USD"),
    ] {
        let command = only_command(offered(&matched, index), "same_amount");
        assert!(command.contains(entry.as_str()), "{command}");
        let confirmed = propose_and_confirm(&f, command);
        let [line] = selected_matches(&confirmed) else {
            panic!("one line: {}", confirmed.render());
        };
        assert_eq!(parts(line), [(amount, amount)]);
    }
    let args = reconciliation_args(manifest, head(&f.book));
    let closed = reconcile_selection(&f.book, &args);
    let record = data(&closed).get("reconciliation").unwrap();
    assert_eq!(text(record, "scope"), "exact_statement_close");
    assert_eq!(text(record, "cash_balance"), "1520.00 USD");
    assert_eq!(integer(record, "selected_matches"), 3);
}

/// Cheques clear when their payees bank them. The report finds the cash behind
/// a late line and prints the way: the wider window where the words agree, and
/// a person's selection where they do not.
#[test]
fn a_cheque_that_cleared_weeks_later_is_named_with_the_command_that_matches_it() {
    let f = Fixture::new();
    let vid = |said: &Json| text(data(said), "vid").to_string();
    let rent = vid(&f.post("rent", "2026-03-01", "credit", "40.00", "CHEQUE 118"));
    let repair = vid(&f.post("repair", "2026-03-02", "credit", "25.00", "Roof repair"));
    // Same amount as the rent, inside the window, for another payee.
    f.post("fuel", "2026-03-10", "credit", "40.00", "FUEL");
    f.post("sale", "2026-03-10", "debit", "150.00", "SALE-1");
    let statement = march_statement(&[
        (15_000, "SALE-1"),
        (-4_000, "CHEQUE 118"),
        (-2_500, "CHQ 0000119"),
        (-1_000, "UNKNOWN"),
    ]);
    let imported = f.import("march.csv", "csv", &statement);
    let manifest = text(data(&imported), "manifest_oid");
    let matched = bank_match(&f.book, manifest);
    let named = |leg: &Json| text(leg.get("entry_ref").unwrap(), "vid").to_string();
    let why_not = |leg: &Json| leg.get("why_not_exact").unwrap().render();

    let late = offered(&matched, 1);
    let [cheque, fuel] = rows(late, "same_amount") else {
        panic!("the cheque and the fuel: {}", late.render());
    };
    assert_eq!(named(cheque), rent);
    assert_eq!(integer(cheque, "date_delta_days"), 9);
    let why = why_not(cheque);
    assert!(
        why.contains("9 days away and the date window is 3"),
        "{why}"
    );
    assert!(!why.contains("reference differs"), "{why}");
    assert_eq!(cheque.get("proposal_command"), Some(&Json::Null));
    assert!(why_not(fuel).contains("reference differs"));
    assert_eq!(fuel.get("match_command"), Some(&Json::Null));

    // The bank gave the roofer's cheque its own words, so no window helps.
    let [roof] = rows(offered(&matched, 2), "same_amount") else {
        panic!("one leg: {}", matched.render());
    };
    assert_eq!(named(roof), repair);
    assert_eq!(roof.get("match_command"), Some(&Json::Null));
    let why = why_not(roof);
    assert!(why.contains("8 days away"), "{why}");
    assert!(why.contains("reference differs"), "{why}");
    assert_eq!(integer(offered(&matched, 3), "same_amount_count"), 0);

    let confirmed = propose_and_confirm(&f, text(roof, "proposal_command"));
    assert_eq!(selected_matches(&confirmed).len(), 1);
    // The printed command carries its own grant.
    let wider = obey(&f.book, text(cheque, "match_command"), &[]);
    let exact = &rows(data(&wider), "proposals")[1];
    assert_eq!(text(exact, "status"), "proposed", "{}", exact.render());
    assert_eq!(named(exact), rent);
    let confirmed = obey(
        &f.book,
        &format!("{} --as controller", text(exact, "confirmation_command")),
        &[],
    );
    assert_eq!(text(&confirmed, "event"), "bank_match_confirmed");

    // Matched cash is offered to no other line, whatever its date.
    let after = bank_match(&f.book, manifest);
    for (index, status) in ["proposed", "confirmed", "confirmed", "unmatched"]
        .into_iter()
        .enumerate()
    {
        let line = &rows(data(&after), "proposals")[index];
        assert_eq!(text(line, "status"), status, "{}", line.render());
    }
}

/// An agent may not write to trunk or reopen the statement. It reads what might
/// fit, records its choice in its own draft, and a person confirms it there.
#[test]
fn an_agents_selected_match_is_recorded_in_a_draft_and_never_on_trunk() {
    let f = Fixture::new();
    close_run::register_bank(&f, "OPERATING", "1000");
    for (key, amount, words) in [
        ("chairs", "61.20", "Office chairs inv 88"),
        ("hosting", "19.99", "Hosting, March"),
    ] {
        f.post(key, "2026-03-09", "credit", amount, words);
    }
    let statement = march_statement(&[
        (-6_120, "ACH DEBIT ACME CHAIRS 0088"),
        (-1_999, "SUBSCRIPTION 4471"),
    ]);
    let imported = f.import("march.csv", "csv", &statement);
    let manifest = text(data(&imported), "manifest_oid");
    let token = f.dir.join("reconciler.token");
    let token = token.to_str().unwrap();
    let mut issue = vec![
        "capability",
        "issue",
        "--holder",
        "reconciler",
        "--profile",
        "agent",
        "--grant",
        "issue_capability",
        "--out",
        token,
    ];
    for op in ["read", "post", "reconcile"] {
        issue.extend(["--op", op, "--grant", op]);
    }
    ok(&f.book, &issue);
    let agent = |words: &[&str]| {
        let mut args = vec!["--token", token];
        args.extend(words);
        run(&f.book, &args)
    };
    let done = |words: &[&str]| {
        let (status, output) = agent(words);
        assert_eq!(status, 0, "{words:?}: {}", output.render());
        output
    };
    for draft in ["march", "second-thoughts"] {
        done(&["draft", "new", draft]);
    }
    let money = ok(&f.book, &["tb", "--period", "FY2026-P03"]);

    // The preview reads the agent's own copy of the statement. The book holds
    // the same interpretation, so each line comes with a command that works.
    let select = ["--bank-format", "csv", "--instrument", "OPERATING"];
    let preview = |draft: &str| {
        let mut args = select.to_vec();
        args.extend(["--draft", draft, "--token", token]);
        bank_draft::preview(&f, &args, &statement, 0)
    };
    let review = preview("march");
    assert_eq!(text(data(&review), "manifest_oid"), manifest);
    let chairs = only_command(offered(&review, 0), "same_amount");
    assert!(chairs.contains("--draft march"), "{chairs}");
    assert!(!chairs.contains("--grant"), "{chairs}");
    let elsewhere = preview("second-thoughts");
    let hosting = only_command(offered(&elsewhere, 1), "same_amount");
    let propose = |command: &str| {
        let words = typed(command, &[WHY]);
        done(&words.iter().map(String::as_str).collect::<Vec<_>>())
    };

    // The same selection without the draft would write to trunk.
    let words = typed(chairs, &[WHY]);
    let on_trunk: Vec<_> = words
        .iter()
        .map(String::as_str)
        .filter(|word| !["--draft", "march"].contains(word))
        .collect();
    let before = head(&f.book);
    let (status, refused) = agent(&on_trunk);
    assert_eq!(status, 7, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-013");
    assert_eq!(head(&f.book) - before, access_events_since(&f.book, before));

    let recorded = propose(chairs);
    let chairs = proposal(&recorded);
    let vid_of = |name| format!("{:032x}", fa_model::principal_vid(name).0);
    assert_eq!(text(chairs, "draft"), "march");
    assert_eq!(chairs.get("document_oid"), Some(&Json::Null));
    assert_eq!(text(chairs, "proposer"), vid_of("reconciler"));
    let again = propose(only_command(offered(&review, 0), "same_amount"));
    assert_eq!(
        data(&again).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(proposal(&again), chairs);

    // Nothing is matched, and the draft shows what waits.
    let matched = bank_match(&f.book, manifest);
    assert_eq!(integer(data(&matched), "confirmed_count"), 0);
    assert_eq!(
        rows(data(&matched), "open_proposals"),
        std::slice::from_ref(chairs)
    );
    let shown = ok(&f.book, &["draft", "show", "march"]);
    let [waiting] = rows(data(&shown), "bank_proposals") else {
        panic!("one proposal: {}", shown.render());
    };
    for key in ["proposal", "proposal_digest", "reason", "legs"] {
        assert_eq!(waiting.get(key), chairs.get(key), "{key}");
    }
    assert_eq!(
        rows(waiting, "lines")[0].get("line_ordinal"),
        Some(&Json::Null),
        "a draft review does not open the statement"
    );
    assert_eq!(
        data(&shown).get("source_digest"),
        Some(&Json::Null),
        "there is nothing to promote"
    );
    let before = head(&f.book);
    let promote = [
        "draft",
        "promote",
        "march",
        "--as",
        "controller",
        "--grant",
        "approve",
        "--yes",
    ];
    let (status, refused) = run(&f.book, &promote);
    assert_ne!(status, 0, "{}", refused.render());
    assert!(text(data(&refused), "message").contains("proposes bank matches"));
    let confirm = ["bank", "confirm", "--proposal", text(chairs, "proposal")];
    let (status, refused) = agent(&confirm);
    assert_eq!(status, 7, "{}", refused.render());
    assert_eq!(head(&f.book) - before, access_events_since(&f.book, before));

    // A person confirms the draft's proposal like any other.
    let confirmation = text(chairs, "confirmation_command");
    let confirmed = obey(&f.book, confirmation, &[SECOND_PERSON]);
    let [chairs_match] = selected_matches(&confirmed) else {
        panic!("one line: {}", confirmed.render());
    };
    assert_eq!(text(chairs_match, "proposer"), vid_of("reconciler"));
    assert_eq!(text(chairs_match, "confirmed_by"), vid_of("controller"));

    // The active match does not stop the agent from proposing the next line,
    // and a discarded draft takes its proposal with it.
    let recorded = propose(hosting);
    let hosting = proposal(&recorded);
    done(&["draft", "discard", "second-thoughts"]);
    let before = head(&f.book);
    let withdrawn = text(hosting, "confirmation_command");
    let (status, refused) = run_typed(&f.book, withdrawn, &[SECOND_PERSON]);
    assert_eq!(status, 3, "{}", refused.render());
    assert!(text(data(&refused), "message").contains("`second-thoughts` was discarded"));
    assert_eq!(head(&f.book), before);
    let matched = bank_match(&f.book, manifest);
    assert!(rows(data(&matched), "open_proposals").is_empty());
    let shown = ok(&f.book, &["draft", "show", "second-thoughts"]);
    let [left] = rows(data(&shown), "bank_proposals") else {
        panic!("what was proposed stays on record: {}", shown.render());
    };
    assert_eq!(left.get("confirmation_command"), Some(&Json::Null));

    // Discarding the other draft does not undo what a person confirmed.
    done(&["draft", "discard", "march"]);
    let matched = bank_match(&f.book, manifest);
    assert_eq!(integer(data(&matched), "confirmed_count"), 1);
    assert_eq!(
        data(&ok(&f.book, &["tb", "--period", "FY2026-P03"])).get("rows"),
        data(&money).get("rows"),
        "no proposal and no match posts anything"
    );
}

/// The setting is the book's own record: absent at first, given with a reason,
/// taken back when a second person arrives. Each match says which rule it was
/// confirmed under, and the statement close counts them apart.
#[test]
fn a_one_person_book_confirms_its_own_selection_only_under_the_book_setting_and_it_is_counted() {
    let f = Fixture::new();
    f.post("till", "2026-03-10", "debit", "20.00", "Till 10 March");
    f.post("rent", "2026-03-10", "debit", "75.00", "Sublet, March");
    let imported = f.import(
        "march.csv",
        "csv",
        &march_statement(&[(2_000, "CASH PAID IN 22"), (7_500, "BANK GIRO CREDIT 9")]),
    );
    let manifest = text(data(&imported), "manifest_oid");
    let matched = bank_match(&f.book, manifest);
    let commands = [0, 1].map(|index| {
        let command = only_command(offered(&matched, index), "same_amount");
        let recorded = obey(&f.book, command, &[WHY]);
        text(proposal(&recorded), "confirmation_command").to_string()
    });
    let itself = [("<confirmer>", "operator")];
    let setting = |args: &[&str]| {
        let mut words = vec!["bank", "self-confirmation"];
        words.extend(args);
        ok(&f.book, &words)
    };
    let refused_alone = |command: &str| {
        let before = head(&f.book);
        let (status, refused) = run_typed(&f.book, command, &itself);
        assert_eq!(status, 7, "{}", refused.render());
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-008");
        assert_eq!(head(&f.book), before);
    };

    let none = setting(&[]);
    assert_eq!(text(&none, "event"), "bank_self_confirmations");
    assert_eq!(data(&none).get("allowed"), Some(&Json::Bool(false)));
    assert!(rows(data(&none), "settings").is_empty());
    refused_alone(&commands[0]);

    let alone = ["--allow", "true", "--reason", "one person keeps this book"];
    let allowed = setting(&alone);
    assert_eq!(text(&allowed, "event"), "bank_self_confirmation_recorded");
    let control = data(&allowed).get("setting").unwrap();
    assert!(control.get("reason").unwrap().render().contains(alone[3]));
    let allowed_at = head(&f.book);
    let repeated = setting(&alone);
    assert_eq!(
        data(&repeated).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), allowed_at);

    let confirmed = obey(&f.book, &commands[0], &itself);
    let [till] = selected_matches(&confirmed) else {
        panic!("one line: {}", confirmed.render());
    };
    assert_eq!(till.get("proposer"), till.get("confirmed_by"));
    assert_eq!(
        selection(till).get("self_confirmed_under"),
        control.get("control_entry")
    );

    setting(&["--allow", "false", "--reason", "a bookkeeper joined"]);
    refused_alone(&commands[1]);
    let confirmed = obey(&f.book, &commands[1], &[SECOND_PERSON]);
    let [rent] = selected_matches(&confirmed) else {
        panic!("one line: {}", confirmed.render());
    };
    assert_eq!(
        selection(rent).get("self_confirmed_under"),
        Some(&Json::Null)
    );
    let settings = setting(&[]);
    assert_eq!(data(&settings).get("allowed"), Some(&Json::Bool(false)));
    assert_eq!(rows(data(&settings), "settings").len(), 2);
    let then = setting(&["--as-known-at", &allowed_at.to_string()]);
    assert_eq!(data(&then).get("allowed"), Some(&Json::Bool(true)));
    assert_eq!(rows(data(&then), "settings"), std::slice::from_ref(control));

    let closed = reconcile_selection(&f.book, &reconciliation_args(manifest, head(&f.book)));
    let record = data(&closed).get("reconciliation").unwrap();
    let status = ok(&f.book, &["bank", "reconciliation", "--import", manifest]);
    let verified = reconciliation_state(&status).get("reconciliation").unwrap();
    for claim in [record, verified] {
        assert_eq!(rows(claim, "matches").len(), 2);
        assert_eq!(integer(claim, "selected_matches"), 2);
        assert_eq!(
            integer(claim, "self_confirmed_matches"),
            1,
            "taking the setting back does not rewrite what rested on it"
        );
    }
}

/// One customer cheque that the bank credited in two parts, here named last
/// part first. Releasing one part frees that part of the leg and nothing else,
/// and both the match and its release stay in the history.
#[test]
fn undoing_a_match_keeps_its_history_and_frees_its_legs() {
    let f = Fixture::new();
    let cheque = f.post("cheque", "2026-03-10", "debit", "100.00", "Cheque Oak Ltd");
    let imported = f.import(
        "march.csv",
        "csv",
        &march_statement(&[(6_000, "CHQ PART 1 OF 2"), (4_000, "CHQ PART 2 OF 2")]),
    );
    let manifest = text(data(&imported), "manifest_oid");
    let matched = bank_match(&f.book, manifest);
    for index in [0, 1] {
        assert_eq!(integer(offered(&matched, index), "same_amount_count"), 0);
    }
    let leg = format!("{}:0", text(data(&cheque), "vid"));
    let recorded = ok_privileged(
        &f.book,
        &[
            "bank", "propose", "--import", manifest, "--line", "2", "--line", "1", "--entry", &leg,
            "--reason", WHY.1,
        ],
    );
    let old_command = text(proposal(&recorded), "confirmation_command");
    let confirmed = obey(&f.book, old_command, &[SECOND_PERSON]);
    let [first, second] = selected_matches(&confirmed) else {
        panic!("two lines: {}", confirmed.render());
    };
    assert_eq!(parts(first), [("100.00 USD", "60.00 USD")]);
    assert_eq!(parts(second), [("100.00 USD", "40.00 USD")]);
    let confirmed_at = head(&f.book);

    let mut release = unmatch_args(&Json::Obj(vec![("data".into(), first.clone())]));
    release.push("--yes".into());
    let released = ok(
        &f.book,
        &release.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let released = data(&released);
    let released_at = head(&f.book);
    let history = |extra: &[&str]| {
        let mut words = vec!["bank", "history", "--import", manifest];
        words.extend(extra);
        ok(&f.book, &words)
    };
    let kept = history(&[]);
    let kept = data(&kept);
    assert_eq!(integer(kept, "confirmation_count"), 2);
    assert_eq!(integer(kept, "active_count"), 1);
    assert_eq!(
        rows(kept, "active")[0].get("match_vid"),
        second.get("match_vid")
    );
    let original = rows(kept, "confirmations")
        .iter()
        .find(|row| row.get("match_vid") == first.get("match_vid"))
        .expect("the released match is still there");
    assert_eq!(original.get("selection"), first.get("selection"));
    let [undone] = rows(kept, "unmatches") else {
        panic!("one release: {}", kept.render());
    };
    assert!(
        undone
            .get("reason")
            .unwrap()
            .render()
            .contains(RELEASE_REASON)
    );
    let earlier = history(&["--as-known-at", &confirmed_at.to_string()]);
    assert_eq!(integer(data(&earlier), "active_count"), 2);

    // An old command only returns what it did then.
    let again = obey(&f.book, old_command, &[SECOND_PERSON]);
    assert_eq!(
        data(&again).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), released_at);

    // The part that is free again, and only that, explains the open line.
    let matched = bank_match(&f.book, manifest);
    let open = offered(&matched, 0);
    let [free] = rows(open, "same_amount") else {
        panic!("one leg: {}", open.render());
    };
    assert_eq!(text(free, "leg_amount"), "100.00 USD");
    assert_eq!(text(free, "amount"), "60.00 USD");
    let command = only_command(open, "same_amount");
    assert!(command.contains("=60.00 USD\""), "{command}");
    let anew = propose_and_confirm(&f, command);
    let [anew] = selected_matches(&anew) else {
        panic!("one line: {}", anew.render());
    };
    assert_eq!(parts(anew), [("100.00 USD", "60.00 USD")]);
    assert_ne!(anew.get("match_vid"), first.get("match_vid"));
    assert_eq!(integer(anew, "line_generation"), 1);
    let citation = anew.get("previous_line_unmatch").unwrap();
    assert_eq!(citation.get("vid"), released.get("unmatch_vid"));
    let leg = &rows(selection(anew), "legs")[0];
    assert_eq!(integer(leg, "leg_generation"), 2);
    assert_eq!(leg.get("previous_leg_unmatch"), Some(citation));
}

/// A recipient with only the bundle, its receipt and the book's key reads the
/// close: it names how many matches a person selected and how many of those
/// one person confirmed alone.
#[test]
fn a_reconciliation_with_selected_and_self_confirmed_matches_verifies_offline() {
    let f = Fixture::new();
    f.post("till", "2026-03-10", "debit", "20.00", "Till 10 March");
    f.post("rent", "2026-03-10", "debit", "75.00", "Sublet, March");
    let unpaid = f.post("unpaid", "2026-03-30", "credit", "5.00", "Cheque 118");
    let imported = f.import(
        "march.csv",
        "csv",
        &march_statement(&[(2_000, "CASH PAID IN 22"), (7_500, "BANK GIRO CREDIT 9")]),
    );
    let manifest = text(data(&imported), "manifest_oid");
    let matched = bank_match(&f.book, manifest);
    propose_and_confirm(&f, only_command(offered(&matched, 0), "same_amount"));
    let alone = [
        "bank",
        "self-confirmation",
        "--allow",
        "true",
        "--reason",
        "the controller is away",
    ];
    ok(&f.book, &alone);
    let command = only_command(offered(&matched, 1), "same_amount");
    let recorded = obey(&f.book, command, &[WHY]);
    let confirmation = text(proposal(&recorded), "confirmation_command");
    obey(&f.book, confirmation, &[("<confirmer>", "operator")]);
    let mut close = reconciliation_args(manifest, head(&f.book));
    close.extend([
        "--outstanding".into(),
        format!(
            "{}:0:{}",
            text(data(&unpaid), "vid"),
            text(data(&unpaid), "entry_digest")
        ),
    ]);
    let closed = reconcile_selection(&f.book, &close);
    let record = data(&closed).get("reconciliation").unwrap();
    assert_eq!(integer(record, "selected_matches"), 2);
    assert_eq!(integer(record, "self_confirmed_matches"), 1);
    assert_eq!(text(record, "outstanding_total"), "-5.00 USD");

    let checkpoint = ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    let key = text(data(&checkpoint), "public_key");
    let [bundle, receipt] = ["march.fab", "march.receipt"].map(|name| {
        let path = f.dir.join(name);
        path.display().to_string()
    });
    ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--out",
            &bundle,
            "--receipt-out",
            &receipt,
        ],
    );
    let recipient = |bundle: &str| {
        let read = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
            .args(["bundle", bundle, "--key", key, "--receipt", &receipt])
            .arg("--json")
            .output()
            .unwrap();
        let verdict = json::parse(std::str::from_utf8(&read.stdout).unwrap()).unwrap();
        (read.status.code(), verdict)
    };
    let (status, verified) = recipient(&bundle);
    assert_eq!(status, Some(0), "{}", verified.render());
    assert_eq!(text(&verified, "verdict"), "verified");
    let mut damaged = std::fs::read(&bundle).unwrap();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    let copy = f.dir.join("damaged.fab");
    std::fs::write(&copy, &damaged).unwrap();
    assert_eq!(recipient(copy.to_str().unwrap()).0, Some(8));

    // The claim itself, as the independent reader decodes it from the record.
    let exported = ok(&f.book, &["proof", "prefix", "--with-record"]);
    let unhex = |field: &str| -> Vec<u8> {
        text(data(&exported), field)
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    };
    let anchor = fa_verify::Checkpoint::decode(&unhex("checkpoint_bytes")).unwrap();
    let prefix = fa_verify::proof::production::derivation::verify_prefix_with_records(
        &unhex("bytes"),
        &anchor,
    )
    .unwrap();
    let closes: Vec<_> = prefix
        .envelopes
        .iter()
        .filter(|leaf| leaf.kind == fa_verify::envelope::KIND_ATTESTATION)
        .map(|leaf| leaf.class)
        .collect();
    assert_eq!(
        closes,
        [u16::from(
            fa_journal::attestation::claim::RECONCILED_SELECTED
        )],
        "one statement close, of the kind that counts selected matches"
    );
}

#[path = "bank/csv_layout.rs"]
mod csv_layout;
