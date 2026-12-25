//! A consulting firm keeps its books for a year with `fa` alone (fa-r8zg.50).
//!
//! Every feature here has tests of its own. This is where they meet: one book,
//! the commands a bookkeeper would type, and a year of ordinary papers. What
//! the book must show is worked out here from the papers, in cents; nothing
//! expected is read from the product. When a step fails the product changes,
//! never the papers. Where output prints a next step, the year takes it.

// Cents are written behind the thousands: `6_495_00` is 6,495.00.
#![allow(clippy::inconsistent_digit_grouping)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use fa_cli::json::{self, Json};
use fa_cli::verbs::registry;

use super::{FA_BIN, FA_VERIFY_BIN, short_tmp, write_file};

const MONTH_END: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// The accounts this firm adds to the shipped chart.
const OWN_ACCOUNTS: [&str; 13] = [
    r#"{"code":"1015","name":"Euro account","type":"Asset","unit":"EUR","parent":"1000","roles":["cash"]}"#,
    r#"{"code":"1205","name":"Accounts receivable, euro","type":"Asset","unit":"EUR","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1206","name":"Euro receivable valuation","type":"Asset","unit":"USD","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1210","name":"Unbilled work","type":"Asset","unit":"USD","parent":"1","roles":["other_current_asset"]}"#,
    r#"{"code":"1410","name":"Prepaid expenses used","type":"Asset","unit":"USD","parent":"1","normal_balance":"credit","roles":["other_current_asset"]}"#,
    r#"{"code":"3900","name":"Currency conversion","type":"Equity","unit":"any-currency","parent":"3"}"#,
    r#"{"code":"4110","name":"Service revenue, euro","type":"Revenue","unit":"EUR","parent":"4"}"#,
    r#"{"code":"4700","name":"Unrealized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4710","name":"Realized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4910","name":"Gain or loss on equipment sold","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"6850","name":"Bad debts","type":"Expense","unit":"USD","parent":"6"}"#,
    r#"{"code":"9010","name":"Hours worked for clients","type":"Statistical","unit":"HOUR"}"#,
    r#"{"code":"9020","name":"Hours available","type":"Statistical","unit":"HOUR"}"#,
];

const PARTIES: [(&str, &str, &str); 9] = [
    ("ARDEN", "Customer", "Arden Dental Group"),
    ("BRISK", "Customer", "Brisk Couriers"),
    ("KOELN", "Customer", "Koelner Werkzeugbau"),
    ("LANDLORD", "Vendor", "Fifth Street Properties"),
    ("INSURER", "Vendor", "Harbor Mutual"),
    ("POWER", "Vendor", "City Power and Water"),
    ("LAPTOPS", "Vendor", "Office Machines Direct"),
    ("EMP-ROSS", "Employee", "Dana Ross"),
    ("EMP-IBE", "Employee", "Chidi Ibe"),
];

const TIMESHEET_RULE: &str = r#"rule timesheet v1 for event Sale {
  let fee = event.resource("fee", "USD")
  let hours = event.resource("hours", "HOUR")
  debit "1210" fee
  credit "4100" fee
  debit "9010" hours
  credit "9020" hours
}
"#;

const RETAINER: &str =
    r#"amount="6000.00 USD" tax_amount="495.00 USD" tax_account=2300 account=4100 item=retainer"#;

/// The features `registries/company_years.toml` gives this company, and what
/// every company-year includes. Each is noted where the book shows it.
const MUST_MEET: [&str; 17] = [
    "accruals_that_reverse",
    "agent_draft_and_human_approval",
    "asset_bought_depreciated_sold",
    "audit_procedures_and_offline_bundle",
    "closed_month_restatement",
    "comparative_annual_statements_issued",
    "duplicate_invoice_two_people",
    "foreign_receipts_and_revaluation",
    "hours_quantity_unit",
    "opening_and_monthly_closes_with_late_entry",
    "payroll_equal_salaries",
    "prepaid_expense_schedule",
    "prior_year_summaries",
    "returns_and_write_offs",
    "rules_that_post_from_events",
    "sales_tax",
    "year_end_close_and_reclose",
];

const PROCEDURES: [&str; 12] = [
    "jet.round_amounts",
    "jet.post_closing",
    "jet.self_approved",
    "jet.suspense_aging",
    "duplicates.same_same_same",
    "duplicates.same_same_different",
    "numbers.sequence_gaps",
    "benford.first_digit",
    "cutoff.period_boundary",
    "payroll.ghost",
    "completeness.unrecorded_liabilities",
    "reversal.patterns",
];

/// The words of a typed command. Single quotes keep a word with spaces
/// together, as in a shell; there is no other quoting.
pub(super) fn words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quoted = false;
    for c in command.chars() {
        match c {
            '\'' => {
                quoted = !quoted;
                word.get_or_insert_default();
            }
            c if c.is_whitespace() && !quoted => words.extend(word.take()),
            c => word.get_or_insert_default().push(c),
        }
    }
    assert!(!quoted, "an open quote in {command}");
    words.extend(word);
    words
}

fn usd(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let size = cents.unsigned_abs();
    format!("{sign}{}.{:02} USD", size / 100, size % 100)
}

/// The cents of a printed dollar amount.
fn cents(text: &str) -> i64 {
    let number = text.strip_suffix(" USD").expect("a dollar amount");
    let (whole, part) = number.split_once('.').expect("two decimals");
    assert_eq!(part.len(), 2, "{text}");
    format!("{whole}{part}").parse().expect("digits")
}

/// `total * part / parts`, rounded half to even: what `part` of `parts` equal
/// months have used of a policy.
fn share(total: i64, part: i64, parts: i64) -> i64 {
    let (floor, rest) = (total * part / parts, total * part % parts);
    match (2 * rest).cmp(&parts) {
        std::cmp::Ordering::Less => floor,
        std::cmp::Ordering::Greater => floor + 1,
        std::cmp::Ordering::Equal => floor + floor % 2,
    }
}

fn period(month: usize) -> String {
    format!("FY2025-P{month:02}")
}

fn day(month: usize, day: u32) -> String {
    format!("2025-{month:02}-{day:02}")
}

fn last_day(month: usize) -> String {
    day(month, MONTH_END[month - 1])
}

/// One dollar leg of an intent.
fn leg(side: &str, account: &str, cents: i64) -> String {
    let amount = usd(cents);
    format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount}"}}"#)
}

/// `key` in an event's data, or in an object itself.
pub(super) fn field<'a>(value: &'a Json, key: &str) -> &'a Json {
    value
        .get("data")
        .and_then(|data| data.get(key))
        .or_else(|| value.get(key))
        .unwrap_or(&Json::Null)
}

fn word(value: &Json, key: &str) -> String {
    field(value, key)
        .as_str()
        .unwrap_or_else(|| panic!("no text `{key}` in {}", value.render()))
        .to_string()
}

pub(super) fn list<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    field(value, key).as_arr().unwrap_or_default()
}

/// Income and expense accounts of the shipped chart and of this firm.
fn is_nominal(account: &str) -> bool {
    account.starts_with(['4', '5', '6', '7'])
}

struct Firm {
    dir: PathBuf,
    book: String,
    month: String,
    steps: usize,
    started: Instant,
    /// Debits less credits per account in dollar cents, from the papers.
    papers: BTreeMap<String, i64>,
    met: BTreeSet<&'static str>,
    /// What went wrong without stopping the year.
    wrong: Vec<String>,
}

impl Firm {
    fn new() -> Self {
        let dir = short_tmp("consulting");
        Self {
            book: dir.join("book").display().to_string(),
            dir,
            month: "setup".to_string(),
            steps: 0,
            started: Instant::now(),
            papers: BTreeMap::new(),
            met: BTreeSet::new(),
            wrong: Vec::new(),
        }
    }

    /// Run one command: its exit code and its robot lines, each of which must
    /// fit the published schema.
    fn run(&mut self, command: &str) -> (i32, Vec<Json>) {
        let began = Instant::now();
        let output = Command::new(FA_BIN)
            .args(["--book", &self.book])
            .args(words(command))
            .arg("--json")
            .current_dir(&self.dir)
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .env_remove("FA_KEYS")
            .stdin(Stdio::null())
            .output()
            .expect("run fa");
        self.steps += 1;
        let code = output.status.code().unwrap_or(-1);
        let schema = registry().expect("verbs.toml");
        let mut lines = Vec::new();
        for line in String::from_utf8(output.stdout).expect("UTF-8").lines() {
            if let Err(problem) = schema.check_line(line) {
                self.expect(false, format!("a line breaks its schema: {problem}"));
            }
            lines.push(json::parse(line).unwrap_or_else(|_| panic!("not JSON: {line}")));
        }
        let last = lines.last().unwrap_or(&Json::Null);
        eprintln!(
            "[consulting {:>4} {:<10}] exit={code} at={} {} {} {}ms total={}s :: fa {command}",
            self.steps,
            self.month,
            last.get("coordinate")
                .and_then(|at| at.get("known_at"))
                .map_or("-".to_string(), Json::render),
            last.get("event").and_then(Json::as_str).unwrap_or("-"),
            field(last, "refusal_id").as_str().unwrap_or("-"),
            began.elapsed().as_millis(),
            self.started.elapsed().as_secs(),
        );
        if code != 0 {
            eprintln!(
                "    {}\n    fix: {}\n    {}",
                field(last, "message").as_str().unwrap_or_default(),
                field(last, "fix").as_str().unwrap_or_default(),
                String::from_utf8_lossy(&output.stderr).trim(),
            );
        }
        (code, lines)
    }

    /// The last line of a command that must succeed.
    fn fa(&mut self, command: &str) -> Json {
        let (code, mut lines) = self.run(command);
        assert_eq!(
            code, 0,
            "step {} ({}) failed: fa {command}\nwrong before it: {:#?}",
            self.steps, self.month, self.wrong
        );
        lines
            .pop()
            .unwrap_or_else(|| panic!("no output: fa {command}"))
    }

    /// The lines of a command on which nothing later depends. A failure is
    /// noted and the year goes on, so one run reports every such failure.
    fn attempt(&mut self, command: &str) -> Option<Vec<Json>> {
        let (code, lines) = self.run(command);
        let said = lines.last().map(|line| field(line, "message").render());
        self.expect(
            code == 0 && said.is_some(),
            format!("exit {code} from fa {command}: {said:?}"),
        );
        (code == 0 && said.is_some()).then_some(lines)
    }

    /// The refusal of a command that must exit with `code` and write nothing.
    fn refused(&mut self, code: i32, id: &str, command: &str) -> Json {
        let before = self.head();
        let (exit, lines) = self.run(command);
        let last = lines.last().cloned().unwrap_or(Json::Null);
        assert_eq!(
            (exit, field(&last, "refusal_id").as_str()),
            (code, Some(id)),
            "step {} ({}): fa {command}",
            self.steps,
            self.month,
        );
        assert_eq!(self.head(), before, "a refused command writes nothing");
        field(&last, "refusal").clone()
    }

    fn head(&mut self) -> String {
        let info = self.fa("book info");
        field(field(&info, "coordinate"), "known_at").render()
    }

    /// The command a refusal gives as its fix, without the leading `fa`.
    fn advice(refusal: &Json) -> String {
        let command = word(field(refusal, "fix"), "command");
        command
            .strip_prefix("fa ")
            .unwrap_or_else(|| panic!("not a command: {command}"))
            .to_string()
    }

    fn expect(&mut self, holds: bool, what: impl Into<String>) {
        if !holds {
            let what = format!("{} (step {}): {}", self.month, self.steps, what.into());
            eprintln!("    WRONG {what}");
            self.wrong.push(what);
        }
    }

    fn file(&self, name: &str, text: &str) {
        write_file(&self.dir, name, text);
    }

    /// Add one paper to the book.
    fn doc(&mut self, name: &str, kind: &str, text: &str) -> String {
        self.file(name, text);
        let added = self.fa(&format!(
            "document add {name} --kind {kind} --grade HumanUpload"
        ));
        word(&added, "oid")
    }

    fn approve(&mut self, digest: &str, who: &str) -> String {
        let approved = self.fa(&format!(
            "approve --proposal {digest} --as {who} --sign-key {who}.signing-key"
        ));
        word(&approved, "approval_vid")
    }

    /// Commit a plan with the approvals its digest needs.
    fn commit(&mut self, command: &str, plan: &str, digest: &str, approvers: &[&str]) {
        let mut command = format!("{command} --plan {plan}");
        for who in approvers {
            let approval = self.approve(digest, who);
            command.push_str(&format!(" --approval {approval}"));
        }
        self.fa(&command);
    }

    fn moves(&mut self, legs: &[(&str, i64)]) {
        let sum: i64 = legs.iter().map(|(_, cents)| cents).sum();
        assert_eq!(sum, 0, "{legs:?}");
        for (account, cents) in legs {
            *self.papers.entry((*account).to_string()).or_default() += cents;
        }
    }

    fn balance(&self, account: &str) -> i64 {
        self.papers.get(account).copied().unwrap_or_default()
    }

    /// Income less expenses that the papers give so far this year.
    fn income(&self) -> i64 {
        let nominal = self
            .papers
            .iter()
            .filter(|(account, _)| is_nominal(account));
        -nominal.map(|(_, cents)| cents).sum::<i64>()
    }

    /// Every dollar balance of the book on `date` equals the papers.
    fn ties(&mut self, date: &str) {
        let printed = self.fa(&format!("tb --functional --as-of {date}"));
        let mut shown: BTreeMap<String, i64> = BTreeMap::new();
        for row in list(&printed, "rows") {
            *shown.entry(word(row, "account")).or_default() += cents(&word(row, "net"));
        }
        eprintln!(
            "    {date}: cash {}, income {}",
            usd(self.balance("1010")),
            usd(self.income())
        );
        let accounts: BTreeSet<&String> = shown.keys().chain(self.papers.keys()).collect();
        let differ: Vec<String> = accounts
            .into_iter()
            .map(|account| {
                let book = shown.get(account).copied().unwrap_or_default();
                (account, self.balance(account), book)
            })
            .filter(|(_, papers, book)| papers != book)
            .map(|(account, papers, book)| {
                format!("{account}: papers {}, book {}", usd(papers), usd(book))
            })
            .collect();
        self.expect(
            differ.is_empty(),
            format!("balances on {date}: {}", differ.join("; ")),
        );
    }

    /// Post `legs` on the evidence of one paper; `more` holds other fields of
    /// the intent, each with its comma.
    fn post(&mut self, name: &str, date: &str, legs: &[String], kind: &str, more: &str) -> Json {
        let legs = legs.join(",");
        let paper = self.doc(&format!("{name}.txt"), kind, &format!("{name}: {legs}\n"));
        self.file(
            &format!("{name}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{name}"{more},"legs":[{legs}]}}"#
            ),
        );
        self.fa(&format!("post --intent {name}.json --evidence {paper}"))
    }

    /// The command that enters a bill whose paper is now in the book.
    fn bill_command(&mut self, vendor: &str, number: &str, date: &str, line: &str) -> String {
        let paper = self.doc(
            &format!("bill-{number}-{date}.txt"),
            "Invoice",
            &format!("{vendor} bill {number} dated {date}: {line}\n"),
        );
        format!(
            "bill --party {vendor} --number {number} --date {date} --payable 2000 \
             --line '{line}' --evidence {paper}"
        )
    }

    fn bill(&mut self, vendor: &str, number: &str, date: &str, line: &str) -> String {
        let command = self.bill_command(vendor, number, date, line);
        word(&self.fa(&command), "vid")
    }

    fn pay(&mut self, vendor: &str, number: &str, date: &str, bill: &str, cents: i64) {
        let amount = usd(cents);
        let paper = self.doc(
            &format!("payment-{number}.txt"),
            "BankStatement",
            &format!("Payment {number} to {vendor} on {date}: {amount}\n"),
        );
        self.fa(&format!(
            "payment --party {vendor} --number {number} --date {date} --cash 1010 \
             --payable 2000 --amount '{amount}' --applies {bill} --evidence {paper}"
        ));
    }

    /// Enter an invoice; `more` holds its receivable and any other flags.
    fn invoice(
        &mut self,
        customer: &str,
        number: &str,
        date: &str,
        line: &str,
        more: &str,
    ) -> String {
        let paper = self.doc(
            &format!("invoice-{number}.txt"),
            "Invoice",
            &format!("Invoice {number} to {customer} dated {date}: {line}\n"),
        );
        let entered = self.fa(&format!(
            "invoice --party {customer} --number {number} --date {date} --line '{line}' \
             --evidence {paper} {more}"
        ));
        word(&entered, "vid")
    }

    /// Enter money received; `more` says what it pays and where that stood.
    fn collect(&mut self, customer: &str, number: &str, date: &str, cents: i64, more: &str) {
        let amount = usd(cents);
        let paper = self.doc(
            &format!("remittance-{number}.txt"),
            "BankStatement",
            &format!("{customer} paid {amount} on {date}\n"),
        );
        self.fa(&format!(
            "receipt --party {customer} --number {number} --date {date} --cash 1010 \
             --amount '{amount}' --evidence {paper} {more}"
        ));
    }

    /// A published euro rate, as a document.
    fn rate(&mut self, purpose: &str, date: &str, hundredths: u32) -> String {
        let name = format!("rate-{purpose}-{date}.json");
        self.file(
            &name,
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{hundredths}","rate_den":"100","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1735689600000000000,"purpose":"{purpose}","source":"ECB reference rate"}}"#
            ),
        );
        let added = self.fa(&format!("fx rate add --from-json {name}"));
        format!("D:{}", word(&added, "oid"))
    }

    fn close_period(&mut self, code: &str) {
        for step in ["soft-close", "close"] {
            self.fa(&format!("period {step} {code} --reason Scheduled --yes"));
        }
    }

    /// Open a month and do what the program says is waiting in it.
    fn open_month(&mut self, code: &str) {
        let opened = self.fa(&format!("period open {code}"));
        let waiting: BTreeSet<String> = list(&opened, "scheduled")
            .iter()
            .filter(|item| word(item, "state") == "waiting")
            .filter_map(|item| field(item, "next_command").as_str())
            .map(|command| command.trim_start_matches("fa ").to_string())
            .collect();
        for command in waiting {
            self.fa(&command);
        }
    }

    // ---- the year before

    fn set_up(&mut self) {
        self.fa(
            "book create --name 'Halden Advisory' --base-unit USD --calendar monthly \
             --time-zone UTC --opening-date 2024-01-01",
        );
        self.fa("chart import --template us-gaap-smb");
        // Their headings are in the book, not in this file: the refusal names
        // the command that opens one account under a heading.
        self.file(
            "own-accounts.json",
            &format!(r#"{{"accounts":[{}]}}"#, OWN_ACCOUNTS.join(",")),
        );
        let refusal = self.refused(2, "FA-REF-100", "chart import own-accounts.json");
        let fix = word(field(&refusal, "fix"), "text");
        assert!(
            fix.contains("fa chart open <account.json> --opened <YYYY-MM-DD>"),
            "{fix}"
        );
        for (index, account) in OWN_ACCOUNTS.iter().enumerate() {
            let name = format!("account-{index}.json");
            self.file(&name, account);
            self.fa(&format!("chart open {name} --opened 2024-01-01"));
        }
        for year in ["2024", "2025", "2026"] {
            self.fa(&format!("period create --fiscal-year {year}"));
        }
        for who in ["controller", "partner"] {
            self.fa(&format!("principal key new --out {who}.signing-key"));
            self.fa(&format!(
                "principal key add --sign-key {who}.signing-key --as {who}"
            ));
        }
        for (code, kind, name) in PARTIES {
            self.file(
                "party.json",
                &format!(r#"{{"code":"{code}","kind":"{kind}","name":"{name}"}}"#),
            );
            self.fa("party add party.json");
        }
        self.fa("subledger add AR --control 1200 --kind receivables --name 'Trade receivables'");
        self.fa("subledger add AP --control 2000 --kind payables --name 'Trade payables'");
        let mut map = "close map".to_string();
        for account in [
            "4000", "4100", "4500", "4900", "4700", "4710", "4910", "5000", "5100", "6000", "6100",
            "6150", "6200", "6300", "6400", "6500", "6600", "6700", "6800", "6850", "6900", "7000",
            "7100",
        ] {
            map.push_str(&format!(" --route {account}:3200"));
        }
        self.fa(&format!(
            "{map} --route 4110:3900 --effective-from 2024-01-01 --key routes"
        ));
        self.fa("fx routes set --route 1205:1206:4700 --effective-from 2025-01-01 --key fx-routes");
    }

    /// Opening balances from the old system. Nobody tells the bookkeeper that
    /// they go into a locked period: the refusals lead there step by step.
    fn migrate_opening_balances(&mut self) {
        self.month = "opening".to_string();
        let old = self.doc(
            "old-system-opening.csv",
            "Spreadsheet",
            "Account,Debit,Credit\nOperating checking,60000.00,\nCommon stock,,40000.00\nRetained earnings,,20000.00\n",
        );
        self.file(
            "opening.json",
            &format!(
                r#"{{"run_key":"opening-2024","source_system":"quickbooks-desktop","mode":"OpeningOnly","trial_balance":"{old}","opening_date":"2024-01-01","lines":[{{"account":"1010","unit":"USD","debit":"60000.00"}},{{"account":"3000","unit":"USD","credit":"40000.00"}},{{"account":"3200","unit":"USD","credit":"20000.00"}}]}}"#
            ),
        );
        self.fa("migrate open --intent opening.json");
        let legs = [
            leg("debit", "1010", 60_000_00),
            leg("credit", "3000", 40_000_00),
            leg("credit", "3200", 20_000_00),
        ];
        self.file(
            "opening-chunk.json",
            &format!(
                r#"{{"effective_date":"2024-01-01","effective_period":"FY2024-OPEN","idempotency_key":"opening-chunk","evidence":["{old}"],"description":"Opening balances from the old system","legs":[{}]}}"#,
                legs.join(",")
            ),
        );
        let stage =
            "migrate stage opening-2024 --intent opening-chunk.json --plan-out opening-stage.plan";
        for step in [
            "period open FY2024-OPEN",
            "period soft-close FY2024-OPEN",
            "period close FY2024-OPEN --reason Scheduled --yes",
            "period lock FY2024-OPEN --reason Scheduled --plan-out lock.plan",
        ] {
            let refusal = self.refused(7, "FA-REF-010", stage);
            let advice = Self::advice(&refusal);
            assert_eq!(advice, step);
            let done = self.fa(&advice);
            if step.contains("lock.plan") {
                self.commit(
                    "period lock FY2024-OPEN",
                    "lock.plan",
                    &word(&done, "proposal_digest"),
                    &["controller"],
                );
            }
        }
        for (plan, file, commit) in [
            (stage, "opening-stage.plan", "migrate stage opening-2024"),
            (
                "migrate finalize opening-2024 --plan-out opening-final.plan",
                "opening-final.plan",
                "migrate finalize opening-2024",
            ),
        ] {
            let digest = word(&self.fa(plan), "proposal_digest");
            self.commit(commit, file, &digest, &["controller", "partner"]);
        }
        self.moves(&[
            ("1010", 60_000_00),
            ("3000", -40_000_00),
            ("3200", -20_000_00),
        ]);
    }

    /// 2024 as twelve summaries: something for 2025 to be compared with.
    fn load_the_year_before(&mut self) {
        self.month = "2024".to_string();
        let mut fees = 30_000_00;
        for (month, last) in (1..).zip(MONTH_END) {
            let last = if month == 2 { 29 } else { last };
            let code = format!("FY2024-P{month:02}");
            self.fa(&format!("period open {code}"));
            fees += 100_00;
            self.post(
                &format!("summary-2024-{month:02}"),
                &format!("2024-{month:02}-{last:02}"),
                &[
                    leg("debit", "1010", fees - 21_500_00),
                    leg("debit", "6000", 3_000_00),
                    leg("debit", "6100", 18_000_00),
                    leg("debit", "6400", 500_00),
                    leg("credit", "4100", fees),
                ],
                "Spreadsheet",
                "",
            );
            self.close_period(&code);
        }
        let paper = self.doc(
            "closing-2024.txt",
            "Workpaper",
            "Year-end closing computation for 2024, reviewed by the partner.",
        );
        self.fa("period open FY2024-CLOSE");
        self.fa(&format!(
            "close year-end --fiscal-year 2024 --period FY2024-CLOSE --key close-2024 \
             --evidence {paper} --yes"
        ));
        self.close_period("FY2024-CLOSE");
        self.fa("verify close FY2024");
        // Fees 12 x 30,000.00 + 100.00 x (1 + ... + 12) = 367,800.00, less
        // costs of 12 x 21,500.00 = 258,000.00.
        self.moves(&[("1010", 109_800_00), ("3200", -109_800_00)]);
        self.ties("2024-12-31");
    }

    /// The rule that turns a time sheet into a fee and its hours.
    fn activate_the_timesheet_rule(&mut self) {
        self.month = "2025".to_string();
        self.file("timesheet.rule", TIMESHEET_RULE);
        let rule = word(&self.fa("rule propose timesheet.rule"), "ir_digest");
        let planned = self.fa(&format!("rule activate {rule} --from 2025-01-01 --dry-run"));
        self.file("rule.plan", &word(&planned, "bytes"));
        self.commit(
            "rule activate",
            "rule.plan",
            &word(&planned, "proposal_digest"),
            &["controller", "partner"],
        );
    }
}

/// What later months need from earlier ones.
#[derive(Default)]
struct Year {
    sales_tax: i64,
    mistyped_fee: String,
    /// Euro invoices by the month in which they are paid.
    euro_due: BTreeMap<usize, String>,
    accrued: bool,
}

impl Firm {
    fn month(&mut self, m: usize, year: &mut Year) {
        let code = period(m);
        self.month.clone_from(&code);
        self.open_month(&code);
        if std::mem::take(&mut year.accrued) {
            // Last month's accrual was reversed on the first.
            self.moves(&[("6200", -410_00), ("2200", 410_00)]);
        }
        self.billed_and_paid(
            "LANDLORD",
            (&format!("R-{m:02}"), &day(m, 1)),
            r#"amount="3200.00 USD" account=6000 item=rent"#,
            (&format!("CHK-{}", 100 + m), &day(m, 5)),
        );
        if m == 1 {
            self.buy_the_policy_and_the_laptop();
        }
        self.retainer(m, year);
        self.client_hours(m);
        self.payroll(m);
        self.euro_work(m, year);
        if m.is_multiple_of(3) {
            self.quarter_end(m, year);
        }
        if m > 1 && m % 3 == 1 {
            // The real bill for the month that was accrued.
            self.billed_and_paid(
                "POWER",
                (&format!("PW-{m:02}"), &day(m, 9)),
                r#"amount="418.20 USD" account=6200 item=power"#,
                (&format!("CHK-{}", 300 + m), &day(m, 16)),
            );
        }
        match m {
            2 => self.february(year),
            4 => self.agent_drafts_a_bill(),
            6 => self.late_april_bill(),
            8 => self.restate_february(year),
            9 => self.sell_the_laptop(),
            _ => {}
        }
        self.month_end(m);
        self.ties(&last_day(m));
        self.close_period(&code);
    }

    /// Enter a bill and pay it: its line says how much and for what.
    fn billed_and_paid(
        &mut self,
        vendor: &str,
        (number, date): (&str, &str),
        line: &str,
        (payment, paid_on): (&str, &str),
    ) {
        let amount = line.split('"').nth(1).map(cents).expect("an amount");
        let account = line
            .split_once("account=")
            .and_then(|(_, rest)| rest.split(' ').next())
            .expect("an account");
        let bill = self.bill(vendor, number, date, line);
        self.pay(vendor, payment, paid_on, &bill, amount);
        self.moves(&[(account, amount), ("1010", -amount)]);
    }

    fn buy_the_policy_and_the_laptop(&mut self) {
        for (vendor, number, date, line, schedule, cost) in [
            (
                "INSURER",
                "POL-7781",
                day(1, 2),
                r#"amount="2500.00 USD" account=1400 item=policy"#,
                "POLICY-2025 --kind amortization --periods 12 --expense 6300 --accumulated 1410",
                2_500_00,
            ),
            (
                "LAPTOPS",
                "OM-4410",
                day(1, 3),
                r#"amount="3600.00 USD" account=1510 item=laptop"#,
                "LAPTOP-1 --kind depreciation --periods 36 --expense 6700 --accumulated 1590",
                3_600_00,
            ),
        ] {
            let bill = self.bill_command(vendor, number, &date, line);
            let bought = word(&self.fa(&format!("{bill} --due-date 2025-02-01")), "vid");
            self.pay(vendor, &format!("CHK-{number}"), &day(1, 7), &bought, cost);
            // Leg 0 of a bill is the payable, leg 1 what was bought.
            self.fa(&format!(
                "schedule asset create {schedule} --acquisition {bought} --leg 1 \
                 --first-period FY2025-P01 --salvage '0.00 USD' --rounding-law HalfEven \
                 --date {date} --key {number}"
            ));
        }
        self.moves(&[("1400", 2_500_00), ("1510", 3_600_00), ("1010", -6_100_00)]);
    }

    /// 6,000.00 plus 8.25 percent tax each month, collected on the twentieth.
    fn retainer(&mut self, m: usize, year: &mut Year) {
        let invoice = self.invoice(
            "ARDEN",
            &format!("INV-{m:03}"),
            &day(m, 8),
            RETAINER,
            "--receivable 1200",
        );
        self.moves(&[("1200", 6_495_00), ("4100", -6_000_00), ("2300", -495_00)]);
        year.sales_tax += 495_00;
        let number = format!("ACH-{m:02}");
        if m == 6 {
            // Arden pays 95.00 too little and the partner writes it off.
            self.collect(
                "ARDEN",
                &number,
                &day(m, 20),
                6_400_00,
                &format!(
                    "--receivable 1200 --applies '{invoice}:0=6495.00 USD' \
                     --difference 'kind=Writeoff account=6850 amount=\"95.00 USD\"'"
                ),
            );
            self.moves(&[("1010", 6_400_00), ("6850", 95_00), ("1200", -6_495_00)]);
            return;
        }
        let mut owed = 6_495_00;
        if m == 5 {
            // Two hours are credited: 300.00 and the 24.75 of tax on them.
            self.invoice(
                "ARDEN",
                "CN-001",
                &day(m, 14),
                r#"amount="300.00 USD" tax_amount="24.75 USD" tax_account=2300 account=4500 item=credit"#,
                &format!("--receivable 1200 --credit-against {invoice}"),
            );
            self.moves(&[("4500", 300_00), ("2300", 24_75), ("1200", -324_75)]);
            year.sales_tax -= 24_75;
            owed -= 324_75;
        }
        self.collect(
            "ARDEN",
            &number,
            &day(m, 20),
            owed,
            &format!("--receivable 1200 --applies {invoice}"),
        );
        self.moves(&[("1010", owed), ("1200", -owed)]);
    }

    /// 80.00 hours at 150.00, recorded as an event; the rule posts the fee
    /// and the hours in one entry, and the invoice bills it.
    fn client_hours(&mut self, m: usize) {
        let date = day(m, 25);
        let sheet = self.doc(
            &format!("timesheet-{m:02}.csv"),
            "Spreadsheet",
            &format!("Client,Hours,Rate\nBRISK,80.00,150.00\nMonth,{date}\n"),
        );
        self.fa(&format!(
            "event record --code TIME-{m:02} --kind sale --occurred-on {date} --evidence {sheet} \
             --participant BRISK --resource 'fee:12000.00 USD' --resource 'hours:80.00 HOUR'"
        ));
        self.fa(&format!("rule derive --event TIME-{m:02}"));
        let invoice = self.invoice(
            "BRISK",
            &format!("TM-{m:03}"),
            &day(m, 26),
            r#"amount="12000.00 USD" account=1210 item=time"#,
            "--receivable 1200",
        );
        self.collect(
            "BRISK",
            &format!("WIRE-{m:02}"),
            &day(m, 28),
            12_000_00,
            &format!("--receivable 1200 --applies {invoice}"),
        );
        self.moves(&[("1010", 12_000_00), ("4100", -12_000_00)]);
        let printed = self.fa(&format!("tb --period {}", period(m)));
        let hours = list(&printed, "rows")
            .iter()
            .find(|row| word(row, "code") == "9010")
            .map(|row| word(row, "net"));
        self.expect(
            hours.as_deref() == Some("80.00 HOUR"),
            format!("hours of the month: {hours:?}"),
        );
        self.met.insert("rules_that_post_from_events");
        self.met.insert("hours_quantity_unit");
    }

    /// Two people on one salary, and 7.65 percent employer tax.
    fn payroll(&mut self, m: usize) {
        let salary = |who: &str| {
            format!(r#"{{"side":"debit","account":"6100","party":"{who}","amount":"5000.00 USD"}}"#)
        };
        self.post(
            &format!("payroll-2025-{m:02}"),
            &day(m, 28),
            &[
                salary("EMP-ROSS"),
                salary("EMP-IBE"),
                leg("debit", "6150", 765_00),
                leg("credit", "2400", 765_00),
                leg("credit", "1010", 10_000_00),
            ],
            "Spreadsheet",
            "",
        );
        self.post(
            &format!("payroll-tax-2025-{m:02}"),
            &day(m, 28),
            &[leg("debit", "2400", 765_00), leg("credit", "1010", 765_00)],
            "BankStatement",
            "",
        );
        self.moves(&[("6100", 10_000_00), ("6150", 765_00), ("1010", -10_765_00)]);
        self.met.insert("payroll_equal_salaries");
    }

    /// 8,000.00 euro invoiced each quarter at 1.05, valued at 1.04 and 1.08,
    /// and collected two months later at 1.10.
    fn euro_work(&mut self, m: usize, year: &mut Year) {
        if m % 3 == 1 {
            let rate = self.rate("spot_close", &day(m, 15), 105);
            let invoice = self.invoice(
                "KOELN",
                &format!("KO-{m:02}"),
                &day(m, 15),
                r#"amount="8000.00 EUR" account=4110 item=study"#,
                &format!("--receivable 1205 --fx-rate {rate} --fx-law SpotClose"),
            );
            year.euro_due.insert(m + 2, invoice);
            self.moves(&[("1205", 8_400_00), ("4110", -8_400_00)]);
        }
        if let Some(invoice) = year.euro_due.remove(&m) {
            let rate = self.rate("settlement", &day(m, 18), 110);
            self.collect(
                "KOELN",
                &format!("SEPA-{m:02}"),
                &day(m, 18),
                8_800_00,
                &format!(
                    "--receivable 1205 --applies '{invoice}:0=8000.00 EUR' --fx-rate {rate} \
                     --fx-law SettlementAllocatedCarrying --conversion 3900 --realized-fx 4710"
                ),
            );
            // 8,800.00 for what was booked at 8,400.00: 400.00 is realized,
            // and the 240.00 of valuation so far is released.
            self.moves(&[("1010", 8_800_00), ("1205", -8_400_00), ("4710", -400_00)]);
            self.moves(&[("1206", -240_00), ("4700", 240_00)]);
            self.met.insert("foreign_receipts_and_revaluation");
        }
    }

    fn quarter_end(&mut self, m: usize, year: &mut Year) {
        let meter = self.doc(
            &format!("meter-{m:02}.txt"),
            "Workpaper",
            &format!("Meter reading for month {m}: 410.00 used and not yet billed\n"),
        );
        let next = if m == 12 {
            "2026-01-01".to_string()
        } else {
            day(m + 1, 1)
        };
        self.fa(&format!(
            "accrue --date {} --debit 6200 --credit 2200 --amount '410.00 USD' \
             --reverse-on {next} --evidence {meter}",
            last_day(m)
        ));
        self.moves(&[("6200", 410_00), ("2200", -410_00)]);
        year.accrued = true;

        // The quarter's sales tax goes to the state.
        let due = std::mem::take(&mut year.sales_tax);
        self.post(
            &format!("sales-tax-2025-Q{}", m / 3),
            &day(m, 28),
            &[leg("debit", "2300", due), leg("credit", "1010", due)],
            "BankStatement",
            "",
        );
        self.moves(&[("2300", due), ("1010", -due)]);
    }

    fn month_end(&mut self, m: usize) {
        let code = period(m);
        let memo = self.doc(
            &format!("month-end-{m:02}.txt"),
            "Workpaper",
            &format!("Month-end charges for {code}\n"),
        );
        self.fa(&format!(
            "amortize --schedule POLICY-2025 --period {code} --key policy-{m:02} \
             --evidence D:{memo}"
        ));
        let passed = i64::try_from(m).expect("a month");
        let used = share(2_500_00, passed, 12) - share(2_500_00, passed - 1, 12);
        self.moves(&[("6300", used), ("1410", -used)]);
        if m <= 8 {
            self.fa(&format!(
                "depreciate --schedule LAPTOP-1 --period {code} --key laptop-{m:02} \
                 --evidence D:{memo}"
            ));
            self.moves(&[("6700", 100_00), ("1590", -100_00)]);
        }
        // An open euro invoice is valued at 1.04 in its own month and at 1.08
        // in the next: 80.00 down, then 320.00 up.
        let (hundredths, change) = match m % 3 {
            1 => (104, -80_00),
            2 => (108, 320_00),
            _ => return,
        };
        let rate = self.rate("period_close", &last_day(m), hundredths);
        let review = self.fa(&format!(
            "fx revalue --period {code} --account 1205 --rate {rate} --key revalue-{m:02} \
             --allocate-open-items --review-only"
        ));
        self.fa(&format!(
            "fx revalue --review {} --digest {} --yes",
            word(&review, "bytes"),
            word(&review, "review_digest")
        ));
        self.moves(&[("1206", change), ("4700", -change)]);
    }

    // ---- what happens once

    fn february(&mut self, year: &mut Year) {
        // The bank charged 45.00 and it is keyed as 54.00; August finds out.
        let fee = self.post(
            "bank-fee-02",
            &day(2, 27),
            &[leg("debit", "6800", 54_00), leg("credit", "1010", 54_00)],
            "BankStatement",
            "",
        );
        year.mistyped_fee = word(&fee, "vid");
        self.moves(&[("6800", 54_00), ("1010", -54_00)]);

        // The partner enters the retainer invoice again from the paper copy.
        let copy = self.doc(
            "invoice-copy.txt",
            "Invoice",
            "Invoice INV-002, paper copy\n",
        );
        let again = format!(
            "invoice --party ARDEN --number INV-002 --date 2025-02-08 --receivable 1200 \
             --line '{RETAINER}' --evidence {copy} --as partner"
        );
        let refusal = self.refused(6, "FA-REF-032", &again);
        let shown = self.fa(&Self::advice(&refusal)).render();
        assert!(shown.contains("INV-002"), "not the invoice: {shown}");
        self.refused(6, "FA-REF-032", &format!("{again} --key partner-inv-002"));
        self.met.insert("duplicate_invoice_two_people");
    }

    fn agent_drafts_a_bill(&mut self) {
        self.fa(
            "capability issue --holder bookkeeper-agent --profile agent --op read --op post \
             --book-scope --out agent.token --grant issue_capability --grant read --grant post",
        );
        self.fa("--token agent.token draft new april-supplies");
        let bill = self.bill_command(
            "LAPTOPS",
            "OM-4590",
            &day(4, 10),
            r#"amount="240.00 USD" account=6400 item=supplies"#,
        );
        self.fa(&format!(
            "--token agent.token {bill} --draft april-supplies"
        ));
        let (code, _) = self.run("--token agent.token draft promote april-supplies");
        assert_eq!(code, 7, "an agent cannot promote its own draft");
        let shown = self.fa("draft show april-supplies").render();
        self.expect(
            shown.contains("240.00 USD"),
            "draft show does not say what the approver is asked to post",
        );
        self.fa("draft promote april-supplies --as controller --yes");
        self.moves(&[("6400", 240_00), ("2000", -240_00)]);
        self.met.insert("agent_draft_and_human_approval");
    }

    /// A bill of 28 April arrives in June. April is closed, so the bill is
    /// refused there, and entered under its own number in the open month.
    fn late_april_bill(&mut self) {
        let line = r#"amount="150.00 USD" account=6200 item=connection"#;
        let april = self.bill_command("POWER", "PW-0428", &day(4, 28), line);
        self.refused(7, "FA-REF-010", &april);
        self.billed_and_paid(
            "POWER",
            ("PW-0428", &day(6, 12)),
            line,
            ("CHK-306", &day(6, 16)),
        );
    }

    fn restate_february(&mut self, year: &Year) {
        let statement = self.doc(
            "bank-fee-correction.txt",
            "BankStatement",
            "The bank statement of 27 February shows a fee of 45.00, not 54.00\n",
        );
        self.fa(&format!(
            "case open --kind Restatement --periods FY2025-P02 --determined-on 2025-08-12 \
             --authority {statement}"
        ));
        self.fa("scenario fork restate-february --as analyst");
        self.file(
            "restate-february.json",
            &format!(
                r#"{{"class":"Restatement","restates":"{}","reason":"WrongAmount","idempotency_key":"restate-february","legs":[{},{}]}}"#,
                year.mistyped_fee,
                leg("debit", "1010", 9_00),
                leg("credit", "6800", 9_00),
            ),
        );
        self.fa(
            "scenario run restate-february --as analyst --grant restate \
             --intent restate-february.json",
        );
        self.fa("scenario diff restate-february --period FY2025-P02 \
             --certificate-out restate-february.cert");
        self.fa("case rehearse 1 --certificate restate-february.cert");
        let digest = word(&self.fa("case approve 1 --dry-run"), "digest");
        let first = self.approve(&digest, "controller");
        let second = self.approve(&digest, "partner");
        self.fa(&format!(
            "case approve 1 --approval {first} --approval {second}"
        ));
        let posted = self.fa("case post 1");
        assert_eq!(word(field(&posted, "case"), "state"), "Posted");
        self.moves(&[("1010", 9_00), ("6800", -9_00)]);
        self.met.insert("closed_month_restatement");
    }

    /// Bought for 3,600.00; eight charges of 100.00 leave 2,800.00; sold for
    /// 2,500.00 at a loss of 300.00.
    fn sell_the_laptop(&mut self) {
        let receipt = self.doc(
            "laptop-sale.txt",
            "Receipt",
            "Laptop sold on 10 September 2025 for 2,500.00\n",
        );
        self.fa(&format!(
            "asset dispose --schedule LAPTOP-1 --date 2025-09-10 --final-period none \
             --proceeds '2500.00 USD' --proceeds-account 1010 --gain-loss 4910 \
             --key sell-laptop --evidence D:{receipt}"
        ));
        self.moves(&[
            ("1510", -3_600_00),
            ("1590", 800_00),
            ("1010", 2_500_00),
            ("4910", 300_00),
        ]);
    }

    // ---- after December

    fn close_the_year(&mut self) {
        self.month = "year-end".to_string();
        // Worked out by hand from the papers. Income: 216,000.00 of fees,
        // 33,600.00 of euro fees, 1,600.00 of exchange gains, less 300.00
        // credited and 300.00 lost on the laptop. Costs: rent 38,400.00,
        // policy 2,500.00, salaries 120,000.00, employer tax 9,180.00,
        // utilities 1,814.60, depreciation 800.00, supplies 240.00, bad debt
        // 95.00 and a bank fee of 45.00.
        assert_eq!(self.income(), 77_525_40);
        assert_eq!(self.balance("1010"), 247_975_40);
        assert_eq!(self.balance("2300"), 0, "all sales tax is paid");
        assert_eq!(self.balance("1400"), -self.balance("1410"));
        assert_eq!((self.balance("1510"), self.balance("1590")), (0, 0));

        let paper = self.doc(
            "closing-2025.txt",
            "Workpaper",
            "Year-end closing computation for 2025, reviewed by the partner.",
        );
        let close = format!(
            "close year-end --fiscal-year 2025 --period FY2025-CLOSE --evidence {paper} --yes"
        );
        self.fa("period open FY2025-CLOSE");
        self.fa(&format!("{close} --key close-2025"));
        self.fa("verify close FY2025");

        // The auditor finds that the audit itself was never accrued.
        self.fa("period open FY2025-A1");
        self.post(
            "audit-fee",
            "2025-12-31",
            &[
                leg("debit", "6500", 1_500_00),
                leg("credit", "2200", 1_500_00),
            ],
            "Invoice",
            r#","class":"Adjusting","effective_period":"FY2025-A1","description":"Audit fee for 2025""#,
        );
        self.moves(&[("6500", 1_500_00), ("2200", -1_500_00)]);
        let (code, _) = self.run("verify close FY2025");
        self.expect(
            code == 8,
            format!("verify close after a late entry exits {code}, not 8"),
        );
        self.fa(&format!("{close} --key reclose-2025"));
        self.fa("verify close FY2025");
        self.met
            .insert("opening_and_monthly_closes_with_late_entry");
        self.met.insert("year_end_close_and_reclose");

        assert_eq!(self.income(), 76_025_40);
        let nominal: Vec<(String, i64)> = self
            .papers
            .iter()
            .filter(|(account, _)| is_nominal(account))
            .map(|(account, cents)| (account.clone(), *cents))
            .collect();
        for (account, cents) in nominal {
            let equity = if account == "4110" { "3900" } else { "3200" };
            self.moves(&[(account.as_str(), -cents), (equity, cents)]);
        }
        self.ties("2025-12-31");
        for code in ["FY2025-A1", "FY2025-CLOSE"] {
            self.close_period(code);
        }
    }

    /// One annual statement with 2024 beside 2025, certified, issued to the
    /// lender and replayed. Each line gives its code and both years' cents.
    fn issue_to_the_lender(&mut self, name: &str, papers: &[(&str, i64, i64)]) -> Option<String> {
        let printed = self.attempt(&format!(
            "statement {name} --functional --for FY2025 --compare FY2024 --certify"
        ))?;
        for (code, this_year, year_before) in papers {
            let amounts = list(&printed[0], "lines")
                .iter()
                .find(|row| word(row, "code") == *code)
                .map(|row| field(row, "amounts").clone());
            let expected = [usd(*this_year), usd(*year_before)].map(Json::Str);
            self.expect(
                amounts == Some(Json::Arr(expected.to_vec())),
                format!("{name} {code}: papers {expected:?}, statement {amounts:?}"),
            );
        }
        let certificate = format!("C:{}", word(printed.last()?, "oid"));
        let planned = self.attempt(&format!(
            "statement issue --certificate {certificate} --for FY2025-P12 --issued-to lender \
             --dry-run"
        ))?;
        let plan = format!("issue-{name}.plan");
        self.file(&plan, &word(planned.last()?, "bytes"));
        let approval = self.approve(&word(planned.last()?, "proposal_digest"), "controller");
        self.attempt(&format!(
            "statement issue --plan {plan} --approval {approval}"
        ))?;
        self.attempt(&format!("replay {certificate}"))?;
        Some(certificate)
    }

    /// The standard procedures, each of which says what it tested.
    fn audit(&mut self) {
        self.month = "audit".to_string();
        self.attempt(
            "engagement open AUDIT-2025 --kind audit --period FY2025-P12 \
             --overall '10000.00 USD' --performance '7500.00 USD' \
             --clearly-trivial '500.00 USD' --report-release 2026-03-01",
        );
        for name in PROCEDURES {
            let Some(lines) = self.attempt(&format!("procedure run {name}")) else {
                continue;
            };
            let coverage = field(&lines[0], "coverage");
            let outcome = field(coverage, "outcome").as_str().unwrap_or("none");
            eprintln!(
                "    {name}: {outcome}, {} findings, {}",
                field(&lines[0], "finding_count").render(),
                field(coverage, "summary").render()
            );
            self.expect(
                ["tested", "partly_tested", "not_tested"].contains(&outcome),
                format!("{name} does not say what it tested"),
            );
        }
    }

    /// A bundle of `certificate` that a stranger checks without the book.
    fn prove(&mut self, certificate: &str) {
        let state = word(&self.fa("checkpoint create --grant witness"), "oid");
        let signed = self.fa(&format!("proof signed-checkpoint --state {state}"));
        let key = word(&signed, "checkpoint_public_key");
        let bundle = format!(
            "bundle produce --certificate {certificate} --out year.fab --receipt-out year.receipt"
        );
        if self.attempt(&bundle).is_none() {
            return;
        }
        let checked = Command::new(FA_VERIFY_BIN)
            .args(["report", "year.fab", "--key", &key])
            .args(["--receipt", "year.receipt", "--json"])
            .current_dir(&self.dir)
            .output()
            .expect("run fa-verify");
        let said = format!(
            "{} {}{}",
            checked.status,
            String::from_utf8_lossy(&checked.stdout).trim(),
            String::from_utf8_lossy(&checked.stderr).trim()
        );
        eprintln!("    fa-verify {said}");
        self.expect(
            checked.status.success(),
            format!("fa-verify refuses the bundle: {said}"),
        );
    }
}

pub fn keep_the_books() {
    let program = std::fs::read(FA_BIN).expect("read the program");
    let digest: String = fa_model::domain_digest(b"fa:test:program:v1", &[&program])
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut firm = Firm::new();
    eprintln!(
        "[consulting] {FA_BIN}, {} bytes, digest {digest}, in {}",
        program.len(),
        firm.dir.display()
    );
    firm.set_up();
    firm.migrate_opening_balances();
    firm.load_the_year_before();
    firm.activate_the_timesheet_rule();
    let mut year = Year::default();
    for month in 1..=12 {
        firm.month(month, &mut year);
    }
    firm.close_the_year();
    firm.issue_to_the_lender("income-statement", &[("net_income", 76_025_40, 109_800_00)]);
    let balance_sheet = firm.issue_to_the_lender(
        "balance-sheet",
        &[
            ("equity", 245_825_40, 169_800_00),
            ("unclosed_earnings", 0, 0),
            ("balance_check", 0, 0),
        ],
    );
    firm.audit();
    if let Some(certificate) = balance_sheet {
        firm.prove(&certificate);
    }
    firm.attempt("verify book");
    eprintln!(
        "[consulting] {} commands in {}s",
        firm.steps,
        firm.started.elapsed().as_secs()
    );
    assert!(firm.wrong.is_empty(), "{:#?}", firm.wrong);
    // Nothing went wrong, so the book tied to these papers every month and
    // its statements, procedures and bundle did what they should.
    firm.met.extend([
        "accruals_that_reverse",
        "asset_bought_depreciated_sold",
        "audit_procedures_and_offline_bundle",
        "comparative_annual_statements_issued",
        "prepaid_expense_schedule",
        "prior_year_summaries",
        "returns_and_write_offs",
        "sales_tax",
    ]);
    let missing: Vec<&str> = MUST_MEET
        .into_iter()
        .filter(|feature| !firm.met.contains(feature))
        .collect();
    assert!(missing.is_empty(), "the year never showed {missing:?}");
}
