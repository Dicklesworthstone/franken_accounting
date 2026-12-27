//! What the company years share (fa-r8zg.50): the program, the papers, and the
//! steps that every company's year includes.
//!
//! A firm runs `fa` commands and nothing else. What its book must show is kept
//! here from its papers, in cents; nothing expected is read from the product.

// Cents are written behind the thousands: `6_495_00` is 6,495.00.
#![allow(clippy::inconsistent_digit_grouping)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use fa_cli::json::{self, Json};
use fa_cli::verbs::registry;
use fa_registry::company_years::CompanyYearsRegistry;

use super::{FA_BIN, FA_VERIFY_BIN, short_tmp, write_file};

const MONTH_END: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// Income and expense accounts of the shipped small-company chart.
const SHIPPED_NOMINAL: [&str; 19] = [
    "4000", "4100", "4500", "4900", "5000", "5100", "6000", "6100", "6150", "6200", "6300", "6400",
    "6500", "6600", "6700", "6800", "6900", "7000", "7100",
];

const PROCEDURES: [&str; 11] = [
    "jet.round_amounts",
    "jet.post_closing",
    "jet.self_approved",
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

pub(super) fn usd(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let size = cents.unsigned_abs();
    format!("{sign}{}.{:02} USD", size / 100, size % 100)
}

/// The cents of a printed dollar amount.
pub(super) fn cents(text: &str) -> i64 {
    let number = text.strip_suffix(" USD").expect("a dollar amount");
    let (whole, part) = number.split_once('.').expect("two decimals");
    assert_eq!(part.len(), 2, "{text}");
    format!("{whole}{part}").parse().expect("digits")
}

pub(super) fn period(month: usize) -> String {
    format!("FY2025-P{month:02}")
}

pub(super) fn day(month: usize, day: u32) -> String {
    format!("2025-{month:02}-{day:02}")
}

pub(super) fn last_day(month: usize) -> String {
    day(month, MONTH_END[month - 1])
}

/// One dollar leg of an intent.
pub(super) fn leg(side: &str, account: &str, cents: i64) -> String {
    let amount = usd(cents);
    format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount}"}}"#)
}

/// A leg in anything but dollars, or one that names a person or a bank.
pub(super) fn other_leg(side: &str, account: &str, amount: &str, party: Option<&str>) -> String {
    let party = party.map_or(String::new(), |party| format!(r#","party":"{party}""#));
    format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount}"{party}}}"#)
}

/// `total * part / parts`, rounded half to even.
pub(super) fn share(total: i64, part: i64, parts: i64) -> i64 {
    let (floor, rest) = (total * part / parts, total * part % parts);
    match (2 * rest).cmp(&parts) {
        std::cmp::Ordering::Less => floor,
        std::cmp::Ordering::Greater => floor + 1,
        std::cmp::Ordering::Equal => floor + floor % 2,
    }
}

/// The same leg with a memo.
pub(super) fn said(leg: &str, memo: &str) -> String {
    let open = leg.strip_suffix('}').expect("a leg");
    format!(r#"{open},"memo":"{memo}"}}"#)
}

/// `key` in an event's data, or in an object itself.
pub(super) fn field<'a>(value: &'a Json, key: &str) -> &'a Json {
    value
        .get("data")
        .and_then(|data| data.get(key))
        .or_else(|| value.get(key))
        .unwrap_or(&Json::Null)
}

pub(super) fn word(value: &Json, key: &str) -> String {
    field(value, key)
        .as_str()
        .unwrap_or_else(|| panic!("no text `{key}` in {}", value.render()))
        .to_string()
}

pub(super) fn list<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    field(value, key).as_arr().unwrap_or_default()
}

/// The entry a command made. A sale from stock makes several in one batch, the
/// invoice first.
pub(super) fn entry(said: &Json) -> String {
    word(list(said, "members").first().unwrap_or(said), "vid")
}

/// Income and expense accounts of the shipped chart and of these firms.
fn is_nominal(account: &str) -> bool {
    account.starts_with(['4', '5', '6', '7'])
}

pub(super) struct Firm {
    /// Its row in `registries/company_years.toml`.
    id: &'static str,
    dir: PathBuf,
    book: String,
    pub(super) month: String,
    steps: usize,
    started: Instant,
    /// Whose papers come next, a legal entity or a fund; empty in a book of
    /// one. An account written `WEST:1010` names its owner itself.
    pub(super) owner: &'static str,
    /// The owners are funds of one charity, not legal entities.
    pub(super) by_fund: bool,
    /// Debits less credits per owner and account in dollar cents, from the
    /// papers.
    pub(super) papers: BTreeMap<(String, String), i64>,
    pub(super) met: BTreeSet<&'static str>,
    /// The months of 2025 whose bank statement two people have reconciled.
    pub(super) reconciled: BTreeSet<usize>,
    /// What went wrong without stopping the year.
    wrong: Vec<String>,
}

impl Firm {
    pub(super) fn new(id: &'static str) -> Self {
        let program = std::fs::read(FA_BIN).expect("read the program");
        let digest: String = fa_model::domain_digest(b"fa:test:program:v1", &[&program])
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let dir = short_tmp(id);
        eprintln!(
            "[{id}] {FA_BIN}, {} bytes, digest {digest}, in {}",
            program.len(),
            dir.display()
        );
        Self {
            id,
            book: dir.join("book").display().to_string(),
            dir,
            month: "setup".to_string(),
            steps: 0,
            started: Instant::now(),
            owner: "",
            by_fund: false,
            papers: BTreeMap::new(),
            met: BTreeSet::new(),
            reconciled: BTreeSet::new(),
            wrong: Vec::new(),
        }
    }

    // ---- the program

    /// Run one command: its exit code and its robot lines, each of which must
    /// fit the published schema.
    pub(super) fn run(&mut self, command: &str) -> (i32, Vec<Json>) {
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
            "[{} {:>4} {:<10}] exit={code} at={} {} {} {}ms total={}s :: fa {command}",
            self.id,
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
    pub(super) fn fa(&mut self, command: &str) -> Json {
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
    pub(super) fn attempt(&mut self, command: &str) -> Option<Vec<Json>> {
        let (code, lines) = self.run(command);
        let said = lines.last().map(|line| field(line, "message").render());
        self.expect(
            code == 0 && said.is_some(),
            format!("exit {code} from fa {command}: {said:?}"),
        );
        (code == 0 && said.is_some()).then_some(lines)
    }

    /// The refusal of a command that must exit with `code` and write nothing.
    pub(super) fn refused(&mut self, code: i32, id: &str, command: &str) -> Json {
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

    pub(super) fn head(&mut self) -> String {
        let info = self.fa("book info");
        field(field(&info, "coordinate"), "known_at").render()
    }

    /// Work in another of the firm's books, whose papers are not kept here.
    pub(super) fn in_book<T>(&mut self, name: &str, work: impl FnOnce(&mut Self) -> T) -> T {
        let other = self.dir.join(name).display().to_string();
        let home = std::mem::replace(&mut self.book, other);
        let owner = std::mem::take(&mut self.owner);
        let by_fund = std::mem::take(&mut self.by_fund);
        let done = work(self);
        self.book = home;
        self.owner = owner;
        self.by_fund = by_fund;
        done
    }

    /// Work on the papers of another owner.
    pub(super) fn of<T>(&mut self, owner: &'static str, work: impl FnOnce(&mut Self) -> T) -> T {
        let home = std::mem::replace(&mut self.owner, owner);
        let done = work(self);
        self.owner = home;
        done
    }

    /// The command a refusal gives as its fix, without the leading `fa`.
    pub(super) fn advice(refusal: &Json) -> String {
        let command = word(field(refusal, "fix"), "command");
        command
            .strip_prefix("fa ")
            .unwrap_or_else(|| panic!("not a command: {command}"))
            .to_string()
    }

    pub(super) fn expect(&mut self, holds: bool, what: impl Into<String>) {
        if !holds {
            let what = format!("{} (step {}): {}", self.month, self.steps, what.into());
            eprintln!("    WRONG {what}");
            self.wrong.push(what);
        }
    }

    pub(super) fn file(&self, name: &str, text: &str) {
        write_file(&self.dir, name, text);
    }

    /// Add one paper to the book.
    pub(super) fn doc(&mut self, name: &str, kind: &str, text: &str) -> String {
        self.file(name, text);
        let added = self.fa(&format!(
            "document add {name} --kind {kind} --grade HumanUpload"
        ));
        word(&added, "oid")
    }

    pub(super) fn approve(&mut self, digest: &str, who: &str) -> String {
        let approved = self.fa(&format!(
            "approve --proposal {digest} --as {who} --sign-key {who}.signing-key"
        ));
        word(&approved, "approval_vid")
    }

    /// Commit a plan with the approvals its digest needs.
    pub(super) fn commit(&mut self, command: &str, plan: &str, digest: &str, approvers: &[&str]) {
        let mut command = format!("{command} --plan {plan}");
        for who in approvers {
            let approval = self.approve(digest, who);
            command.push_str(&format!(" --approval {approval}"));
        }
        self.fa(&command);
    }

    // ---- what the papers say

    /// Whose account this is, and its code.
    fn cell<'a>(&self, account: &'a str) -> (&'a str, &'a str) {
        account.split_once(':').unwrap_or((self.owner, account))
    }

    /// Note dollars, debits positive. Every owner's own legs balance.
    pub(super) fn moves(&mut self, legs: &[(&str, i64)]) {
        let mut sums: BTreeMap<&str, i64> = BTreeMap::new();
        for (account, cents) in legs {
            let (owner, code) = self.cell(account);
            *sums.entry(owner).or_default() += cents;
            let cell = (owner.to_string(), code.to_string());
            *self.papers.entry(cell).or_default() += cents;
        }
        assert!(sums.values().all(|sum| *sum == 0), "{legs:?}");
    }

    /// The balance of one account of one owner.
    pub(super) fn held(&self, owner: &str, account: &str) -> i64 {
        let cell = (owner.to_string(), account.to_string());
        self.papers.get(&cell).copied().unwrap_or_default()
    }

    /// The balance of one account over all owners.
    pub(super) fn balance(&self, account: &str) -> i64 {
        let cells = self.papers.iter().filter(|((_, code), _)| code == account);
        cells.map(|(_, cents)| cents).sum()
    }

    /// Income less expenses that the papers give so far this year.
    pub(super) fn income(&self) -> i64 {
        let nominal = self
            .papers
            .iter()
            .filter(|((_, account), _)| is_nominal(account));
        -nominal.map(|(_, cents)| cents).sum::<i64>()
    }

    /// Every dollar balance of the book on `date` equals the papers. A charity
    /// shows them fund by fund.
    pub(super) fn ties(&mut self, date: &str) {
        let printed = format!("tb --functional --as-of {date}");
        let mut shown: BTreeMap<(String, String), i64> = BTreeMap::new();
        let funds: BTreeSet<String> = self.papers.keys().map(|(fund, _)| fund.clone()).collect();
        if self.by_fund {
            for fund in funds {
                for row in list(
                    &self.fa(&format!("{printed} --dimension fund={fund}")),
                    "rows",
                ) {
                    let cell = (fund.clone(), word(row, "account"));
                    *shown.entry(cell).or_default() += cents(&word(row, "net"));
                }
            }
        } else {
            for row in list(&self.fa(&printed), "rows") {
                let entity = field(row, "entity").as_str().unwrap_or_default();
                let cell = (entity.to_string(), word(row, "account"));
                *shown.entry(cell).or_default() += cents(&word(row, "net"));
            }
        }
        eprintln!(
            "    {date}: cash {}, income {}",
            usd(self.balance("1010")),
            usd(self.income())
        );
        let cells: BTreeSet<_> = shown.keys().chain(self.papers.keys()).collect();
        let differ: Vec<String> = cells
            .into_iter()
            .map(|cell| {
                let papers = self.papers.get(cell).copied().unwrap_or_default();
                (cell, papers, shown.get(cell).copied().unwrap_or_default())
            })
            .filter(|(_, papers, book)| papers != book)
            .map(|((owner, account), papers, book)| {
                format!(
                    "{owner} {account}: papers {}, book {}",
                    usd(papers),
                    usd(book)
                )
            })
            .collect();
        self.expect(
            differ.is_empty(),
            format!("balances on {date}: {}", differ.join("; ")),
        );
    }

    // ---- daily work

    /// The leg as `owner`'s, unless it names an owner itself.
    pub(super) fn owned(&self, leg: &str, owner: &str) -> String {
        if owner.is_empty() || leg.contains(r#""entity":"#) || leg.contains(r#""dimensions":"#) {
            return leg.to_string();
        }
        let open = leg.strip_suffix('}').expect("a leg");
        if self.by_fund {
            format!(r#"{open},"dimensions":{{"fund":"{owner}"}}}}"#)
        } else {
            format!(r#"{open},"entity":"{owner}"}}"#)
        }
    }

    /// Dollar legs from signed cents: debits are positive.
    pub(super) fn signed_legs(&self, legs: &[(&str, i64)]) -> Vec<String> {
        legs.iter()
            .map(|(account, cents)| {
                let side = if *cents < 0 { "credit" } else { "debit" };
                let (owner, code) = self.cell(account);
                self.owned(&leg(side, code, cents.abs()), owner)
            })
            .collect()
    }

    /// The flag that says whose paper a typed command enters.
    pub(super) fn whose(&self) -> String {
        match self.owner {
            "" => String::new(),
            fund if self.by_fund => format!(" --dimension fund={fund}"),
            entity => format!(" --entity {entity}"),
        }
    }

    /// Post `legs` on the evidence of one paper; `more` holds other fields of
    /// the intent, each with its comma.
    pub(super) fn post(
        &mut self,
        name: &str,
        date: &str,
        legs: &[String],
        kind: &str,
        more: &str,
    ) -> Json {
        let legs: Vec<String> = legs.iter().map(|leg| self.owned(leg, self.owner)).collect();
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

    /// Post dollars, debits positive, and note them in the papers.
    pub(super) fn enter(
        &mut self,
        name: &str,
        date: &str,
        kind: &str,
        legs: &[(&str, i64)],
    ) -> String {
        let posted = self.post(name, date, &self.signed_legs(legs), kind, "");
        self.moves(legs);
        word(&posted, "vid")
    }

    /// The month's trial balance counts every hour since January on the hours
    /// account, as it does the cash: `each_month` hundredths more per month.
    pub(super) fn shows_hours(&mut self, month: usize, each_month: usize) {
        let hundredths = each_month * month;
        let hours = format!("{}.{:02} HOUR", hundredths / 100, hundredths % 100);
        let printed = self.fa(&format!("tb --period {}", period(month)));
        let shown = list(&printed, "rows")
            .iter()
            .find(|row| word(row, "code") == "9010")
            .map(|row| word(row, "net"));
        self.expect(
            shown.as_deref() == Some(&*hours),
            format!("hours by the end of the month: {shown:?}, not {hours}"),
        );
        self.met.insert("hours_quantity_unit");
    }

    /// The command that enters a bill whose paper is now in the book.
    pub(super) fn bill_command(
        &mut self,
        vendor: &str,
        number: &str,
        date: &str,
        line: &str,
    ) -> String {
        let paper = self.doc(
            &format!("bill-{number}-{date}.txt"),
            "Invoice",
            &format!("{vendor} bill {number} dated {date}: {line}\n"),
        );
        format!(
            "bill --party {vendor} --number {number} --date {date} --payable 2000 \
             --line '{line}' --evidence {paper}{}",
            self.whose()
        )
    }

    pub(super) fn bill(&mut self, vendor: &str, number: &str, date: &str, line: &str) -> String {
        let command = self.bill_command(vendor, number, date, line);
        word(&self.fa(&command), "vid")
    }

    pub(super) fn pay(
        &mut self,
        vendor: &str,
        number: &str,
        date: &str,
        bill: &str,
        cents: i64,
    ) -> String {
        let amount = usd(cents);
        let paper = self.doc(
            &format!("payment-{number}.txt"),
            "BankStatement",
            &format!("Payment {number} to {vendor} on {date}: {amount}\n"),
        );
        entry(&self.fa(&format!(
            "payment --party {vendor} --number {number} --date {date} --cash 1010 \
             --payable 2000 --amount '{amount}' --applies {bill} --evidence {paper}{}",
            self.whose()
        )))
    }

    /// Enter an invoice; `more` holds its receivable and any other flags.
    pub(super) fn invoice(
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
             --evidence {paper} {more}{}",
            self.whose()
        ));
        entry(&entered)
    }

    /// Enter money received; `more` says what it pays and where that stood.
    pub(super) fn collect(
        &mut self,
        customer: &str,
        number: &str,
        date: &str,
        cents: i64,
        more: &str,
    ) -> String {
        let amount = usd(cents);
        let paper = self.doc(
            &format!("remittance-{number}.txt"),
            "BankStatement",
            &format!("{customer} paid {amount} on {date}\n"),
        );
        entry(&self.fa(&format!(
            "receipt --party {customer} --number {number} --date {date} --cash 1010 \
             --amount '{amount}' --evidence {paper} {more}{}",
            self.whose()
        )))
    }

    /// Accrue dollars on the last day of `month`; the program is told to take
    /// them back on the first of the next one.
    pub(super) fn accrue(&mut self, month: usize, debit: &str, cents: i64, why: &str) {
        let paper = self.doc(
            &format!("accrual-{month:02}.txt"),
            "Workpaper",
            &format!("{why}\n"),
        );
        let next = if month == 12 {
            "2026-01-01".to_string()
        } else {
            day(month + 1, 1)
        };
        self.fa(&format!(
            "accrue --date {} --debit {debit} --credit 2200 --amount '{}' \
             --reverse-on {next} --evidence {paper}{}",
            last_day(month),
            usd(cents),
            self.whose()
        ));
        self.moves(&[(debit, cents), ("2200", -cents)]);
    }

    /// A published euro rate, as a document.
    pub(super) fn rate(&mut self, purpose: &str, date: &str, hundredths: u32) -> String {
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

    /// Value the open euro invoices at the end of `month`; `change` is what
    /// that adds to them. Each of them keeps its own fund, so none is named.
    pub(super) fn revalue(&mut self, month: usize, hundredths: u32, change: i64) {
        let rate = self.rate("period_close", &last_day(month), hundredths);
        let entity = if self.by_fund {
            String::new()
        } else {
            self.whose()
        };
        let review = self.fa(&format!(
            "fx revalue --period {} --account 1205 --rate {rate} --key revalue-{month:02} \
             --allocate-open-items --review-only{entity}",
            period(month)
        ));
        self.fa(&format!(
            "fx revalue --review {} --digest {} --yes",
            word(&review, "bytes"),
            word(&review, "review_digest")
        ));
        self.moves(&[("1206", change), ("4700", -change)]);
    }

    pub(super) fn close_period(&mut self, code: &str) {
        for step in ["soft-close", "close"] {
            self.fa(&format!("period {step} {code} --reason Scheduled --yes"));
        }
    }

    /// Open a month and do what the program says is waiting in it.
    pub(super) fn open_month(&mut self, code: &str) {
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

    pub(super) fn open_accounts(&mut self, accounts: &[&str]) {
        for (index, account) in accounts.iter().enumerate() {
            let name = format!("account-{index}.json");
            self.file(&name, account);
            self.fa(&format!("chart open {name} --opened 2024-01-01"));
        }
    }

    /// Three fiscal years, two people who sign, and everyone the firm knows.
    pub(super) fn add_years_and_people(&mut self, parties: &[(&str, &str, &str)]) {
        for year in ["2024", "2025", "2026"] {
            self.fa(&format!("period create --fiscal-year {year}"));
        }
        for who in ["controller", "partner"] {
            self.fa(&format!("principal key new --out {who}.signing-key"));
            self.fa(&format!(
                "principal key add --sign-key {who}.signing-key --as {who}"
            ));
        }
        for (code, kind, name) in parties {
            self.file(
                "party.json",
                &format!(r#"{{"code":"{code}","kind":"{kind}","name":"{name}"}}"#),
            );
            self.fa("party add party.json");
        }
    }

    /// Where the year-end close takes income and expenses: `own` are the
    /// firm's own accounts, `foreign` those that hold another currency.
    pub(super) fn route_the_close(&mut self, own: &[&str], foreign: &str) {
        let mut map = "close map".to_string();
        for account in SHIPPED_NOMINAL.iter().chain(own) {
            map.push_str(&format!(" --route {account}:3200"));
        }
        self.fa(&format!(
            "{map} --route {foreign}:3900 --effective-from 2024-01-01 --key routes"
        ));
        self.fa("fx routes set --route 1205:1206:4700 --effective-from 2025-01-01 --key fx-routes");
    }

    /// A posting rule that two people approve, in force from January 2025.
    pub(super) fn activate_rule(&mut self, name: &str, text: &str) {
        self.month = "2025".to_string();
        self.file(&format!("{name}.rule"), text);
        let rule = word(&self.fa(&format!("rule propose {name}.rule")), "ir_digest");
        let planned = self.fa(&format!("rule activate {rule} --from 2025-01-01 --dry-run"));
        self.file("rule.plan", &word(&planned, "bytes"));
        self.commit(
            "rule activate",
            "rule.plan",
            &word(&planned, "proposal_digest"),
            &["controller", "partner"],
        );
    }

    /// Opening balances from the old system, debits positive. Nobody tells the
    /// bookkeeper that they go into a locked period: the refusals lead there
    /// step by step.
    pub(super) fn migrate_opening_balances(&mut self, balances: &[(&str, &str, i64)]) {
        self.month = "opening".to_string();
        let mut export = "Account,Debit,Credit\n".to_string();
        // The old system's trial balance has one line per account.
        let mut totals: BTreeMap<&str, i64> = BTreeMap::new();
        for (account, name, cents) in balances {
            *totals.entry(self.cell(account).1).or_default() += cents;
            let amount = usd(cents.abs());
            let amount = amount.trim_end_matches(" USD");
            export.push_str(&if *cents < 0 {
                format!("{name},,{amount}\n")
            } else {
                format!("{name},{amount},\n")
            });
        }
        let lines: Vec<String> = totals
            .iter()
            .map(|(account, cents)| {
                let side = if *cents < 0 { "credit" } else { "debit" };
                let amount = usd(cents.abs());
                let amount = amount.trim_end_matches(" USD");
                format!(r#"{{"account":"{account}","unit":"USD","{side}":"{amount}"}}"#)
            })
            .collect();
        let old = self.doc("old-system-opening.csv", "Spreadsheet", &export);
        self.file(
            "opening.json",
            &format!(
                r#"{{"run_key":"opening-2024","source_system":"quickbooks-desktop","mode":"OpeningOnly","trial_balance":"{old}","opening_date":"2024-01-01","lines":[{}]}}"#,
                lines.join(",")
            ),
        );
        self.fa("migrate open --intent opening.json");
        let moved: Vec<(&str, i64)> = balances.iter().map(|(code, _, c)| (*code, *c)).collect();
        let legs = self.signed_legs(&moved);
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
        self.moves(&moved);
    }

    /// 2024 as twelve summaries: something for 2025 to be compared with.
    pub(super) fn load_the_year_before(
        &mut self,
        summary: impl Fn(i64) -> Vec<(&'static str, i64)>,
    ) {
        self.month = "2024".to_string();
        for (month, last) in (1..).zip(MONTH_END) {
            let last = if month == 2 { 29 } else { last };
            let code = format!("FY2024-P{month:02}");
            self.fa(&format!("period open {code}"));
            self.enter(
                &format!("summary-2024-{month:02}"),
                &format!("2024-{month:02}-{last:02}"),
                "Spreadsheet",
                &summary(month),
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
        self.close_into_equity("");
        self.ties("2024-12-31");
    }

    /// Income and expenses move to retained earnings, those of the `foreign`
    /// account to the conversion account.
    fn close_into_equity(&mut self, foreign: &str) {
        for ((owner, account), cents) in self.papers.clone() {
            if is_nominal(&account) {
                let equity = if account == foreign { "3900" } else { "3200" };
                let cell = (owner.clone(), equity.to_string());
                *self.papers.entry(cell).or_default() += cents;
                self.papers.insert((owner, account), 0);
            }
        }
    }

    // ---- what happens in every year

    /// The partner enters an invoice again from the paper copy: `again` is
    /// refused, and the refusal leads to the invoice that is there.
    pub(super) fn entered_again(&mut self, again: &str, number: &str) {
        let refusal = self.refused(6, "FA-REF-032", again);
        let shown = self.fa(&Self::advice(&refusal)).render();
        assert!(shown.contains(number), "not the invoice: {shown}");
        self.refused(6, "FA-REF-032", &format!("{again} --key partner-{number}"));
        self.met.insert("duplicate_invoice_two_people");
    }

    pub(super) fn agent_drafts_a_bill(&mut self, vendor: &str, number: &str, date: &str) {
        self.fa(
            "capability issue --holder bookkeeper-agent --profile agent --op read --op post \
             --book-scope --out agent.token --grant issue_capability --grant read --grant post",
        );
        self.fa("--token agent.token draft new supplies");
        let line = r#"amount="240.00 USD" account=6400 item=supplies"#;
        let bill = self.bill_command(vendor, number, date, line);
        self.fa(&format!("--token agent.token {bill} --draft supplies"));
        let (code, _) = self.run("--token agent.token draft promote supplies");
        assert_eq!(code, 7, "an agent cannot promote its own draft");
        let shown = self.fa("draft show supplies").render();
        self.expect(
            shown.contains("240.00 USD"),
            "draft show does not say what the approver is asked to post",
        );
        self.fa("draft promote supplies --as controller --yes");
        self.moves(&[("6400", 240_00), ("2000", -240_00)]);
        self.met.insert("agent_draft_and_human_approval");
    }

    /// In August an entry of closed February turns out to be wrong. `legs`
    /// correct it under a case that two people approve.
    pub(super) fn restate_february(
        &mut self,
        wrong: &str,
        (reason, finding): (&str, &str),
        legs: &[(&str, i64)],
    ) {
        let paper = self.doc("february-correction.txt", "BankStatement", finding);
        self.fa(&format!(
            "case open --kind Restatement --periods FY2025-P02 --determined-on 2025-08-12 \
             --authority {paper}"
        ));
        self.fa("scenario fork restate-february --as analyst");
        let texts = self.signed_legs(legs);
        self.file(
            "restate-february.json",
            &format!(
                r#"{{"class":"Restatement","restates":"{wrong}","reason":"{reason}","idempotency_key":"restate-february","legs":[{}]}}"#,
                texts.join(",")
            ),
        );
        let attested = self.reconciled.contains(&2)
            && legs
                .iter()
                .any(|(account, _)| self.cell(account).1 == "1010");
        self.moving(
            attested,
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
        let posted = self.moving(attested, "case post 1");
        assert_eq!(word(field(&posted, "case"), "state"), "Posted");
        self.moves(legs);
        self.met.insert("closed_month_restatement");
    }

    /// A command that moves cash which two people have `attested` in a bank
    /// reconciliation is refused, says which right it needs, and is then given
    /// again with that right.
    fn moving(&mut self, attested: bool, command: &str) -> Json {
        if !attested {
            return self.fa(command);
        }
        let refusal = self.refused(7, "FA-REF-011", command);
        let right: Vec<&str> = list(field(&refusal, "fix"), "rerun_with")
            .iter()
            .filter_map(Json::as_str)
            .collect();
        self.fa(&format!("{command} {}", right.join(" ")))
    }

    // ---- after December

    /// Close 2025, find that the audit itself was never accrued, and close
    /// again. Returns the income that the papers moved to equity.
    pub(super) fn close_the_year(&mut self, audit_fee: i64, foreign: &str) -> i64 {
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

        self.fa("period open FY2025-A1");
        self.post(
            "audit-fee",
            "2025-12-31",
            &[
                leg("debit", "6500", audit_fee),
                leg("credit", "2200", audit_fee),
            ],
            "Invoice",
            r#","class":"Adjusting","effective_period":"FY2025-A1","description":"Audit fee for 2025""#,
        );
        self.moves(&[("6500", audit_fee), ("2200", -audit_fee)]);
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

        let income = self.income();
        self.close_into_equity(foreign);
        self.ties("2025-12-31");
        for code in ["FY2025-A1", "FY2025-CLOSE"] {
            self.close_period(code);
        }
        income
    }

    /// One annual statement with 2024 beside 2025, certified, issued to its
    /// reader and replayed. Each line gives its code and both years' cents.
    pub(super) fn issue(
        &mut self,
        name: &str,
        reader: &str,
        papers: &[(&str, i64, i64)],
    ) -> Option<String> {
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
            "statement issue --certificate {certificate} --for FY2025-P12 --issued-to {reader} \
             --dry-run"
        ))?;
        let plan = format!("issue-{name}.plan");
        self.file(&plan, &word(planned.last()?, "bytes"));
        let approval = self.approve(&word(planned.last()?, "proposal_digest"), "controller");
        self.attempt(&format!(
            "statement issue --plan {plan} --approval {approval}"
        ))?;
        self.replay(printed.last()?)?;
        Some(certificate)
    }

    /// Certify and replay what one fund holds when the year ends.
    pub(super) fn report_of_fund(&mut self, fund: &str) -> Option<String> {
        let printed = self.attempt(&format!(
            "tb --functional --as-of 2025-12-31 --dimension fund={fund} --certify"
        ))?;
        self.replay(printed.last()?)?;
        Some(format!("C:{}", word(printed.last()?, "oid")))
    }

    /// Replay a report with the command that its certificate line prints. A cash
    /// flow replays only against the request it answered, which is in there.
    pub(super) fn replay(&mut self, certified: &Json) -> Option<Vec<Json>> {
        let printed = word(certified, "replay_command");
        let command = printed
            .trim_start_matches("fa ")
            .replace(&format!(" --book '{}'", self.book), "")
            .replace(" --json", "");
        self.attempt(&command)
    }

    /// The lines of a consolidation, and what follows from them.
    pub(super) fn group_shows(
        &mut self,
        command: &str,
        [revenue, expense, assets, liabilities]: [i64; 4],
    ) -> Option<Vec<Json>> {
        let printed = self.attempt(command)?;
        for (statement, code, papers) in [
            ("income_statement", "revenue", revenue),
            ("income_statement", "expense", expense),
            ("income_statement", "net_income", revenue - expense),
            ("balance_sheet", "assets", assets),
            ("balance_sheet", "liabilities", liabilities),
            ("balance_sheet", "total_equity", assets - liabilities),
            ("balance_sheet", "balance_check", 0),
        ] {
            let shown = list(field(&printed[0], statement), "lines")
                .iter()
                .find(|row| word(row, "code") == code)
                .map(|row| field(row, "amounts").clone());
            let expected = Json::Arr(vec![Json::Str(usd(papers))]);
            self.expect(
                shown.as_ref() == Some(&expected),
                format!("{command}, {code}: papers {}, group {shown:?}", usd(papers)),
            );
        }
        Some(printed)
    }

    /// The standard procedures, each of which says what it tested.
    pub(super) fn audit(&mut self) {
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
        // No account of these firms is a suspense account. The answer is that
        // nothing was tested, which is not the same as nothing found.
        let (code, lines) = self.run("procedure run jet.suspense_aging");
        let said = lines.last().map(|line| field(line, "message").render());
        self.expect(
            code == 3
                && said
                    .as_ref()
                    .is_some_and(|said| said.contains("nothing was tested")),
            format!("suspense aging without a suspense account: exit {code}, {said:?}"),
        );
    }

    /// A bundle of each certificate that a stranger checks without the book.
    pub(super) fn prove(&mut self, certificates: &[(&str, &str)]) {
        let state = word(&self.fa("checkpoint create --grant witness"), "oid");
        let signed = self.fa(&format!("proof signed-checkpoint --state {state}"));
        let key = word(&signed, "checkpoint_public_key");
        for (name, certificate) in certificates {
            let (bundle, receipt) = (format!("{name}.fab"), format!("{name}.receipt"));
            let made = self.attempt(&format!(
                "bundle produce --certificate {certificate} --out {bundle} --receipt-out {receipt}"
            ));
            if made.is_none() {
                continue;
            }
            self.outsider(
                name,
                &["report", &bundle, "--key", &key, "--receipt", &receipt],
            );
        }
    }

    /// What `fa-verify`, which has only the file it is given, says about it.
    pub(super) fn outsider(&mut self, name: &str, args: &[&str]) {
        let checked = Command::new(FA_VERIFY_BIN)
            .args(args)
            .arg("--json")
            .current_dir(&self.dir)
            .output()
            .expect("run fa-verify");
        let said = format!(
            "{} {}{}",
            checked.status,
            String::from_utf8_lossy(&checked.stdout).trim(),
            String::from_utf8_lossy(&checked.stderr).trim()
        );
        eprintln!("    fa-verify {name}: {said}");
        self.expect(
            checked.status.success(),
            format!("fa-verify refuses the {name}: {said}"),
        );
    }

    /// The whole book verifies, nothing went wrong on the way, and the year
    /// met exactly what `registries/company_years.toml` claims for it. `shown`
    /// is what the ties, statements and bundles above have shown.
    pub(super) fn finish(mut self, shown: &[&'static str]) {
        self.attempt("verify book");
        eprintln!(
            "[{}] {} commands in {}s",
            self.id,
            self.steps,
            self.started.elapsed().as_secs()
        );
        assert!(self.wrong.is_empty(), "{:#?}", self.wrong);
        self.met.extend(shown);
        let years = CompanyYearsRegistry::embedded().expect("company_years.toml");
        let company = years.company(self.id).expect("a registered company");
        let every_year = years.universal_requirements.iter().map(|row| &row.id);
        let claimed: BTreeSet<&str> = company
            .features
            .iter()
            .chain(every_year)
            .map(String::as_str)
            .collect();
        assert_eq!(self.met, claimed, "met in this year, and claimed for it");
    }
}
