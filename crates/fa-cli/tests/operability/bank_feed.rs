//! The bank's side of a company year (fa-r8zg.50): the statement that it sends
//! each month in its own words, and the reconciliation that two people make
//! with the commands the program prints.

use std::collections::BTreeSet;

use fa_cli::json::Json;

use super::firm::{Firm, field, last_day, list, usd, word};

/// One line of the statement, and the entries whose cash it is about.
struct Line {
    date: String,
    words: String,
    cents: i64,
    cash: Vec<String>,
}

/// A month's statement, and what its close has to show whenever it is made.
struct Month {
    manifest: String,
    lines: usize,
    balance: i64,
    /// The cash in the books when the month ended.
    cash: i64,
    /// The payments that the bank had not seen by then.
    on_the_way: Vec<(String, i64)>,
}

/// What the bank sees of account 1010.
pub(super) struct Bank {
    number: &'static str,
    balance: i64,
    /// The card processor's words. Its payments of one day arrive as one sum.
    deposit: &'static str,
    /// Words that the books use too: these lines match by themselves.
    shared: &'static [&'static str],
    lines: Vec<Line>,
    /// Payments the bank has not seen yet: the entry and its cents.
    on_the_way: Vec<(String, i64)>,
    closed: Vec<Month>,
}

/// A printed command as a person types it: every blank filled in.
fn typed(command: &str, blanks: &[(&str, &str)]) -> String {
    let mut command = command
        .strip_prefix("fa ")
        .unwrap_or_else(|| panic!("not a command: {command}"))
        .replace(" --json", "")
        .replace('"', "'");
    for (blank, words) in blanks {
        command = command.replace(&format!("<{blank}>"), words);
    }
    assert!(!command.contains('<'), "nothing is left open in {command}");
    command
}

fn dollars(cents: i64) -> String {
    usd(cents).trim_end_matches(" USD").to_string()
}

impl Bank {
    /// Account `number`, which held `balance` when 2024 ended.
    pub(super) fn new(
        number: &'static str,
        balance: i64,
        deposit: &'static str,
        shared: &'static [&'static str],
    ) -> Self {
        Self {
            number,
            balance,
            deposit,
            shared,
            lines: Vec::new(),
            on_the_way: Vec::new(),
            closed: Vec::new(),
        }
    }

    /// The bank moves money on `date` for the entry `cash`.
    pub(super) fn moves(&mut self, date: &str, words: &str, cents: i64, cash: &str) {
        let cash = cash.to_string();
        let batch = self
            .lines
            .iter_mut()
            .find(|line| words == self.deposit && line.words == self.deposit && line.date == date);
        if let Some(line) = batch {
            line.cents += cents;
            line.cash.push(cash);
            return;
        }
        self.lines.push(Line {
            date: date.to_string(),
            words: words.to_string(),
            cents,
            cash: vec![cash],
        });
    }

    /// Enter cash that the bank moves on the same day, in words of its own.
    pub(super) fn enters(
        &mut self,
        firm: &mut Firm,
        name: &str,
        date: &str,
        legs: &[(&str, i64)],
        words: &str,
    ) -> String {
        let cash: i64 = legs
            .iter()
            .filter(|(account, _)| account.ends_with("1010"))
            .map(|(_, cents)| cents)
            .sum();
        let posted = firm.enter(name, date, "BankStatement", legs);
        self.moves(date, words, cash, &posted);
        posted
    }

    /// A payment that the bank will see later.
    pub(super) fn waits_for(&mut self, cash: String, cents: i64) {
        self.on_the_way.push((cash, cents));
    }

    /// The oldest payment on the way leaves the bank.
    pub(super) fn clears(&mut self, date: &str, words: &str) {
        let (cash, cents) = self.on_the_way.remove(0);
        self.moves(date, words, -cents, &cash);
    }

    /// The month as the bank's web page downloads it, its layout, and the
    /// lines, which are then waiting to be explained.
    fn statement(&mut self, month: usize) -> (String, String, Vec<Line>) {
        let mut lines = std::mem::take(&mut self.lines);
        lines.sort_by(|a, b| a.date.cmp(&b.date));
        let opening = self.balance;
        let mut csv = "Posting Date,Description,Check or Slip #,Amount,Balance\r\n".to_string();
        for line in &lines {
            self.balance += line.cents;
            let [year, month, day] = [0..4, 5..7, 8..10].map(|part| &line.date[part]);
            csv.push_str(&format!(
                "{month}/{day}/{year},{},{},{},{}\r\n",
                line.words,
                line.words.strip_prefix("CHECK ").unwrap_or_default(),
                dollars(line.cents),
                dollars(self.balance)
            ));
        }
        let layout = format!(
            r#"{{"version":1,"name":"first-river-download","headers":["Posting Date","Description","Check or Slip #","Amount","Balance"],"date_format":"MM/DD/YYYY","booking_date":"Posting Date","reference":"Description","amount":{{"column":"Amount","positive":"credit"}},"statement":{{"instrument_id":"{}","sequence_number":{},"currency":"USD","statement_date":"{}","opening_balance":"{}","closing_balance":"{}"}}}}"#,
            self.number,
            self.closed.len() + 1,
            last_day(month),
            dollars(opening),
            dollars(self.balance)
        );
        (csv, layout, lines)
    }

    /// Bring in the month's statement, explain every line, and close it with
    /// the payments that the bank has not seen.
    pub(super) fn reconcile(&mut self, firm: &mut Firm, month: usize) {
        let (csv, layout, lines) = self.statement(month);
        let (statement, columns) = (
            format!("bank-{month:02}.csv"),
            format!("bank-{month:02}.json"),
        );
        firm.file(&statement, &csv);
        firm.file(&columns, &layout);
        let mut import =
            format!("bank import {statement} --bank-format csv --account 1010 --layout {columns}");
        if let Some(before) = self.closed.last() {
            import.push_str(&format!(
                " --previous-import {} --grant privileged",
                before.manifest
            ));
        }
        let manifest = word(&firm.fa(&import), "manifest_oid");
        let look = look_at(&manifest);
        let shown = firm.fa(&look);
        let shown = list(&shown, "proposals");
        assert_eq!(shown.len(), lines.len(), "every line of the statement");
        for (line, shown) in lines.iter().zip(shown) {
            self.explain(firm, line, shown);
        }
        let after = firm.fa(&look);
        firm.expect(
            field(&after, "remaining_count") == &Json::Int(0),
            format!("bank lines still open: {}", after.render()),
        );
        let closed = Month {
            manifest,
            lines: lines.len(),
            balance: self.balance,
            cash: firm.balance("1010"),
            on_the_way: self.on_the_way.clone(),
        };
        closed.close(firm, &after);
        self.closed.push(closed);
        firm.reconciled.insert(month);
    }

    /// A correction moved cash of closed months between two funds. The bank saw
    /// nothing of it, but every month since `first` was closed over other
    /// entries. Each close is made again and names the same payments, whether
    /// or not the bank has seen them since.
    pub(super) fn close_again(&self, firm: &mut Firm, first: usize) {
        for month in &self.closed[first - 1..] {
            let stands = month.close_stands(firm);
            firm.expect(!stands, "a close that covers other cash is still good");
            let after = firm.fa(&look_at(&month.manifest));
            month.close(firm, &after);
        }
    }

    /// After December: every month is reconciled, and nothing posted since has
    /// moved one.
    pub(super) fn is_reconciled(&self, firm: &mut Firm) {
        assert_eq!(self.closed.len(), 12, "a statement for every month");
        for (index, month) in self.closed.iter().enumerate() {
            let stands = month.close_stands(firm);
            let day = last_day(index + 1);
            firm.expect(stands, format!("no close stands for the bank on {day}"));
        }
    }

    /// Lines in the ledger's own words match by themselves. For the others the
    /// program prints the one selection that adds up; a person says why it is
    /// the right one, and a second person confirms it.
    fn explain(&self, firm: &mut Firm, line: &Line, shown: &Json) {
        let here = format!("{} {} {}", line.date, line.words, usd(line.cents));
        let words = word(field(shown, "reference"), "untrusted_content");
        assert_eq!(words, line.words, "the line of {here}");
        let shared = self.shared.contains(&&*line.words);
        if let Some(command) = field(shown, "confirmation_command").as_str() {
            firm.expect(shared, format!("an exact match for {here}: {command}"));
            firm.fa(&typed(command, &[]));
            return;
        }
        let offered = field(shown, "suggestions");
        let commands: Vec<&str> = ["same_amount", "combinations"]
            .iter()
            .flat_map(|kind| list(offered, kind))
            .filter_map(|way| field(way, "proposal_command").as_str())
            .collect();
        let [command] = commands[..] else {
            firm.expect(
                false,
                format!("{here}: not one command but {}", offered.render()),
            );
            return;
        };
        firm.expect(
            !shared && line.cash.iter().all(|cash| command.contains(&**cash)),
            format!("{here} is about {:?}, not {command}", line.cash),
        );
        let why = "the paper of this entry names the payment";
        let named = firm.fa(&typed(command, &[("why this cash explains the line", why)]));
        let confirm = word(field(&named, "proposal"), "confirmation_command");
        let confirmed = firm.fa(&typed(&confirm, &[("confirmer", "partner")]));
        firm.expect(
            list(&confirmed, "matches").len() == 1,
            format!("{here}: {}", confirmed.render()),
        );
        if line.words == self.deposit && command.matches(" --entry ").count() > 1 {
            firm.met.insert("batched_card_deposits");
        }
    }
}

/// The command that explains a statement's lines and prints its close.
fn look_at(manifest: &str) -> String {
    format!("bank match --import {manifest} --grant privileged")
}

impl Month {
    /// The program prints the close, and it names the payments that the bank had
    /// not seen, however long ago they were made, and nothing else.
    fn close(&self, firm: &mut Firm, after: &Json) {
        let offered = field(after, "statement_close");
        let unseen: BTreeSet<String> = list(offered, "unseen_cash")
            .iter()
            .map(|cash| word(field(cash, "entry_ref"), "vid"))
            .collect();
        let on_the_way: BTreeSet<String> = self
            .on_the_way
            .iter()
            .map(|(cash, _)| cash.clone())
            .collect();
        firm.expect(
            unseen == on_the_way,
            format!("cash the bank had not seen: papers {on_the_way:?}, book {unseen:?}"),
        );
        let closed = firm.fa(&typed(&word(offered, "reconcile_command"), &[]));
        let record = field(&closed, "reconciliation");
        let unpaid: i64 = self.on_the_way.iter().map(|(_, cents)| cents).sum();
        for (name, papers) in [
            ("statement_balance", self.balance),
            ("cash_balance", self.cash),
            ("outstanding_total", -unpaid),
        ] {
            let shown = word(record, name);
            firm.expect(
                shown == usd(papers),
                format!("{name}: papers {}, reconciliation {shown}", usd(papers)),
            );
        }
        firm.expect(
            list(record, "matches").len() == self.lines,
            format!("{} lines, but {}", self.lines, record.render()),
        );
    }

    /// Whether a close of this month still agrees with the book.
    fn close_stands(&self, firm: &mut Firm) -> bool {
        let status = firm.fa(&format!("bank reconciliation --import {}", self.manifest));
        list(&status, "reconciliations").iter().any(|close| {
            ["balance_drift", "cash_drift", "match_drift"]
                .iter()
                .all(|drift| field(close, drift) == &Json::Bool(false))
        })
    }
}
