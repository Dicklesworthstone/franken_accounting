//! `fa robot-docs bookkeeping` runs as printed (fa-gngq). A reader in an empty
//! folder writes the files that the pages show and types their commands, one
//! after the other, with the values that a page says to keep. What the book must
//! show is worked out here from the papers on the pages.

// Cents are written behind the thousands: `6_495_00` is 6,495.00.
#![allow(clippy::inconsistent_digit_grouping)]

use std::collections::BTreeMap;
use std::process::{Command, Stdio};

use fa_cli::json::{self, Json};
use fa_cli::verbs::registry;
use fa_registry::sod_policy::{SodKey, SodPolicy};
use fa_registry::{Admissibility, Decision, EntryClasses};
use fa_time::PeriodState;

use super::firm::{field, list, usd, word, words};
use super::{FA_BIN, FA_VERIFY_BIN, Scratch, short_tmp, write_file};

struct Reader {
    dir: Scratch,
    /// `<NAME>` on a page, and what it stands for.
    kept: BTreeMap<String, String>,
    /// Every command as typed, with the lines of its answer.
    said: Vec<(String, Vec<Json>)>,
}

impl Reader {
    fn new() -> Self {
        let dir = short_tmp("pages");
        eprintln!("[pages] {FA_BIN}, in {}", dir.display());
        Self {
            dir,
            kept: BTreeMap::new(),
            said: Vec::new(),
        }
    }

    /// `text` with every `<NAME>` replaced by the value kept under it.
    fn fill(&self, text: &str) -> String {
        let mut filled = String::new();
        let mut rest = text;
        while let Some((before, after)) = rest.split_once('<') {
            let (name, tail) = after
                .split_once('>')
                .unwrap_or_else(|| panic!("an open `<` in {text}"));
            let value = self
                .kept
                .get(name)
                .unwrap_or_else(|| panic!("no page says where <{name}> comes from: {text}"));
            filled.push_str(before);
            filled.push_str(value);
            rest = tail;
        }
        filled.push_str(rest);
        filled
    }

    /// Type one command. It must succeed, and `fa` must answer in lines that
    /// fit its published schema.
    fn command(&mut self, line: &str) -> Vec<Json> {
        let mut typed = words(line);
        let (mut program, has_schema) = match typed.remove(0).as_str() {
            "fa" => (Command::new(FA_BIN), true),
            "fa-verify" => (Command::new(FA_VERIFY_BIN), false),
            other => panic!("`{other}` is no program of this product: {line}"),
        };
        let output = program
            .args(typed)
            .arg("--json")
            .current_dir(&self.dir)
            .env("FA_BOOK", "book")
            .env_remove("FA_TOKEN")
            .env_remove("FA_KEYS")
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|problem| panic!("{line}: {problem}"));
        let printed = String::from_utf8(output.stdout).expect("UTF-8");
        eprintln!(
            "[pages {:>3}] exit={:?} :: {line}",
            self.said.len() + 1,
            output.status.code()
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{line}\n{printed}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let answers: Vec<Json> = printed
            .lines()
            .map(|answer| {
                if has_schema
                    && let Err(problem) = registry().expect("verbs.toml").check_line(answer)
                {
                    panic!("{line}: a line breaks its schema: {problem}");
                }
                json::parse(answer).unwrap_or_else(|_| panic!("{line}: not JSON: {answer}"))
            })
            .collect();
        assert!(!answers.is_empty(), "no answer: {line}");
        self.said.push((line.to_string(), answers.clone()));
        answers
    }

    /// The text of a page, as the program prints it.
    fn page(&mut self, name: &str) -> String {
        let answers = self.command(&format!("fa robot-docs bookkeeping {name}"));
        word(answers.last().expect("a page"), "text")
    }

    /// Do what a page shows, from top to bottom. Behind two spaces stands a
    /// command, or `file NAME:` with the file's lines behind four. Everything
    /// else is prose.
    fn follow(&mut self, page: &str) {
        let mut lines = page.lines().peekable();
        while let Some(line) = lines.next() {
            let Some(step) = line.strip_prefix("  ") else {
                continue;
            };
            if let Some(name) = step
                .strip_prefix("file ")
                .and_then(|name| name.strip_suffix(':'))
            {
                let mut body = String::new();
                while let Some(text) = lines
                    .peek()
                    .copied()
                    .and_then(|line| line.strip_prefix("    "))
                {
                    body.push_str(&self.fill(text));
                    body.push('\n');
                    lines.next();
                }
                assert!(!body.is_empty(), "the page shows nothing for {name}");
                write_file(&self.dir, name, &body);
            } else if step.starts_with("fa ") || step.starts_with("fa-verify ") {
                let mut typed = step.to_string();
                while let Some(open) = typed.strip_suffix('\\') {
                    let more = lines.next().unwrap_or_else(|| panic!("no end: {step}"));
                    typed = format!("{open}{}", more.trim_start());
                }
                let (command, note) = typed.split_once("  # ").unwrap_or((typed.as_str(), ""));
                self.step(command, note);
            }
        }
    }

    /// One command and the note behind it, which says what to keep of the
    /// answer or which commands of the answer to run.
    fn step(&mut self, command: &str, note: &str) {
        let command = self.fill(command);
        let answers = self.command(&command);
        if let Some(path) = note.strip_prefix("run every ") {
            let (rows, key) = path.split_once("[].").expect("LIST[].FIELD");
            let last = answers.last().expect("an answer");
            assert!(!list(last, rows).is_empty(), "{command}: no {rows}");
            for row in list(last, rows) {
                self.command(&word(row, key));
            }
        } else if !note.is_empty() {
            for keep in note.split(", ") {
                let (path, name) = keep
                    .strip_suffix('>')
                    .and_then(|keep| keep.split_once(" is <"))
                    .unwrap_or_else(|| panic!("{command}: a note nobody can follow: {note}"));
                let value = find(&answers, path)
                    .unwrap_or_else(|| panic!("{command}: the answer has no {path}"));
                self.kept.insert(name.to_string(), value);
            }
        }
    }

    /// The `rows` that the last command which starts like this answered. A
    /// certified report comes before the line about its certificate.
    fn answer(&self, command: &str, rows: &str) -> &[Json] {
        let (_, lines) = self
            .said
            .iter()
            .rev()
            .find(|(typed, _)| typed.starts_with(command))
            .unwrap_or_else(|| panic!("the pages never run {command}"));
        lines
            .iter()
            .find_map(|line| field(line, rows).as_arr())
            .unwrap_or_else(|| panic!("{command}: no {rows}"))
    }

    /// The amounts in an income statement's row for net income.
    fn earned(&self, command: &str) -> Vec<String> {
        let row = self
            .answer(command, "lines")
            .iter()
            .find(|row| word(row, "code") == "net_income")
            .unwrap_or_else(|| panic!("{command}: no net income"));
        list(row, "amounts")
            .iter()
            .map(|amount| amount.as_str().expect("an amount").to_string())
            .collect()
    }

    /// Each account and its balance in the last trial balance that starts so.
    fn balances(&self, command: &str) -> Vec<(String, String)> {
        self.answer(command, "rows")
            .iter()
            .map(|row| (word(row, "code"), word(row, "net")))
            .collect()
    }

    /// An account's balance in the last trial balance of January.
    fn balance(&self, account: &str) -> String {
        self.balances("fa tb --period FY2026-P01")
            .into_iter()
            .find(|(code, _)| code == account)
            .map_or_else(|| usd(0), |(_, net)| net)
    }
}

/// The value at `path` in the last line that has it: in its data, or in the
/// envelope around them.
fn find(answers: &[Json], path: &str) -> Option<String> {
    answers.iter().rev().find_map(|answer| {
        let mut path = path.split('.');
        let first = field(answer, path.next()?);
        match path.try_fold(first, |value, key| value.get(key))? {
            Json::Null => None,
            value => Some(
                value
                    .as_str()
                    .map_or_else(|| value.render(), str::to_string),
            ),
        }
    })
}

/// Cents as a page writes them: `10,048.00`.
fn on_paper(cents: i64) -> String {
    let (whole, part) = (cents / 100, cents % 100);
    if whole < 1_000 {
        format!("{whole}.{part:02}")
    } else {
        format!("{},{:03}.{part:02}", whole / 1_000, whole % 1_000)
    }
}

pub(super) fn run_as_printed() {
    let mut reader = Reader::new();
    let month = reader.page("month");
    reader.follow(&month);

    let checking = 10_000_00 - 900_00 + 2_160_00 - 1_200_00 - 12_00;
    let earned = 2_000_00 - 900_00 - 1_200_00 / 24 - 85_00 - 12_00;
    assert_eq!(reader.balance("1010"), usd(checking));
    assert_eq!(
        reader.earned("fa statement income-statement --for FY2026-P01 --certify"),
        [usd(earned)]
    );
    for account in ["1200", "2000"] {
        let items = reader.answer(&format!("fa open-items --account {account}"), "items");
        assert!(!items.is_empty(), "{account} lists what was settled");
        for item in items {
            assert_eq!(word(item, "open"), usd(0), "{}", item.render());
        }
    }
    for figure in [checking, earned] {
        assert!(month.contains(&on_paper(figure)), "{}", on_paper(figure));
    }

    let correct = reader.page("correct");
    reader.follow(&correct);
    let reported = earned - 140_00 - 45_00;
    let right = reported - 200_00;
    let lender = "fa statement income-statement --for FY2026-P01 --as-issued-to lender";
    let current = "fa statement income-statement --for FY2026-P01 --as-currently-stated";
    assert_eq!(reader.earned(lender), [usd(reported)]);
    assert_eq!(reader.earned(current), [usd(right)]);
    for figure in [reported, right] {
        assert!(correct.contains(&on_paper(figure)), "{}", on_paper(figure));
    }
    // The fee moved, and no money with it.
    reader.command("fa tb --period FY2026-P01");
    assert_eq!(
        [
            reader.balance("6800"),
            reader.balance("6400"),
            reader.balance("1010")
        ],
        [usd(0), usd(12_00), usd(checking)]
    );
    // Both pages in full: a page whose commands no longer look like commands
    // would otherwise pass by running nothing.
    assert!(reader.said.len() > 90, "{} commands", reader.said.len());
}

/// The books of another program come here on both ways of the page (fa-1lnf).
pub(super) fn move_in_as_printed() {
    let mut reader = Reader::new();
    let page = reader.page("move");
    reader.follow(&page);

    let old_books = [
        ("1010", 8_000_00),
        ("1200", 900_00 + 600_00),
        ("1510", 2_400_00),
        ("1590", -2_400_00 / 24 * 6),
        ("2000", -700_00),
        ("3000", -10_600_00),
    ];
    assert_eq!(old_books.iter().map(|(_, cents)| cents).sum::<i64>(), 0);
    for (account, cents) in old_books {
        let line = page
            .lines()
            .find(|line| line.starts_with(&format!("    {account} ")))
            .unwrap_or_else(|| panic!("the old trial balance has no {account}"));
        let shown = on_paper(cents.abs());
        assert!(line.contains(&shown), "{shown} is not in: {line}");
    }
    let brought = old_books.map(|(account, cents)| (account.to_string(), usd(cents)));
    for command in [
        "fa tb --period FY2025-P12",
        "fa tb --book signed --period FY2026-OPEN",
    ] {
        assert_eq!(reader.balances(command), brought, "{command}");
    }

    // January: one old invoice is paid, the lathe loses a month of the 18 left,
    // and the bank has no line without its entry.
    reader.command("fa tb --period FY2026-P01");
    for (account, cents) in [
        ("1010", 8_000_00 + 900_00),
        ("1200", 600_00),
        ("1590", -600_00 - 1_800_00 / 18),
        ("6700", 1_800_00 / 18),
    ] {
        assert_eq!(reader.balance(account), usd(cents), "{account}");
    }
    reader.command("fa open-items --account 1200");
    let open: Vec<String> = reader
        .answer("fa open-items --account 1200", "items")
        .iter()
        .map(|item| word(item, "open"))
        .filter(|open| *open != usd(0))
        .collect();
    assert_eq!(open, [usd(600_00)]);
    let (_, bank) = reader
        .said
        .iter()
        .find(|(typed, _)| typed.starts_with("fa bank status"))
        .expect("the page looks at the bank account");
    assert_eq!(find(bank, "remaining_lines").as_deref(), Some("0"));
    assert!(reader.said.len() > 55, "{} commands", reader.said.len());
}

/// A year is closed and the next one begins with its balances (fa-qk45).
pub(super) fn close_the_year_as_printed() {
    let mut reader = Reader::new();
    let page = reader.page("year");
    reader.follow(&page);

    let (sales, rent, supplies, fee) =
        (48_000_00 + 4_500_00, 13_200_00 + 1_200_00, 2_400_00, 350_00);
    let profit = sales - rent - supplies - fee;
    let checking = 29_400_00 + 4_500_00 - 1_200_00;
    let equity = 6_000_00 - 9_000_00 + profit;
    assert_eq!(checking, equity + fee);
    // The closing entry leaves the profit in 3200 and nothing in the accounts
    // that it came from. January begins with exactly that.
    let closed = [
        ("1010", checking),
        ("2200", -fee),
        ("3000", -6_000_00),
        ("3200", -profit),
        ("3300", 9_000_00),
        ("4000", 0),
        ("6000", 0),
        ("6400", 0),
        ("6500", 0),
    ]
    .map(|(account, cents)| (account.to_string(), usd(cents)));
    for command in ["fa tb --period FY2026-CLOSE", "fa tb --period FY2027-P01"] {
        assert_eq!(reader.balances(command), closed, "{command}");
    }
    let income = "fa statement income-statement --for FY2026";
    assert_eq!(reader.earned(income), [usd(profit)]);
    for figure in [profit, equity, checking] {
        assert!(page.contains(&on_paper(figure)), "{}", on_paper(figure));
    }
    assert!(reader.said.len() > 30, "{} commands", reader.said.len());
}

/// The page's table against the two registries that the kernel asks.
pub(super) fn table_matches_the_registries() {
    let classes = EntryClasses::embedded().expect("entry_classes.toml");
    let matrix = Admissibility::embedded(&classes).expect("admissibility.toml");
    let sod = SodPolicy::embedded(&classes, &matrix).expect("sod_policy.toml");
    let people = |class: &str, state: Option<PeriodState>, transition: Option<&str>| {
        sod.requirement(&SodKey {
            class: class.to_string(),
            state,
            disposition: None,
            transition: transition.map(str::to_string),
        })
        .1
        .approvers
    };
    // How many others one entry of `class` needs in a month of this state. An
    // entry that belongs to a case also needs the people who approve the case.
    let entry = |class: &str, state: PeriodState| {
        let of_case = match class {
            "Revision" | "Restatement" => people("CaseControl", None, Some("Approve")),
            _ => 0,
        };
        let matrix = match matrix.decide(class, state)? {
            Decision::Refuse => return None,
            Decision::Admit => 0,
            Decision::With { approvals, .. } => *approvals,
        };
        Some(matrix.max(people(class, Some(state), None)).max(of_case))
    };
    let reopen = |state: PeriodState| {
        let key = SodKey {
            class: "PeriodControl".to_string(),
            state: Some(state),
            disposition: None,
            transition: Some("Reopen".to_string()),
        };
        sod.rule(&key).map(|rule| rule.requirement.approvers)
    };

    let page = Reader::new().page("correct");
    let table: Vec<&str> = page
        .lines()
        .skip_while(|line| !line.starts_with("The way "))
        .skip(1)
        .take_while(|line| !line.is_empty())
        .collect();
    // A replacement is two entries: the reversal and the corrected one.
    let ways: [(&str, &[&str]); 7] = [
        ("fa reverse", &["Reversal"]),
        ("fa replace", &["Reversal", "Replacement"]),
        ("fa reclass", &["Reclassification"]),
        ("class Adjusting", &["Adjusting"]),
        ("class Revision", &["Revision"]),
        ("class Restatement", &["Restatement"]),
        ("fa period reopen", &[]),
    ];
    assert_eq!(table.len(), ways.len(), "{table:#?}");
    for (line, (way, classes)) in table.iter().zip(ways) {
        assert!(line.contains(way), "{way} is not in: {line}");
        let mut expected = Vec::new();
        for state in [
            PeriodState::Open,
            PeriodState::SoftClosed,
            PeriodState::Closed,
            PeriodState::Locked,
        ] {
            let needed = if classes.is_empty() {
                reopen(state)
            } else {
                classes
                    .iter()
                    .map(|class| entry(class, state))
                    .collect::<Option<Vec<u8>>>()
                    .and_then(|counts| counts.into_iter().max())
            };
            expected.push(needed.map_or("-".to_string(), |count| count.to_string()));
        }
        let mut printed: Vec<&str> = line.split_whitespace().rev().take(4).collect();
        printed.reverse();
        assert_eq!(printed, expected, "{line}");
    }
}
