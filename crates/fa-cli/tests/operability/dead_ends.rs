//! The search for dead ends on the real program (`fa-r8zg.49`).
//!
//! From every state the ledger accepts, each required task has to succeed, or
//! be refused with advice that leads to its success. `dead_ends.txt` holds the
//! states, as short runs of commands called shapes, and the tasks. The shapes
//! are dealt into books, every book is asked for the tasks, and a refusal is
//! answered with the command it gives and nothing else. Where that command only
//! prepares a change, the commands the prepared review prints complete it. A
//! book that gets stuck is reduced to the shapes it takes, and printed as a
//! script.
//!
//! What advice may leave open is in a fixed kit: a paper for an `<oid>`, a
//! reviewer who signs an `fa approve`, and the equity account a year closes to
//! where nothing in the book decides it. The kit never skips a check: advice
//! that names a flag which does is itself a dead end.
//!
//! `registries/known_dead_ends.toml` lists the dead ends still waiting for
//! their repair. Each one is tried too, and has to be there still.
//!
//! A command that only prepares a change leaves its caller half way as well.
//! Every such command of the program is run once, and the change it prepared is
//! recorded by the commands its answer names and no others (`fa-qcb8`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fa_cli::json::{self, Json};
use fa_registry::known_dead_ends::KnownDeadEndsRegistry;

use super::firm::{field, list, word, words};
use super::{FA_BIN, FA_VERIFY_BIN, short_tmp, write_file};

/// The gate's size: this many books of this many shapes. A longer campaign
/// sets `FA_DEAD_END_BOOKS`, and `FA_DEAD_END_SEED` for other neighbours; its
/// time budget grows with the number of books.
const BOOKS: u64 = 60;
const SHAPES_PER_BOOK: usize = 6;
const BUDGET: Duration = Duration::from_secs(45 * 60);
const THREADS: usize = 4;

/// Flags that get past a check instead of meeting it.
const SKIPS_A_CHECK: [&str; 3] = [
    "--allow-duplicate",
    "--allow-existing-breach",
    "--accept-waiting",
];

struct Section {
    name: String,
    lines: Vec<String>,
    /// Asked of every book, not of every third one.
    always: bool,
}

impl Section {
    /// The event a `review` section's last line answers with.
    fn event(&self) -> &str {
        self.name.split(' ').next().unwrap_or_default()
    }
}

/// `dead_ends.txt`, by section.
struct Script {
    base: Vec<String>,
    shapes: Vec<Section>,
    tasks: Vec<Section>,
    reviews: Vec<Section>,
}

fn script() -> &'static Script {
    static SCRIPT: OnceLock<Script> = OnceLock::new();
    SCRIPT.get_or_init(|| read(include_str!("dead_ends.txt")))
}

fn read(text: &str) -> Script {
    let mut script = Script {
        base: Vec::new(),
        shapes: Vec::new(),
        tasks: Vec::new(),
        reviews: Vec::new(),
    };
    let mut kind = "";
    let mut line = String::new();
    for part in text.lines() {
        if part.starts_with('#') || part.trim().is_empty() {
            continue;
        }
        if !part.starts_with(' ') {
            let name;
            (kind, name) = part.split_once(' ').unwrap_or((part, ""));
            let section = Section {
                name: name.to_string(),
                lines: Vec::new(),
                always: kind == "task",
            };
            match kind {
                "base" => {}
                "shape" => script.shapes.push(section),
                "task" | "sometimes" => script.tasks.push(section),
                "review" => script.reviews.push(section),
                _ => panic!("no such section: {part}"),
            }
            continue;
        }
        line.push_str(part.trim());
        if line.ends_with('\\') {
            line.pop();
            continue;
        }
        let into = match kind {
            "base" => &mut script.base,
            "shape" => &mut script.shapes.last_mut().expect("a shape").lines,
            "review" => &mut script.reviews.last_mut().expect("a review").lines,
            _ => &mut script.tasks.last_mut().expect("a task").lines,
        };
        into.push(std::mem::take(&mut line));
    }
    script
}

fn register() -> &'static KnownDeadEndsRegistry {
    static REGISTER: OnceLock<KnownDeadEndsRegistry> = OnceLock::new();
    REGISTER.get_or_init(|| KnownDeadEndsRegistry::embedded().expect("known_dead_ends.toml"))
}

/// The most commands the register allows for one goal of `task`.
fn most_steps(task: &str) -> usize {
    let steps = register()
        .required_tasks
        .iter()
        .find(|row| row.id == task)
        .unwrap_or_else(|| panic!("the register has no required task {task}"))
        .max_steps;
    usize::try_from(steps).expect("a small number")
}

/// Where a book got stuck, and what was tried.
#[derive(Clone, Debug)]
struct DeadEnd {
    task: String,
    why: &'static str,
    refusal: String,
    trail: Vec<String>,
}

impl DeadEnd {
    fn is_like(&self, other: &Self) -> bool {
        (&self.task, self.why, &self.refusal) == (&other.task, other.why, &other.refusal)
    }
}

/// A refusal put in front of the program, to see the search find it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Planted {
    /// It gives no command.
    Silent,
    /// Its command runs and changes nothing.
    Circular,
    /// Its command does not exist.
    Invented,
    /// Its command never leads anywhere, though it says something new each time.
    Endless,
    /// Its command helps.
    Helpful,
}

#[derive(Clone, Debug)]
struct Plant {
    kind: Planted,
    /// It appears only in a book that holds both shapes.
    needs: [&'static str; 2],
    told: usize,
    over: bool,
}

impl Plant {
    fn answer(&mut self, holds: &[&str], command: &[String]) -> Option<(i32, Vec<Json>)> {
        if self.kind == Planted::Helpful && *command == ["sweep", "now"] {
            self.over = true;
        }
        if self.over
            || *command != ["period", "soft-close", "FY2025-P01"]
            || !self.needs.iter().all(|shape| holds.contains(shape))
        {
            return None;
        }
        self.told += 1;
        let command = match self.kind {
            Planted::Silent => "null",
            Planted::Circular | Planted::Endless => r#"["period","list"]"#,
            Planted::Invented => r#"["period","unstick","FY2025-P01"]"#,
            Planted::Helpful => r#"["sweep","now"]"#,
        };
        let count = if self.kind == Planted::Endless {
            self.told
        } else {
            1
        };
        let line = format!(
            r#"{{"data":{{"refusal_id":"planted","message":"planted {count}","refusal":{{"fix":{{"argv":{command}}}}}}}}}"#
        );
        Some((7, vec![json::parse(&line).expect("JSON")]))
    }
}

/// One book in a directory of its own, driven by command lines.
#[derive(Clone)]
struct Book {
    dir: PathBuf,
    /// What `$name` stands for.
    kept: BTreeMap<String, String>,
    /// What `undo` reverses.
    entries: Vec<String>,
    /// The shapes this book took in whole.
    holds: Vec<&'static str>,
    /// What it refused of the others.
    declined: Vec<String>,
    /// The tasks it finished, with the commands taken from advice.
    finished: Vec<(&'static str, usize)>,
    advice: usize,
    plant: Option<Plant>,
}

impl Book {
    /// The book of the `base` section, made once for both tests.
    fn base() -> &'static Self {
        static BASE: OnceLock<Book> = OnceLock::new();
        BASE.get_or_init(|| {
            let mut book = Self {
                dir: short_tmp("ends-base"),
                kept: BTreeMap::new(),
                entries: Vec::new(),
                holds: Vec::new(),
                declined: Vec::new(),
                finished: Vec::new(),
                advice: 0,
                plant: None,
            };
            for line in &script().base {
                if let Err(end) = book.line(None, line) {
                    panic!("the base book refuses `{line}`: {:#?}", end.trail);
                }
            }
            book.entries.clear();
            book
        })
    }

    fn copy_of_base() -> Self {
        let mut book = Self::base().clone();
        book.dir = short_tmp("ends");
        copy(&Self::base().dir, &book.dir);
        book
    }

    /// A copy of the base book that takes in `shapes`, then is asked for
    /// `tasks`, up to the first one that gets stuck.
    fn keep(
        shapes: &[&'static str],
        tasks: &[&'static Section],
        plant: Option<&Plant>,
    ) -> (Self, Option<DeadEnd>) {
        let mut book = Self::copy_of_base();
        book.plant = plant.cloned();
        for &name in shapes {
            let shape = script()
                .shapes
                .iter()
                .find(|shape| shape.name == name)
                .unwrap_or_else(|| panic!("dead_ends.txt has no shape {name}"));
            // Beside others a shape may be refused half way. What it did until
            // then is a state the ledger accepts, too.
            match shape
                .lines
                .iter()
                .try_for_each(|line| book.line(None, line))
            {
                Ok(()) => book.holds.push(name),
                Err(end) => book
                    .declined
                    .push(format!("{name}: {}", end.trail.join(" "))),
            }
        }
        for task in tasks {
            book.advice = 0;
            for line in &task.lines {
                if let Err(end) = book.line(Some(&task.name), line) {
                    return (book, Some(end));
                }
            }
            book.finished.push((task.name.as_str(), book.advice));
        }
        (book, None)
    }

    /// Run one command: its exit code and the robot lines it printed.
    fn run(&mut self, command: &[String]) -> (i32, Vec<Json>) {
        if let Some(plant) = &mut self.plant
            && let Some(answer) = plant.answer(&self.holds, command)
        {
            return answer;
        }
        let output = Command::new(FA_BIN)
            .args(["--book", "book"])
            .args(command)
            .arg("--json")
            .current_dir(&self.dir)
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .env_remove("FA_KEYS")
            .stdin(Stdio::null())
            .output()
            .expect("run fa");
        let code = output.status.code().unwrap_or(-1);
        // A crash, or a machine without room, says nothing about the ledger.
        assert!(
            [0, 2, 3, 5, 6, 7, 8].contains(&code),
            "exit {code} from fa {}: {}",
            command.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        let lines = String::from_utf8(output.stdout)
            .expect("UTF-8")
            .lines()
            .map(|line| json::parse(line).unwrap_or_else(|_| panic!("not JSON: {line}")))
            .collect();
        (code, lines)
    }

    /// Run `goal`. For a task, do what each refusal says to do until the goal
    /// is accepted; anywhere else a refusal ends it.
    fn reach(&mut self, task: Option<&str>, goal: Vec<String>) -> Result<Vec<Json>, DeadEnd> {
        let most = task.map_or(1, most_steps);
        let mut todo = vec![goal];
        let mut told = BTreeSet::new();
        let mut trail = Vec::new();
        loop {
            let command = todo.last().expect("the goal stays until it is met").clone();
            let (code, lines) = self.run(&command);
            let last = lines.last().cloned().unwrap_or(Json::Null);
            let said = |key: &str| field(&last, key).as_str().unwrap_or("-").to_string();
            let step = format!(
                "exit {code} {} fa {}{}",
                said("refusal_id"),
                command.join(" "),
                if code == 0 {
                    String::new()
                } else {
                    format!("\n    {}\n    fix: {}", said("message"), said("fix"))
                }
            );
            eprintln!(
                "[dead ends] {:?} task={} step={} {step}",
                self.holds,
                task.unwrap_or("-"),
                trail.len() + 1
            );
            trail.push(step);
            if code == 0 {
                todo.pop();
                if todo.is_empty() {
                    self.advice += trail.len() - 1;
                    return Ok(lines);
                }
            }
            let next = if code == 0 {
                Self::complete(&mut todo, &last)
            } else if !told.insert((command.clone(), said("message"))) {
                Err("the same refusal came again")
            } else {
                self.follow(&mut todo, field(field(&last, "refusal"), "fix"))
            };
            let why = match next {
                Err(why) => why,
                Ok(()) if trail.len() == most => "it takes more steps than the register allows",
                Ok(()) => continue,
            };
            return Err(DeadEnd {
                task: task.unwrap_or("-").to_string(),
                why,
                refusal: said("refusal_id"),
                trail,
            });
        }
    }

    /// Put what a refusal advises on top of `todo`, its blanks filled from the
    /// kit.
    fn follow(&self, todo: &mut Vec<Vec<String>>, fix: &Json) -> Result<(), &'static str> {
        let texts = |key: &str| -> Vec<String> {
            list(fix, key)
                .iter()
                .filter_map(Json::as_str)
                .filter(|word| *word != "--json")
                .map(str::to_string)
                .collect()
        };
        let (flags, command) = (texts("rerun_with"), texts("argv"));
        let mut next = if !flags.is_empty() {
            // The same command with more to it takes the refused one's place.
            let mut again = todo.pop().unwrap_or_default();
            again.extend(flags);
            again
        } else if command.is_empty() {
            self.decided(field(fix, "text").as_str().unwrap_or_default())
                .unwrap_or_default()
        } else {
            command
        };
        if next.is_empty() {
            return Err("the refusal gives no command");
        }
        if next
            .iter()
            .any(|word| SKIPS_A_CHECK.contains(&word.as_str()))
        {
            return Err("the advice skips a check");
        }
        for word in &mut next {
            // `<oid>`, or `D:<oid>`
            if let Some((before, blank)) = word.split_once('<') {
                if !["oid", "evidence", "document"]
                    .iter()
                    .any(|paper| blank.contains(paper))
                {
                    return Err("the advice leaves a blank");
                }
                *word = format!("{before}{}", self.kept["evidence"]);
            }
        }
        if next[0] == "approve" && !next.iter().any(|word| word == "--sign-key") {
            next.extend(words("--as controller --sign-key controller.key"));
        }
        todo.push(next);
        Ok(())
    }

    /// Put on top of `todo` what an advised command leaves to be done. A change
    /// that needs approval is only prepared by it, and the prepared review
    /// names the commands that complete it. The reviewer signs; the approval
    /// goes where the command that records the change left it open.
    fn complete(todo: &mut Vec<Vec<String>>, said: &Json) -> Result<(), &'static str> {
        if let Some(approval) = field(said, "approval_vid").as_str() {
            for word in todo.iter_mut().flatten() {
                if word == "<approval-vid>" {
                    *word = approval.to_string();
                }
            }
        }
        if *field(said, "review_digest") == Json::Null {
            return Ok(());
        }
        let mut steps = next_steps(said);
        // An approval named after the command that records the change is only
        // for a book whose policy asks for one.
        if let Some(record) = steps.iter().position(|(step, _)| !is_approval(step)) {
            steps.truncate(record + 1);
        }
        for (mut next, _) in steps.into_iter().rev() {
            sign_as(&mut next, "controller");
            if next
                .iter()
                .any(|word| SKIPS_A_CHECK.contains(&word.as_str()))
            {
                return Err("the advice skips a check");
            }
            todo.push(next);
        }
        Ok(())
    }

    /// The number of the book's newest record.
    fn head(&mut self) -> i128 {
        let (_, lines) = self.run(&words("period list"));
        let last = lines.last().expect("an answer");
        match field(field(last, "coordinate"), "known_at") {
            Json::Int(sequence) => *sequence,
            _ => panic!("no known_at in {}", last.render()),
        }
    }

    /// Run one command of the review `case`: its exit code and its answer.
    fn do_step(&mut self, case: &str, step: &[String]) -> (i32, Json) {
        let (code, lines) = self.run(step);
        let said = lines.last().cloned().unwrap_or(Json::Null);
        eprintln!(
            "[reviews] {case}: exit {code} {} fa {:.300}",
            field(&said, "refusal_id").as_str().unwrap_or("-"),
            step.join(" ")
        );
        (code, said)
    }

    /// Do the lines of `case`. The last one prepares its change, and is given
    /// `how` besides. The answer; preparing wrote nothing.
    fn prepare(&mut self, case: &Section, how: &[&str]) -> Json {
        let (last, before) = case.lines.split_last().expect("a review has lines");
        for line in before {
            if let Err(end) = self.line(None, line) {
                panic!("{}: {:#?}", case.name, end.trail);
            }
        }
        let command = last
            .strip_prefix("prepare ")
            .unwrap_or_else(|| panic!("{}: the last line has to prepare the change", case.name));
        let mut command = words(&self.fill(command));
        command.extend(how.iter().map(|word| (*word).to_string()));
        let head = self.head();
        let (code, said) = self.do_step(&case.name, &command);
        assert_eq!(code, 0, "{}: {}", case.name, said.render());
        assert_eq!(field(&said, "event").as_str(), Some(case.event()));
        assert_eq!(self.head(), head, "{}: preparing wrote", case.name);
        said
    }

    /// Record a prepared change by the commands its answer names. An approval
    /// named after the recording command is given only when that is refused for
    /// want of one, by one reviewer after the other.
    fn record(&mut self, case: &str, prepared: &Json) {
        let mut steps = next_steps(prepared);
        for (step, why) in &mut steps {
            assert!(!why.is_empty(), "{case}: fa {}", step.join(" "));
            for word in step {
                match word.as_str() {
                    // Without a file, the answer itself carries the review.
                    "<bytes>" => *word = super::firm::word(prepared, "bytes"),
                    "<scenario>" => *word = "the-case".to_string(),
                    _ => {}
                }
            }
        }
        let recording = steps
            .iter()
            .rposition(|(step, _)| !is_approval(step))
            .unwrap_or_else(|| panic!("{case}: no command records it: {}", prepared.render()));
        let if_asked = steps.split_off(recording + 1);
        let (mut record, _) = steps.pop().expect("the recording command");
        for (mut step, _) in steps {
            sign_as(&mut step, "controller");
            let (code, said) = self.do_step(case, &step);
            assert_eq!(code, 0, "{case}: {}", said.render());
            if is_approval(&step) {
                let approval = super::firm::word(&said, "approval_vid");
                for word in &mut record {
                    if word == "<approval-vid>" {
                        word.clone_from(&approval);
                    }
                }
            }
        }
        let mut reviewers = ["controller", "partner"].into_iter();
        loop {
            let head = self.head();
            let (code, said) = self.do_step(case, &record);
            if code == 0 {
                assert!(self.head() > head, "{case}: {}", said.render());
                return;
            }
            assert_eq!(self.head(), head, "{case}: a refusal wrote");
            assert_eq!(
                field(&said, "refusal_id").as_str(),
                Some("FA-REF-012"),
                "{case}: {}",
                said.render()
            );
            assert!(!if_asked.is_empty(), "{case}: no approval is named");
            let reviewer = reviewers
                .next()
                .unwrap_or_else(|| panic!("{case}: two approvals of each part are not enough"));
            for (step, why) in &if_asked {
                let mut step = step.clone();
                sign_as(&mut step, reviewer);
                let (code, said) = self.do_step(case, &step);
                assert_eq!(code, 0, "{case}: {}", said.render());
                // What the step is for says which flag takes its approval.
                let flag = why
                    .split_whitespace()
                    .find(|word| word.starts_with("--"))
                    .unwrap_or_else(|| panic!("{case}: no flag in `{why}`"));
                record.extend([flag.to_string(), super::firm::word(&said, "approval_vid")]);
            }
        }
    }

    /// The first command of `text` that leaves a blank only the bookkeeper can
    /// fill, with what `dead_ends.txt` says they decide:
    /// `let decide_equity_code=3100` answers `<equity-code>`.
    fn decided(&self, text: &str) -> Option<Vec<String>> {
        let mut rest = text
            .split('`')
            .skip(1)
            .step_by(2)
            .find_map(|span| span.strip_prefix("fa ").filter(|line| line.contains('<')))?;
        let mut command = String::new();
        while let Some((before, after)) = rest.split_once('<') {
            let (blank, after) = after.split_once('>')?;
            command.push_str(before);
            command.push_str(
                self.kept
                    .get(&format!("decide_{}", blank.replace('-', "_")))?,
            );
            rest = after;
        }
        command.push_str(rest);
        Some(words(&command))
    }

    /// Do one line of `dead_ends.txt`, whose head explains the language.
    fn line(&mut self, task: Option<&str>, line: &str) -> Result<(), DeadEnd> {
        let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
        match verb {
            "fa" => {
                let (command, names) = rest.split_once(" -> ").unwrap_or((rest, ""));
                let command = words(&self.fill(command));
                let lines = self.reach(task, command)?;
                for name in names
                    .split(',')
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                {
                    self.keep_field(task, &lines, name)?;
                }
            }
            "post" => {
                let (key, intent) = intent(rest);
                write_file(&self.dir, &format!("{key}.json"), &self.fill(&intent));
                self.line(task, &format!("fa post --intent {key}.json -> entry=vid"))?;
            }
            "sign" => {
                let mut votes = String::new();
                for who in ["controller", "partner"] {
                    self.line(
                        task,
                        &format!(
                            "fa approve --proposal {rest} --as {who} --sign-key {who}.key -> approval_vid"
                        ),
                    )?;
                    votes = format!("{votes} --approval {}", self.kept["approval_vid"]);
                }
                self.kept.insert("votes".to_string(), votes);
            }
            "undo" => {
                for entry in self.entries.clone().iter().rev() {
                    self.line(task, &format!("fa reverse {entry} --reason DataEntryError"))?;
                }
            }
            "match" => self.match_lines(task, &self.fill(rest))?,
            "check" => {
                let output = Command::new(FA_VERIFY_BIN)
                    .args(words(&self.fill(rest)))
                    .current_dir(&self.dir)
                    .output()
                    .expect("run fa-verify");
                if !output.status.success() {
                    return Err(DeadEnd {
                        task: task.unwrap_or("-").to_string(),
                        why: "fa-verify refuses what the book produced",
                        refusal: String::new(),
                        trail: vec![
                            format!("fa-verify {rest}: {}", output.status),
                            String::from_utf8_lossy(&output.stdout).into_owned(),
                            String::from_utf8_lossy(&output.stderr).into_owned(),
                        ],
                    });
                }
            }
            "file" => {
                let (name, text) = rest.split_once(": ").expect("file NAME: TEXT");
                let text = self.fill(text).replace("\\n", "\n");
                write_file(&self.dir, name, &text);
            }
            "let" => {
                let (name, value) = rest.split_once('=').expect("let NAME=VALUE");
                self.kept.insert(name.to_string(), self.fill(value));
            }
            _ => panic!("not a line of dead_ends.txt: {line}"),
        }
        Ok(())
    }

    /// Match every open line of a bank import by the commands the program
    /// prints: an exact match is confirmed. For any other line there has to be
    /// one selection to propose, which the reviewer then confirms.
    fn match_lines(&mut self, task: Option<&str>, import: &str) -> Result<(), DeadEnd> {
        // A printed command quotes with `"`, and `words` reads only `'`.
        let typed = |printed: &str| {
            let command = printed
                .replace("<why this cash explains the line>", "the deposit slip")
                .replace("<confirmer>", "controller")
                .replace('"', "'");
            let mut typed = words(command.strip_prefix("fa ").unwrap_or(&command));
            typed.retain(|word| word != "--json");
            typed
        };
        let said = self.reach(
            task,
            words(&format!(
                "bank match --import {import} --date-window 0 --grant privileged"
            )),
        )?;
        let report = said.last().cloned().unwrap_or(Json::Null);
        for line in list(&report, "proposals") {
            if ["confirmed", "occupied"]
                .map(Some)
                .contains(&field(line, "status").as_str())
            {
                continue;
            }
            if let Some(exact) = field(line, "confirmation_command").as_str() {
                self.reach(task, typed(exact))?;
                continue;
            }
            let offered = field(line, "suggestions");
            let ways: Vec<&str> = ["same_amount", "combinations"]
                .iter()
                .flat_map(|kind| list(offered, kind))
                .filter_map(|way| field(way, "proposal_command").as_str())
                .collect();
            let [way] = ways[..] else {
                return Err(DeadEnd {
                    task: task.unwrap_or("-").to_string(),
                    why: "the answer does not say how to go on",
                    refusal: String::new(),
                    trail: vec![
                        format!("{} ways to match this line", ways.len()),
                        line.render(),
                    ],
                });
            };
            let said = self.reach(task, typed(way))?;
            let recorded = said.last().cloned().unwrap_or(Json::Null);
            let confirm = word(field(&recorded, "proposal"), "confirmation_command");
            self.reach(task, typed(&confirm))?;
        }
        Ok(())
    }

    /// Keep `name=path` of an answer for later lines.
    fn keep_field(
        &mut self,
        task: Option<&str>,
        lines: &[Json],
        name: &str,
    ) -> Result<(), DeadEnd> {
        let (name, path) = name.split_once('=').unwrap_or((name, name));
        let at = |line: &Json| {
            path.split('.')
                .try_fold(line.get("data")?, |value, step| {
                    match step.parse::<usize>() {
                        Ok(index) => value.as_arr()?.get(index),
                        Err(_) => value.get(step),
                    }
                })
                .filter(|value| **value != Json::Null)
                .map(|value| {
                    value
                        .as_str()
                        .map_or_else(|| value.render(), str::to_string)
                })
        };
        let Some(value) = lines.iter().rev().find_map(at) else {
            return Err(DeadEnd {
                task: task.unwrap_or("-").to_string(),
                why: "the answer does not say how to go on",
                refusal: String::new(),
                trail: vec![
                    format!("no `{path}`"),
                    lines.last().map(Json::render).unwrap_or_default(),
                ],
            });
        };
        let value = value.strip_prefix("fa ").unwrap_or(&value).to_string();
        if name == "entry" {
            self.entries.push(value.clone());
        }
        self.kept.insert(name.to_string(), value);
        Ok(())
    }

    fn fill(&self, text: &str) -> String {
        let mut parts = text.split('$');
        let mut filled = parts.next().unwrap_or_default().to_string();
        for part in parts {
            let end = part
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(part.len());
            let (name, rest) = part.split_at(end);
            let value = self
                .kept
                .get(name)
                .unwrap_or_else(|| panic!("nothing is kept as `{name}`: {text}"));
            filled.push_str(value);
            filled.push_str(rest);
        }
        filled
    }

    /// Remove a book nobody has to look at.
    fn discard(self) {
        let _ = std::fs::remove_dir_all(self.dir);
    }
}

/// The commands an answer names next, and what each one is for.
fn next_steps(said: &Json) -> Vec<(Vec<String>, String)> {
    let text = |step: &Json, key| field(step, key).as_str().unwrap_or_default().to_string();
    list(said, "next_actions")
        .iter()
        .map(|step| {
            let command = text(step, "command");
            let mut command = words(command.strip_prefix("fa ").unwrap_or(&command));
            command.retain(|word| word != "--json");
            (command, text(step, "why"))
        })
        .collect()
}

fn is_approval(command: &[String]) -> bool {
    command.first().is_some_and(|word| word == "approve")
}

/// Fill in who signs, and with which key.
fn sign_as(command: &mut [String], who: &str) {
    for word in command {
        match word.as_str() {
            "<approver>" => *word = who.to_string(),
            "<key-file>" => *word = format!("{who}.key"),
            _ => {}
        }
    }
}

/// The key and the intent of a `post` line, its `$names` still open.
fn intent(line: &str) -> (&str, String) {
    let mut parts = line.split(" | ");
    let (key, day) = parts
        .next()
        .and_then(|head| head.split_once(' '))
        .expect("post KEY DAY");
    let legs: Vec<String> = parts
        .next()
        .expect("post KEY DAY | LEGS")
        .split("; ")
        .map(|leg| {
            let parts: Vec<&str> = leg.split_whitespace().collect();
            let [side, account, number, unit, tags @ ..] = parts.as_slice() else {
                panic!("not a leg: {leg}");
            };
            let mut entity = "MAIN";
            let mut more = String::new();
            let mut dimensions = Vec::new();
            for tag in tags {
                let (name, value) = tag.split_once('=').expect("name=value");
                match name {
                    "entity" => entity = value,
                    "party" | "memo" => more.push_str(&format!(r#","{name}":"{value}""#)),
                    _ => dimensions.push(format!(r#""{name}":"{value}""#)),
                }
            }
            if !dimensions.is_empty() {
                more.push_str(&format!(r#","dimensions":{{{}}}"#, dimensions.join(",")));
            }
            format!(
                r#"{{"side":"{side}","account":"{account}","amount":"{number} {unit}","entity":"{entity}"{more}}}"#
            )
        })
        .collect();
    let more = parts
        .next()
        .map(|more| format!(",{more}"))
        .unwrap_or_default();
    let intent = format!(
        r#"{{"effective_date":"{day}","idempotency_key":"{key}","evidence":["$evidence"],"description":"{key}","legs":[{}]{more}}}"#,
        legs.join(",")
    );
    (key, intent)
}

fn copy(from: &Path, to: &Path) {
    for item in std::fs::read_dir(from).expect("read a directory") {
        let item = item.expect("a directory entry");
        let target = to.join(item.file_name());
        if item.file_type().expect("a file type").is_dir() {
            std::fs::create_dir(&target).expect("make a directory");
            copy(&item.path(), &target);
        } else {
            std::fs::copy(item.path(), &target).expect("copy a file");
        }
    }
}

/// Leave out every shape without which the book still gets stuck like `end`.
fn reduce(
    shapes: &[&'static str],
    tasks: &[&'static Section],
    end: &DeadEnd,
    plant: Option<&Plant>,
) -> (Vec<&'static str>, usize) {
    let mut needed = shapes.to_vec();
    let mut entries = usize::MAX;
    for shape in shapes {
        let mut fewer = needed.clone();
        fewer.retain(|name| name != shape);
        let (book, found) = Book::keep(&fewer, tasks, plant);
        if found.is_some_and(|found| found.is_like(end)) {
            needed = fewer;
            entries = book.entries.len();
        }
        book.discard();
    }
    if entries == usize::MAX {
        let (book, _) = Book::keep(&needed, tasks, plant);
        entries = book.entries.len();
        book.discard();
    }
    (needed, entries)
}

/// True when the register says every book gets stuck in this task.
fn is_stuck_everywhere(task: &Section) -> bool {
    register()
        .known_dead_ends
        .iter()
        .any(|row| row.shape.is_none() && row.task == task.name)
}

/// The tasks a book is asked for on the way to `last`, and `last` itself.
fn tasks_up_to(last: &str) -> Vec<&'static Section> {
    let tasks = &script().tasks;
    let end = tasks
        .iter()
        .position(|task| task.name == last)
        .unwrap_or_else(|| panic!("dead_ends.txt has no task {last}"));
    let mut before: Vec<_> = tasks[..end]
        .iter()
        .filter(|task| task.always && !is_stuck_everywhere(task))
        .collect();
    before.push(&tasks[end]);
    before
}

/// A dead end as commands for `bash`, `fa`, `fa-verify` and `jq` in an empty
/// directory. A refusal is printed; what it advises is for the reader to type.
fn by_hand(shapes: &[&'static str], tasks: &[&'static Section]) -> String {
    let mut out = String::from(
        "run() { fa --book book \"$@\" --json > last.json || tail -n 1 last.json; }\n\
         kept() { tail -n 1 last.json | jq -r \".data.$1\" | sed 's/^fa //'; }\n",
    );
    let shapes = shapes.iter().flat_map(|name| {
        script()
            .shapes
            .iter()
            .filter(move |shape| shape.name == *name)
    });
    let sections = shapes.chain(tasks.iter().copied());
    let lines = script()
        .base
        .iter()
        .map(String::as_str)
        .chain(["let entries="])
        .chain(sections.flat_map(|section| section.lines.iter().map(String::as_str)));
    for line in lines {
        let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
        let text = match verb {
            "fa" => {
                let (command, names) = rest.split_once(" -> ").unwrap_or((rest, ""));
                let mut text = format!("run {command}\n");
                for name in names
                    .split(',')
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                {
                    let (name, path) = name.split_once('=').unwrap_or((name, name));
                    let path = path.replace(".0.", "[0].");
                    text.push_str(&format!("{name}=$(kept '{path}')\n"));
                    if name == "entry" {
                        text.push_str("entries=\"$entry $entries\"\n");
                    }
                }
                text
            }
            "post" => {
                let (key, intent) = intent(rest);
                format!(
                    "cat > {key}.json <<EOF\n{intent}\nEOF\nrun post --intent {key}.json\n\
                     entry=$(kept vid)\nentries=\"$entry $entries\"\n"
                )
            }
            "sign" => format!(
                "votes=\nfor who in controller partner; do\n  \
                 run approve --proposal {rest} --as $who --sign-key $who.key\n  \
                 votes=\"$votes --approval $(kept approval_vid)\"\ndone\n"
            ),
            "undo" => {
                "for entry in $entries; do run reverse $entry --reason DataEntryError; done\n"
                    .to_string()
            }
            // Which commands follow depends on the lines the answer shows.
            "match" => format!(
                "run bank match --import {rest} --date-window 0 --grant privileged\n\
                 jq '.data.proposals[] | .confirmation_command // .suggestions' last.json\n"
            ),
            "check" => format!("fa-verify {rest}\n"),
            "file" => {
                let (name, text) = rest.split_once(": ").expect("file NAME: TEXT");
                let text = text.replace("\\n", "\n");
                format!("cat > {name} <<EOF\n{}\nEOF\n", text.trim_end())
            }
            _ => format!("{rest}\n"),
        };
        out.push_str(&text);
    }
    out
}

/// Deal the shapes into `count` books, each round in another order.
fn deal(shapes: &[&'static str], count: usize, seed: u64) -> Vec<Vec<&'static str>> {
    let mut state = seed;
    let mut below = |end: usize| {
        // splitmix64
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^= mixed >> 31;
        usize::try_from(mixed % u64::try_from(end).expect("a small number")).expect("below `end`")
    };
    let mut books = Vec::new();
    while books.len() < count {
        let mut order = shapes.to_vec();
        for index in (1..order.len()).rev() {
            order.swap(index, below(index + 1));
        }
        books.extend(order.chunks(SHAPES_PER_BOOK).map(<[_]>::to_vec));
    }
    books.truncate(count);
    books
}

/// A book to keep, and what the register says of it.
struct Job {
    shapes: Vec<&'static str>,
    tasks: Vec<&'static Section>,
    /// The registered dead end it has to show, and the task that gets stuck.
    known: Option<(String, String)>,
}

fn number(variable: &str, otherwise: u64) -> u64 {
    std::env::var(variable).map_or(otherwise, |text| {
        text.parse()
            .unwrap_or_else(|_| panic!("{variable} is not a number: {text}"))
    })
}

/// The gate's books: all shapes in changing company, and each registered dead
/// end by itself.
fn jobs(register: &KnownDeadEndsRegistry) -> Vec<Job> {
    let known = &register.known_dead_ends;
    // What stops every book is tried once, by itself. A shape with a dead end
    // would hide what its neighbours do.
    let shapes: Vec<&'static str> = script()
        .shapes
        .iter()
        .map(|shape| shape.name.as_str())
        .filter(|name| known.iter().all(|row| row.shape.as_deref() != Some(*name)))
        .collect();
    let tasks: Vec<&'static Section> = script()
        .tasks
        .iter()
        .filter(|task| !is_stuck_everywhere(task))
        .collect();
    let count = usize::try_from(number("FA_DEAD_END_BOOKS", BOOKS)).expect("a number of books");
    let mut jobs: Vec<Job> = deal(&shapes, count, number("FA_DEAD_END_SEED", 0))
        .into_iter()
        .enumerate()
        .map(|(index, shapes)| Job {
            shapes,
            tasks: tasks
                .iter()
                .enumerate()
                .filter(|(place, task)| task.always || (index + place).is_multiple_of(3))
                .map(|(_, task)| *task)
                .collect(),
            known: None,
        })
        .collect();
    jobs.extend(known.iter().map(|row| {
        let shape = row.shape.as_deref().unwrap_or("plain");
        let shape = script()
            .shapes
            .iter()
            .find(|known| known.name == shape)
            .unwrap_or_else(|| panic!("{}: dead_ends.txt has no shape {shape}", row.id));
        Job {
            shapes: vec![shape.name.as_str()],
            tasks: tasks_up_to(&row.task),
            known: Some((row.id.clone(), row.task.clone())),
        }
    }));
    jobs
}

/// `required_tasks_succeed_by_following_the_refusals_own_fixes`.
pub fn finish_every_task() {
    let started = Instant::now();
    let register = register();
    let named: BTreeSet<&str> = script().tasks.iter().map(|task| &*task.name).collect();
    let required: BTreeSet<&str> = register.required_tasks.iter().map(|row| &*row.id).collect();
    assert_eq!(
        named, required,
        "dead_ends.txt and the register list the same tasks"
    );

    let jobs = jobs(register);
    let gates = number("FA_DEAD_END_BOOKS", BOOKS).div_ceil(BOOKS);
    let budget = BUDGET * u32::try_from(gates).expect("a number of books");
    let next = AtomicUsize::new(0);
    let books: Vec<(&Job, Book, Option<DeadEnd>)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| {
                    let mut kept = Vec::new();
                    while started.elapsed() < budget
                        && let Some(job) = jobs.get(next.fetch_add(1, Ordering::Relaxed))
                    {
                        let (book, end) = Book::keep(&job.shapes, &job.tasks, None);
                        kept.push((job, book, end));
                    }
                    kept
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("a worker"))
            .collect()
    });
    assert_eq!(
        books.len(),
        jobs.len(),
        "the budget of {}s ran out before every book was kept",
        budget.as_secs()
    );

    let mut wrong = Vec::new();
    let mut accepted = BTreeSet::new();
    let mut finished: BTreeMap<&str, [usize; 3]> = BTreeMap::new();
    for (job, book, end) in books {
        eprintln!(
            "[dead ends] kept {:?}, declined {:?}",
            book.holds, book.declined
        );
        accepted.extend(book.holds.iter().copied());
        for (task, advice) in &book.finished {
            let row = finished.entry(*task).or_default();
            row[usize::from(*advice > 0)] += 1;
        }
        match (&job.known, end) {
            (None, None) => book.discard(),
            (None, Some(end)) => {
                let tasks = &job.tasks[..=book.finished.len()];
                let last = tasks[book.finished.len()].name.as_str();
                finished.entry(last).or_default()[2] += 1;
                let (shapes, entries) = reduce(&job.shapes, tasks, &end, None);
                wrong.push(format!(
                    "{}: {} ({}), with {entries} entries of {shapes:?}, in {}\n{}\nby hand:\n{}",
                    end.task,
                    end.why,
                    end.refusal,
                    book.dir.display(),
                    end.trail.join("\n"),
                    by_hand(&shapes, tasks)
                ));
            }
            (Some((id, task)), Some(end)) if end.task == *task => {
                eprintln!(
                    "[dead ends] {id} is still there: {} {}",
                    end.why, end.refusal
                );
                book.discard();
            }
            (Some((id, task)), end) => wrong.push(format!(
                "known_dead_ends.toml says {task} is stuck ({id}); it is not. Remove the row, \
                 and say so in its bead. Found instead: {end:#?}"
            )),
        }
    }
    eprintln!("[dead ends] task: finished at once, finished by advice, stuck");
    for (task, [at_once, by_advice, stuck]) in &finished {
        eprintln!("[dead ends] {task}: {at_once}, {by_advice}, {stuck}");
    }
    eprintln!(
        "[dead ends] {} books in {}s",
        jobs.len(),
        started.elapsed().as_secs()
    );
    let never: Vec<&str> = script()
        .shapes
        .iter()
        .map(|shape| shape.name.as_str())
        .filter(|name| !accepted.contains(name))
        .collect();
    if !never.is_empty() {
        wrong.push(format!("no book took in {never:?}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// Prepare the change of every `review` section, kept as the flags `how` say,
/// and record it by the commands the answer names.
fn complete_every_review(how: &[&str]) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                while let Some(case) = script().reviews.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let mut book = Book::copy_of_base();
                    let prepared = book.prepare(case, how);
                    book.record(&case.name, &prepared);
                    book.discard();
                }
            });
        }
    });
}

/// `every_prepared_review_names_the_command_that_completes_it`.
pub fn complete_reviews_from_their_answers() {
    // A new command that prepares a review has to be added to dead_ends.txt.
    let has = |event: &fa_cli::verbs::Schema, name: &str, ty: &str| {
        event
            .fields
            .iter()
            .any(|field| field.name == name && field.type_text == ty)
    };
    let prepared: BTreeSet<&str> = super::registry()
        .expect("verbs.toml")
        .events
        .iter()
        .filter(|event| has(event, "review_digest", "hex") && has(event, "bytes", "hex"))
        .map(|event| event.name.as_str())
        .collect();
    let tried: BTreeSet<&str> = script().reviews.iter().map(Section::event).collect();
    assert_eq!(tried, prepared);
    complete_every_review(&["--review-only"]);
}

/// `the_steps_a_prepared_review_names_complete_it`.
pub fn complete_reviews_from_their_files() {
    complete_every_review(&["--review-out", "the change.review"]);
}

/// `a_planted_dead_end_is_found_and_reduced_to_five_entries`.
pub fn find_what_is_planted() {
    let needs = ["fund_on_both_legs", "memo_entry"];
    let shapes = [
        "plain",
        "fund_on_both_legs",
        "hours",
        "party_on_expense",
        "memo_entry",
        "guarantee",
    ];
    let tasks = tasks_up_to("soft_close_month");
    let plant = |kind| Plant {
        kind,
        needs,
        told: 0,
        over: false,
    };
    for (kind, why, tried) in [
        (
            Planted::Silent,
            "the refusal gives no command",
            "soft-close",
        ),
        (
            Planted::Circular,
            "the same refusal came again",
            "period list",
        ),
        (
            Planted::Invented,
            "the refusal gives no command",
            "period unstick",
        ),
        (
            Planted::Endless,
            "it takes more steps than the register allows",
            "period list",
        ),
    ] {
        let plant = plant(kind);
        let (book, end) = Book::keep(&shapes, &tasks, Some(&plant));
        let end = end.unwrap_or_else(|| panic!("{kind:?} was not found"));
        assert_eq!(
            (end.task.as_str(), end.why),
            ("soft_close_month", why),
            "{kind:?}"
        );
        assert!(
            end.trail.join("\n").contains(tried),
            "{kind:?}: {:?}",
            end.trail
        );
        book.discard();
        let (needed, entries) = reduce(&shapes, &tasks, &end, Some(&plant));
        assert_eq!(needed, needs, "{kind:?}");
        assert!(entries <= 5, "{kind:?}: {entries} entries");
        let script = by_hand(&needed, &tasks);
        assert!(
            script.contains("run period soft-close FY2025-P01\n"),
            "{script}"
        );
        assert!(!script.contains("guarantee"), "{script}");
    }

    // Advice that works is no dead end.
    let (book, end) = Book::keep(&shapes, &tasks, Some(&plant(Planted::Helpful)));
    assert!(end.is_none(), "{end:?}");
    assert_eq!(book.finished, [("soft_close_month", 2)]);
    book.discard();

    // Nor is a book without the plant's shapes stuck.
    let (book, end) = Book::keep(&["plain", "hours"], &tasks, Some(&plant(Planted::Silent)));
    assert!(end.is_none(), "{end:?}");
    book.discard();

    // A real one, hidden among shapes that have nothing to do with it.
    for row in &register().known_dead_ends {
        let Some(shape) = script()
            .shapes
            .iter()
            .find(|shape| row.shape.as_deref() == Some(&*shape.name))
        else {
            continue;
        };
        let shapes = ["hours", shape.name.as_str(), "memo_entry"];
        let tasks = tasks_up_to(&row.task);
        let (book, end) = Book::keep(&shapes, &tasks, None);
        let end = end.unwrap_or_else(|| panic!("{} was not found", row.id));
        book.discard();
        assert_eq!(end.task, row.task, "{}: {end:?}", row.id);
        let (needed, entries) = reduce(&shapes, &tasks, &end, None);
        assert_eq!(needed, [shape.name.as_str()], "{}", row.id);
        assert!(entries <= 5, "{}: {entries} entries", row.id);
    }
}
