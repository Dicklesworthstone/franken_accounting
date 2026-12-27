//! The refusal cases shared by `refusal_fixes` (does the fix work?) and
//! `refusal_object` (can a person read it?), with the fixture book they run on.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};
use fa_cli::verbs::registry;

pub fn tmp(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "fa-refusal-fixes-{}-{name}-{n}",
            std::process::id()
        ));
        match std::fs::create_dir(&d) {
            Ok(()) => return d,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("create {}: {e}", d.display()),
        }
    }
}

/// `fa --book <book> <args>` → (exit, last robot line). Every line is
/// checked against the registry's schema.
pub fn fa(book: &Path, args: &[String]) -> (i32, Json) {
    let out = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .env_remove("FA_BOOK")
        .output()
        .expect("run fa");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let reg = registry().expect("verbs.toml");
    for line in stdout.lines() {
        if let Err(e) = reg.check_line(line) {
            panic!("args={args:?}: {e}");
        }
    }
    let last = stdout
        .lines()
        .last()
        .map(|l| json::parse(l).expect("robot JSON"))
        .unwrap_or_else(|| panic!("robot mode is never silent: {args:?}"));
    (out.status.code().unwrap_or(-1), last)
}

pub fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_string()).collect()
}

/// The fixture book's chart.
pub const CHART: &str = r#"{"accounts":[
    {"code":"100","name":"Cash and equivalents","type":"Asset","leaf":false,"unit":"USD"},
    {"code":"1000","name":"Operating cash","type":"Asset","leaf":true,"unit":"USD","parent":"100"},
    {"code":"1010","name":"Petty cash","type":"Asset","leaf":true,"unit":"USD","parent":"100"},
    {"code":"1300","name":"Euro cash","type":"Asset","leaf":true,"unit":"EUR"},
    {"code":"6000","name":"Rent","type":"Expense","unit":"USD"},
    {"code":"6050","name":"Rent abroad","type":"Expense","unit":"any-currency"},
    {"code":"1200","name":"Receivables","type":"Asset","leaf":true,"unit":"USD"},
    {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#;

/// A fixture book: a summary `100` over two cash leaves, a EUR cash leaf, a
/// USD expense, an any-currency expense, receivables and revenue; FY2026 with March and April
/// open; one source document. `entities` declares legal entities.
pub fn book(name: &str, entities: &[&str]) -> (PathBuf, PathBuf, String) {
    let dir = tmp(name);
    let book = dir.join("book");
    let mut create = argv(&["book", "create", "--name", "Fixes Co", "--json"]);
    for e in entities {
        create.extend(argv(&["--entity", e]));
    }
    assert_eq!(fa(&book, &create).0, 0);
    let chart = dir.join("chart.json");
    std::fs::write(&chart, CHART).expect("chart");
    let chart = chart.display().to_string();
    for step in [
        argv(&["chart", "import", &chart, "--json"]),
        argv(&["period", "create", "--fiscal-year", "2026", "--json"]),
        argv(&["period", "open", "FY2026-P03", "--json"]),
        argv(&["period", "open", "FY2026-P04", "--json"]),
    ] {
        let (code, line) = fa(&book, &step);
        assert_eq!(code, 0, "{step:?}: {}", line.render());
    }
    let source = dir.join("source.txt");
    std::fs::write(&source, "INVOICE (refusal fixes fixture)").expect("source");
    let (code, line) = fa(
        &book,
        &argv(&[
            "document",
            "add",
            &source.display().to_string(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--json",
        ]),
    );
    assert_eq!(code, 0, "{}", line.render());
    let oid = line
        .get("data")
        .and_then(|d| d.get("oid"))
        .and_then(Json::as_str)
        .expect("document oid")
        .to_string();
    (dir, book, oid)
}

/// What a case submits: a post intent (resubmitted after a field change) or
/// a plain command line.
#[derive(Clone)]
pub enum Request {
    Post { intent: Json, extra: Vec<String> },
    Argv(Vec<String>),
}

/// How a step applies the refusal's fix.
#[derive(Clone, Copy, Debug)]
pub enum Apply {
    FieldChange,
    Command,
    Rerun,
    Alternative(usize),
    Inform,
    Judgment(&'static str),
}

/// What a trigger can name: the vid of a committed base entry, when the
/// case asks for one (a post's evidence is supplied when it runs).
pub struct Given {
    pub vid: Option<String>,
}

pub struct Case {
    pub name: &'static str,
    pub entities: &'static [&'static str],
    /// Commands run on the fixture before the trigger.
    pub setup: &'static [&'static [&'static str]],
    /// An entry posted first (its vid goes to the trigger), if any.
    pub base: Option<fn() -> Json>,
    /// A request run after the base that must succeed, if any.
    pub prepare: Option<fn(&Given) -> Request>,
    pub trigger: fn(&Given) -> Request,
    /// Each expected refusal code and how its fix is applied, in order.
    pub steps: &'static [(&'static str, Apply)],
}

pub fn leg(side: &str, account: &str, amount: &str) -> Json {
    Json::Obj(vec![
        ("side".into(), Json::Str(side.into())),
        ("account".into(), Json::Str(account.into())),
        ("amount".into(), Json::Str(amount.into())),
    ])
}

pub fn intent(key: &str, date: &str, legs: Vec<Json>) -> Json {
    Json::Obj(vec![
        ("effective_date".into(), Json::Str(date.into())),
        ("idempotency_key".into(), Json::Str(key.into())),
        ("description".into(), Json::Str(key.into())),
        ("legs".into(), Json::Arr(legs)),
    ])
}

/// A balanced March rent entry, key `base`.
pub fn rent_base() -> Json {
    intent(
        "base",
        "2026-03-05",
        vec![
            leg("debit", "6000", "7.00 USD"),
            leg("credit", "1000", "7.00 USD"),
        ],
    )
}

/// A 100.00 USD March invoice: receivables against revenue, key `invoice`.
pub fn invoice_base() -> Json {
    intent(
        "invoice",
        "2026-03-05",
        vec![
            leg("debit", "1200", "100.00 USD"),
            leg("credit", "4000", "100.00 USD"),
        ],
    )
}

/// A balanced April rent entry, key `april-base`.
pub fn april_rent_base() -> Json {
    intent(
        "april-base",
        "2026-04-05",
        vec![
            leg("debit", "6000", "7.00 USD"),
            leg("credit", "1000", "7.00 USD"),
        ],
    )
}

/// A 7.00 USD March hold (`class = Pending`), key `hold`.
pub fn hold_base() -> Json {
    let mut entry = intent(
        "hold",
        "2026-03-05",
        vec![
            leg("debit", "6000", "7.00 USD"),
            leg("credit", "1000", "7.00 USD"),
        ],
    );
    set_field(&mut entry, "class", "Pending");
    entry
}

pub fn post(intent: Json) -> Request {
    Request::Post {
        intent,
        extra: Vec::new(),
    }
}

pub fn dimension_restricted_post(_: &Given) -> Request {
    let mut debit = leg("debit", "6000", "5.00 USD");
    let Json::Obj(fields) = &mut debit else {
        unreachable!("leg constructs an object");
    };
    fields.push((
        "dimensions".into(),
        Json::Obj(vec![("cost_center".into(), Json::Str("CC20".into()))]),
    ));
    post(intent(
        "dimension-restricted",
        "2026-03-10",
        vec![debit, leg("credit", "1000", "5.00 USD")],
    ))
}

/// Run `req`; `n` numbers the intent file so each submission is its own.
pub fn run(dir: &Path, book: &Path, ev: &str, req: &Request, n: usize) -> (i32, Json, Vec<String>) {
    let args = match req {
        Request::Post { intent, extra } => {
            let file = dir.join(format!("intent-{n}.json"));
            std::fs::write(&file, intent.render()).expect("intent");
            let mut args = argv(&[
                "post",
                "--intent",
                &file.display().to_string(),
                "--evidence",
                ev,
                "--json",
            ]);
            args.extend(extra.iter().cloned());
            args
        }
        Request::Argv(a) => a.clone(),
    };
    let (code, line) = fa(book, &args);
    (code, line, args)
}

/// Everything the caller typed: the command line and the intent document.
pub fn request_text(req: &Request, args: &[String]) -> String {
    match req {
        Request::Post { intent, .. } => format!("{} {}", args.join(" "), intent.render()),
        Request::Argv(_) => args.join(" "),
    }
}

pub fn strings(v: Option<&Json>) -> Vec<String> {
    v.and_then(Json::as_arr)
        .map(|a| {
            a.iter()
                .filter_map(Json::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Write `value` into `field` of the intent: a dotted path whose segments
/// may index arrays (`legs[1].settles[0].amount`, `idempotency_key`).
pub fn set_field(intent: &mut Json, field: &str, value: &str) {
    let parts: Vec<&str> = field.split('.').collect();
    let mut at = intent;
    for (k, part) in parts.iter().enumerate() {
        let (name, index) = match part.split_once('[') {
            Some((name, rest)) => (
                name,
                Some(rest.trim_end_matches(']').parse::<usize>().expect("index")),
            ),
            None => (*part, None),
        };
        let Json::Obj(fields) = at else {
            panic!("`{field}`: `{name}`'s parent is not an object");
        };
        if k + 1 == parts.len() && index.is_none() {
            match fields.iter_mut().find(|(f, _)| f == name) {
                Some(slot) => slot.1 = Json::Str(value.into()),
                None => fields.push((name.to_string(), Json::Str(value.into()))),
            }
            return;
        }
        let child = fields
            .iter_mut()
            .find(|(f, _)| f == name)
            .map(|(_, v)| v)
            .unwrap_or_else(|| panic!("`{field}`: no `{name}`"));
        at = match index {
            Some(i) => {
                let Json::Arr(items) = child else {
                    panic!("`{field}`: `{name}` is not an array");
                };
                &mut items[i]
            }
            None => child,
        };
    }
    panic!("`{field}` names no scalar");
}

/// The registry verb a fix's argv runs (through an alias when it is one).
pub fn fix_verb<'r>(
    reg: &'r fa_cli::verbs::Registry,
    fix_argv: &[String],
) -> Option<&'r fa_cli::verbs::Verb> {
    reg.verb(fix_argv.first()?).or_else(|| {
        let (alias, _) = reg.leading_alias(fix_argv)?;
        reg.verb(alias.expands.first()?)
    })
}

/// A case's own book, set up as it asks: its folder, the book, the source
/// document to cite, and the request that is refused.
pub fn ready(case: &Case) -> (PathBuf, PathBuf, String, Request) {
    let (dir, book, ev) = book(case.name, case.entities);
    for step in case.setup {
        let (code, line) = fa(&book, &argv(step));
        assert_eq!(code, 0, "{}: setup {step:?}: {}", case.name, line.render());
    }
    let vid = case.base.map(|base| {
        let (code, line, _) = run(&dir, &book, &ev, &post(base()), 0);
        assert_eq!(code, 0, "{}: base entry: {}", case.name, line.render());
        line.get("data")
            .and_then(|d| d.get("vid"))
            .and_then(Json::as_str)
            .expect("base vid")
            .to_string()
    });
    if let Some(prepare) = case.prepare {
        let (code, line, args) = run(&dir, &book, &ev, &prepare(&Given { vid: vid.clone() }), 100);
        assert_eq!(
            code,
            0,
            "{}: prepare {args:?}: {}",
            case.name,
            line.render()
        );
    }
    let request = (case.trigger)(&Given { vid });
    (dir, book, ev, request)
}

/// Run one case, applying each refusal's fix; returns the codes it exercised.
/// `inspect` sees each refusal with the text of the request that got it.
pub fn execute(case: &Case, inspect: &mut dyn FnMut(&str, &Json)) -> Vec<&'static str> {
    let (dir, book, ev, mut req) = ready(case);
    let reg = registry().expect("verbs.toml");
    let mut seen = BTreeSet::new();
    let mut n = 0;
    for (want, apply) in case.steps {
        n += 1;
        let (code, line, args) = run(&dir, &book, &ev, &req, n);
        let data = line.get("data").expect("data");
        let refusal = data
            .get("refusal")
            .filter(|r| **r != Json::Null)
            .unwrap_or_else(|| {
                panic!(
                    "{}: {args:?} should refuse {want}, got exit {code}: {}",
                    case.name,
                    line.render()
                )
            });
        println!(
            "{} step {n}: trigger {args:?} -> exit {code} refusal {}",
            case.name,
            refusal.render()
        );
        inspect(&request_text(&req, &args), refusal);
        let got = refusal.get("code").and_then(Json::as_str).unwrap_or("");
        assert_eq!(got, *want, "{}: {}", case.name, refusal.render());
        let id = refusal
            .get("id")
            .and_then(Json::as_str)
            .expect("id")
            .to_string();
        assert!(
            seen.insert(id.clone()),
            "{}: applying the fix led back to the same refusal {id}",
            case.name
        );
        let fix = refusal.get("fix").expect("fix");
        let fix_argv = strings(fix.get("argv"));
        let rerun = strings(fix.get("rerun_with"));
        let change = fix.get("or_field_change").filter(|c| **c != Json::Null);
        match apply {
            Apply::FieldChange => {
                let change = change.unwrap_or_else(|| panic!("{}: no field change", case.name));
                let field = change.get("field").and_then(Json::as_str).expect("field");
                let value = strings(change.get("one_of"))
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| panic!("{}: field change admits no value", case.name));
                println!("{} step {n}: apply {field} = {value}", case.name);
                match &mut req {
                    // A field the post's command line carries as a flag
                    // (draft, scenario) is that flag; any other is the
                    // intent's.
                    Request::Post { intent, extra } => {
                        let flag = format!("--{}", field.replace('_', "-"));
                        match extra.iter().position(|w| *w == flag) {
                            Some(i) if i + 1 < extra.len() => extra[i + 1] = value,
                            _ => set_field(intent, field, &value),
                        }
                    }
                    // On a command line the field is its flag.
                    Request::Argv(a) => {
                        let flag = format!("--{}", field.replace('_', "-"));
                        match a.iter().position(|w| *w == flag) {
                            Some(i) if i + 1 < a.len() => a[i + 1] = value,
                            _ => a.extend([flag, value]),
                        }
                    }
                }
            }
            Apply::Command | Apply::Inform => {
                assert!(!fix_argv.is_empty(), "{}: no fix command", case.name);
                let verb = fix_verb(reg, &fix_argv)
                    .unwrap_or_else(|| panic!("{}: fix names no verb: {fix_argv:?}", case.name));
                if matches!(apply, Apply::Inform) {
                    // A read is a command whose `[[bound]]` rule needs only
                    // `read` (verbs.toml `writes` is per verb: `chart`
                    // writes through `chart import`, `chart list` reads).
                    let parsed =
                        fa_cli::args::parse(&fix_argv, &reg.value_flags(), &reg.switches())
                            .expect("fix argv parses");
                    let ops = fa_cli::cli::bound_command_ops(&verb.name, &parsed);
                    assert!(
                        ops.is_some_and(|ops| ops.iter().all(|op| *op == fa_policy::Op::Read)),
                        "{}: an informational fix must be a read: {fix_argv:?} needs {ops:?}",
                        case.name
                    );
                }
                let mut command = fix_argv.clone();
                if !command.iter().any(|a| a == "--json") {
                    command.push("--json".into());
                }
                let (code, line) = fa(&book, &command);
                println!(
                    "{} step {n}: apply {command:?} -> exit {code} {}",
                    case.name,
                    line.get("event").map(Json::render).unwrap_or_default()
                );
                assert_eq!(code, 0, "{}: fix {command:?}: {}", case.name, line.render());
                if matches!(apply, Apply::Inform) {
                    return case.steps.iter().map(|(c, _)| *c).collect();
                }
            }
            Apply::Alternative(i) => {
                let alternatives = strings(refusal.get("alternatives"));
                let line = alternatives
                    .get(*i)
                    .unwrap_or_else(|| panic!("{}: no alternative {i}", case.name));
                let mut command: Vec<String> = line
                    .split_whitespace()
                    .skip(1)
                    .map(str::to_string)
                    .collect();
                assert!(
                    fix_verb(reg, &command).is_some(),
                    "{}: alternative names no verb: {line}",
                    case.name
                );
                if !command.iter().any(|a| a == "--json") {
                    command.push("--json".into());
                }
                let (code, out) = fa(&book, &command);
                println!(
                    "{} step {n}: apply alternative {command:?} -> exit {code} {}",
                    case.name,
                    out.get("event").map(Json::render).unwrap_or_default()
                );
                assert_eq!(
                    code,
                    0,
                    "{}: alternative {command:?}: {}",
                    case.name,
                    out.render()
                );
            }
            Apply::Rerun => {
                assert!(!rerun.is_empty(), "{}: no rerun arguments", case.name);
                println!("{} step {n}: apply rerun with {rerun:?}", case.name);
                match &mut req {
                    Request::Post { extra, .. } => extra.extend(rerun),
                    Request::Argv(a) => a.extend(rerun),
                }
            }
            Apply::Judgment(why) => {
                assert!(
                    fix_argv.is_empty() && rerun.is_empty() && change.is_none(),
                    "{}: a judgment case must carry no mechanical fix: {}",
                    case.name,
                    refusal.render()
                );
                println!("{} step {n}: judgment: {why}", case.name);
                return case.steps.iter().map(|(c, _)| *c).collect();
            }
        }
    }
    n += 1;
    let (code, line, args) = run(&dir, &book, &ev, &req, n);
    println!(
        "{} final: {args:?} -> exit {code} {}",
        case.name,
        line.get("event").map(Json::render).unwrap_or_default()
    );
    assert_eq!(
        code,
        0,
        "{}: the fixed request should succeed: {}",
        case.name,
        line.render()
    );
    case.steps.iter().map(|(c, _)| *c).collect()
}

pub const CASES: &[Case] = &[
    Case {
        name: "summary-account",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            post(intent(
                "summary",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "100", "5.00 USD"),
                ],
            ))
        },
        steps: &[("FA-REF-002", Apply::FieldChange)],
    },
    Case {
        name: "unit-policy",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            post(intent(
                "euros",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 EUR"),
                    leg("credit", "1300", "5.00 EUR"),
                ],
            ))
        },
        // Accounts that take euros are not enough: the book is in dollars, so
        // the entry needs the day's rate as well.
        steps: &[
            ("FA-REF-003", Apply::FieldChange),
            (
                "FA-REF-222",
                Apply::Judgment(
                    "the day's rate is a document the preparer retains; no mechanical fix can invent it (fx_stock.rs every_command_that_builds_an_entry_values_foreign_amounts_or_refuses_them_early runs the way out)",
                ),
            ),
        ],
    },
    Case {
        name: "missing-entity",
        entities: &["US:US Co", "UK:UK Co"],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            post(intent(
                "entityless",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            ))
        },
        // Each leg names its entity in turn (the first declared one).
        steps: &[
            ("FA-REF-005", Apply::FieldChange),
            ("FA-REF-005", Apply::FieldChange),
        ],
    },
    Case {
        name: "period-never-created",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            post(intent(
                "next-year",
                "2027-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            ))
        },
        // Create the year, then the period law names the open command.
        steps: &[
            ("FA-REF-021", Apply::Command),
            ("FA-REF-010", Apply::Command),
        ],
    },
    Case {
        name: "softclosed-without-grant",
        entities: &[],
        setup: &[&["period", "soft-close", "FY2026-P04", "--json"]],
        base: None,
        prepare: None,
        trigger: |_| {
            post(intent(
                "late-april",
                "2026-04-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            ))
        },
        steps: &[("FA-REF-011", Apply::Rerun)],
    },
    Case {
        name: "close-unconfirmed",
        entities: &[],
        setup: &[&["period", "soft-close", "FY2026-P04", "--json"]],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "period",
                "close",
                "FY2026-P04",
                "--reason",
                "Scheduled",
                "--json",
            ]))
        },
        steps: &[("FA-REF-007", Apply::Rerun)],
    },
    Case {
        name: "unknown-account",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            post(intent(
                "unknown",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "9999", "5.00 USD"),
                ],
            ))
        },
        steps: &[("FA-REF-004", Apply::Inform)],
    },
    Case {
        name: "closed-period",
        entities: &[],
        base: None,
        prepare: None,
        setup: &[
            &["period", "soft-close", "FY2026-P03", "--json"],
            &[
                "period",
                "close",
                "FY2026-P03",
                "--reason",
                "Scheduled",
                "--yes",
                "--json",
            ],
        ],
        trigger: |_| {
            post(intent(
                "march-late",
                "2026-03-21",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            ))
        },
        steps: &[("FA-REF-010", Apply::Inform)],
    },
    Case {
        name: "unbalanced",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            post(intent(
                "unbalanced",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "4.00 USD"),
                ],
            ))
        },
        steps: &[(
            "FA-REF-001",
            Apply::Judgment(
                "which account explains the gap is the preparer's decision; where.short_side and where.gap name what is missing",
            ),
        )],
    },
];

pub const MORE_CASES: &[Case] = &[
    Case {
        name: "dimension-outside-account-allowlist",
        entities: &[],
        setup: &[
            &[
                "dimension",
                "add",
                "cost_center",
                "CC10",
                "--name",
                "Allowed",
                "--json",
            ],
            &[
                "dimension",
                "add",
                "cost_center",
                "CC20",
                "--name",
                "Other",
                "--json",
            ],
            &[
                "dimension",
                "constrain",
                "cost_center",
                "6000",
                "--allow",
                "CC10",
                "--json",
            ],
        ],
        base: None,
        prepare: None,
        trigger: dimension_restricted_post,
        steps: &[("FA-REF-207", Apply::Inform)],
    },
    Case {
        name: "dimension-explicitly-forbidden-on-account",
        entities: &[],
        setup: &[
            &[
                "dimension",
                "add",
                "cost_center",
                "CC20",
                "--name",
                "Other",
                "--json",
            ],
            &[
                "dimension",
                "constrain",
                "cost_center",
                "6000",
                "--forbid",
                "CC20",
                "--json",
            ],
        ],
        base: None,
        prepare: None,
        trigger: dimension_restricted_post,
        steps: &[("FA-REF-207", Apply::Inform)],
    },
    Case {
        name: "prior-period-adjustment-needs-reviewed-case",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            let mut correction = intent(
                "unreviewed-prior-period-adjustment",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            );
            set_field(&mut correction, "relates_to", "FY2025-P12");
            post(correction)
        },
        steps: &[(
            "FA-REF-202",
            Apply::Judgment(
                "the preparer must identify the earlier error, choose the retained-earnings correction and obtain independent approvals of its case; a generic fix must not choose accounts or bypass that review",
            ),
        )],
    },
    Case {
        name: "reversal-reason",
        entities: &[],
        setup: &[],
        base: Some(rent_base),
        prepare: None,
        trigger: |g| {
            Request::Argv(argv(&[
                "reverse",
                g.vid.as_deref().expect("base vid"),
                "--reason",
                "Duplicat",
                "--json",
            ]))
        },
        // The nearest registered spelling comes first.
        steps: &[("FA-REF-054", Apply::FieldChange)],
    },
    Case {
        name: "unknown-draft",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| Request::Post {
            intent: intent(
                "into-draft",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            ),
            extra: argv(&["--draft", "q3-accruals"]),
        },
        // `fa draft new q3-accruals`, then the same plan lands in it.
        steps: &[("FA-REF-157", Apply::Command)],
    },
    Case {
        name: "unknown-scenario",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| Request::Post {
            intent: intent(
                "into-scenario",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            ),
            extra: argv(&["--scenario", "what-if"]),
        },
        steps: &[("FA-REF-162", Apply::Alternative(0))],
    },
    Case {
        name: "closed-draft",
        entities: &[],
        setup: &[
            &["draft", "new", "q3-accruals", "--json"],
            &[
                "draft",
                "discard",
                "q3-accruals",
                "--reason",
                "superseded",
                "--json",
            ],
        ],
        base: None,
        prepare: None,
        // With read+post authority the fix names a fresh draft; planning into
        // it meets FA-REF-157, whose alternative opens it, and the plan lands
        // there.
        trigger: |_| Request::Post {
            intent: intent(
                "into-closed-draft",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            ),
            extra: argv(&["--draft", "q3-accruals", "--grant", "read"]),
        },
        steps: &[
            ("FA-REF-158", Apply::FieldChange),
            ("FA-REF-157", Apply::Alternative(0)),
        ],
    },
    Case {
        name: "discarded-scenario",
        entities: &[],
        setup: &[
            &["scenario", "fork", "what-if", "--json"],
            &[
                "scenario",
                "discard",
                "what-if",
                "--reason",
                "abandoned",
                "--json",
            ],
        ],
        base: None,
        prepare: None,
        // As for drafts: a fresh scenario, forked by FA-REF-162's alternative.
        trigger: |_| Request::Post {
            intent: intent(
                "into-discarded-scenario",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            ),
            extra: argv(&["--scenario", "what-if"]),
        },
        steps: &[
            ("FA-REF-163", Apply::FieldChange),
            ("FA-REF-162", Apply::Alternative(0)),
        ],
    },
    Case {
        name: "scenario-before-start",
        entities: &[],
        setup: &[&[
            "scenario",
            "fork",
            "but-for",
            "--from",
            "2026-03-15",
            "--json",
        ]],
        base: None,
        prepare: None,
        // The counterfactual starts on the 15th: the fix redates the intent
        // to that day and it runs in the scenario.
        trigger: |_| Request::Post {
            intent: intent(
                "too-early",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            ),
            extra: argv(&["--scenario", "but-for"]),
        },
        steps: &[("FA-REF-164", Apply::FieldChange)],
    },
    Case {
        name: "unknown-production",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        // Inform: the matter list is a read; the refusal stands.
        trigger: |_| Request::Argv(argv(&["production", "show", "no-such-matter", "--json"])),
        steps: &[("FA-REF-170", Apply::Inform)],
    },
    Case {
        name: "unknown-case",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        // Inform: the case list is a read; the refusal stands.
        trigger: |_| Request::Argv(argv(&["case", "show", "7", "--json"])),
        steps: &[("FA-REF-175", Apply::Inform)],
    },
    Case {
        name: "undeclared-entity",
        entities: &["US:US Co", "UK:UK Co"],
        setup: &[],
        base: None,
        prepare: None,
        // Both legs name an entity the book never declared; each is moved to
        // a declared one in turn.
        trigger: |_| {
            let mut entry = intent(
                "foreign-entity",
                "2026-03-10",
                vec![
                    leg("debit", "6000", "5.00 USD"),
                    leg("credit", "1000", "5.00 USD"),
                ],
            );
            set_field(&mut entry, "legs[0].entity", "FR");
            set_field(&mut entry, "legs[1].entity", "FR");
            post(entry)
        },
        steps: &[
            ("FA-REF-104", Apply::FieldChange),
            ("FA-REF-104", Apply::FieldChange),
        ],
    },
    Case {
        name: "illegal-transition",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        // May is Future: it opens before it can soft-close.
        trigger: |_| Request::Argv(argv(&["period", "soft-close", "FY2026-P05", "--json"])),
        steps: &[("FA-REF-040", Apply::Command)],
    },
    Case {
        name: "idempotency-conflict",
        entities: &[],
        setup: &[],
        base: Some(rent_base),
        prepare: None,
        // The same key with different content: the refusal suggests a key
        // derived from the new content, and the new content posts under it.
        trigger: |_| {
            post(intent(
                "base",
                "2026-03-05",
                vec![
                    leg("debit", "6000", "8.00 USD"),
                    leg("credit", "1000", "8.00 USD"),
                ],
            ))
        },
        steps: &[("FA-REF-032", Apply::FieldChange)],
    },
    Case {
        name: "over-application",
        entities: &[],
        setup: &[],
        base: Some(invoice_base),
        prepare: None,
        // A 150.00 USD receipt applies all of itself to a 100.00 USD
        // invoice; the open amount is the field change.
        trigger: |g| {
            let vid = g.vid.clone().expect("invoice vid");
            let mut settle = leg("credit", "1200", "150.00 USD");
            if let Json::Obj(fields) = &mut settle {
                fields.push((
                    "settles".into(),
                    Json::Arr(vec![Json::Obj(vec![
                        ("entry".into(), Json::Str(vid)),
                        ("ordinal".into(), Json::Int(0)),
                        ("amount".into(), Json::Str("150.00 USD".into())),
                    ])]),
                ));
            }
            post(intent(
                "receipt",
                "2026-03-12",
                vec![leg("debit", "1000", "150.00 USD"), settle],
            ))
        },
        steps: &[("FA-REF-072", Apply::FieldChange)],
    },
    Case {
        name: "instant-before-ticks",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "tb",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                "2020-01-01T00:00:00Z",
                "--json",
            ]))
        },
        steps: &[("FA-REF-151", Apply::FieldChange)],
    },
    Case {
        name: "already-reversed",
        entities: &[],
        setup: &[],
        base: Some(rent_base),
        prepare: Some(|g| {
            Request::Argv(argv(&[
                "reverse",
                g.vid.as_deref().expect("base vid"),
                "--reason",
                "Duplicate",
                "--json",
            ]))
        }),
        trigger: |g| {
            Request::Argv(argv(&[
                "reverse",
                g.vid.as_deref().expect("base vid"),
                "--reason",
                "WrongAccount",
                "--json",
            ]))
        },
        // A second reversal with another reason is new content for the same
        // identity: the fix shows the existing reversal, and the second one
        // stands refused.
        steps: &[("FA-REF-052", Apply::Inform)],
    },
    Case {
        name: "reverse-pending-target",
        entities: &[],
        setup: &[],
        base: Some(hold_base),
        prepare: None,
        trigger: |g| {
            Request::Argv(argv(&[
                "reverse",
                g.vid.as_deref().expect("hold vid"),
                "--reason",
                "Duplicate",
                "--json",
            ]))
        },
        steps: &[("FA-REF-050", Apply::Inform)],
    },
    Case {
        name: "reversal-before-target-period",
        entities: &[],
        setup: &[],
        base: Some(april_rent_base),
        prepare: None,
        trigger: |g| {
            Request::Argv(argv(&[
                "reverse",
                g.vid.as_deref().expect("april vid"),
                "--reason",
                "Duplicate",
                "--effective",
                "2026-03-10",
                "--json",
            ]))
        },
        steps: &[("FA-REF-053", Apply::FieldChange)],
    },
    Case {
        name: "resolve-posted-target",
        entities: &[],
        setup: &[],
        base: Some(rent_base),
        prepare: None,
        trigger: |g| Request::Post {
            intent: Json::Obj(vec![
                ("class".into(), Json::Str("Resolution".into())),
                (
                    "resolves".into(),
                    Json::Str(g.vid.clone().expect("rent vid")),
                ),
                ("disposition".into(), Json::Str("voids".into())),
                ("effective_date".into(), Json::Str("2026-03-10".into())),
                ("idempotency_key".into(), Json::Str("void-posted".into())),
                ("description".into(), Json::Str("void-posted".into())),
            ]),
            extra: argv(&["--yes"]),
        },
        steps: &[("FA-REF-060", Apply::Inform)],
    },
    Case {
        name: "resolution-exceeds-reserved",
        entities: &[],
        setup: &[],
        base: Some(hold_base),
        prepare: None,
        trigger: |g| {
            post(Json::Obj(vec![
                ("class".into(), Json::Str("Resolution".into())),
                (
                    "resolves".into(),
                    Json::Str(g.vid.clone().expect("hold vid")),
                ),
                ("disposition".into(), Json::Str("posts".into())),
                ("amount".into(), Json::Str("10.00 USD".into())),
                ("effective_date".into(), Json::Str("2026-03-10".into())),
                ("idempotency_key".into(), Json::Str("resolve-hold".into())),
                ("description".into(), Json::Str("resolve-hold".into())),
            ]))
        },
        steps: &[("FA-REF-061", Apply::FieldChange)],
    },
    Case {
        name: "already-resolved",
        entities: &[],
        setup: &[],
        base: Some(hold_base),
        prepare: Some(|g| Request::Post {
            intent: Json::Obj(vec![
                ("class".into(), Json::Str("Resolution".into())),
                (
                    "resolves".into(),
                    Json::Str(g.vid.clone().expect("hold vid")),
                ),
                ("disposition".into(), Json::Str("voids".into())),
                ("effective_date".into(), Json::Str("2026-03-10".into())),
                ("idempotency_key".into(), Json::Str("first-void".into())),
                ("description".into(), Json::Str("first-void".into())),
            ]),
            extra: argv(&["--yes"]),
        }),
        trigger: |g| Request::Post {
            intent: Json::Obj(vec![
                ("class".into(), Json::Str("Resolution".into())),
                (
                    "resolves".into(),
                    Json::Str(g.vid.clone().expect("hold vid")),
                ),
                ("disposition".into(), Json::Str("voids".into())),
                ("effective_date".into(), Json::Str("2026-03-11".into())),
                ("idempotency_key".into(), Json::Str("second-void".into())),
                ("description".into(), Json::Str("second-void".into())),
            ]),
            extra: argv(&["--yes"]),
        },
        steps: &[("FA-REF-062", Apply::Inform)],
    },
    Case {
        name: "settle-pending-target",
        entities: &[],
        setup: &[],
        base: Some(hold_base),
        prepare: None,
        trigger: |g| {
            let vid = g.vid.clone().expect("hold vid");
            let mut settle = leg("credit", "1200", "7.00 USD");
            if let Json::Obj(fields) = &mut settle {
                fields.push((
                    "settles".into(),
                    Json::Arr(vec![Json::Obj(vec![
                        ("entry".into(), Json::Str(vid)),
                        ("ordinal".into(), Json::Int(0)),
                        ("amount".into(), Json::Str("7.00 USD".into())),
                    ])]),
                ));
            }
            post(intent(
                "settle-hold",
                "2026-03-12",
                vec![leg("debit", "1000", "7.00 USD"), settle],
            ))
        },
        steps: &[("FA-REF-070", Apply::Inform)],
    },
    Case {
        name: "settle-bad-ordinal",
        entities: &[],
        setup: &[],
        base: Some(invoice_base),
        prepare: None,
        trigger: |g| {
            let vid = g.vid.clone().expect("invoice vid");
            let mut settle = leg("credit", "1200", "100.00 USD");
            if let Json::Obj(fields) = &mut settle {
                fields.push((
                    "settles".into(),
                    Json::Arr(vec![Json::Obj(vec![
                        ("entry".into(), Json::Str(vid)),
                        ("ordinal".into(), Json::Int(9)),
                        ("amount".into(), Json::Str("100.00 USD".into())),
                    ])]),
                ));
            }
            post(intent(
                "settle-ordinal",
                "2026-03-12",
                vec![leg("debit", "1000", "100.00 USD"), settle],
            ))
        },
        steps: &[("FA-REF-071", Apply::FieldChange)],
    },
    Case {
        name: "reverse-with-live-applications",
        entities: &[],
        setup: &[],
        base: Some(invoice_base),
        prepare: Some(|g| {
            let vid = g.vid.clone().expect("invoice vid");
            let mut settle = leg("credit", "1200", "40.00 USD");
            if let Json::Obj(fields) = &mut settle {
                fields.push((
                    "settles".into(),
                    Json::Arr(vec![Json::Obj(vec![
                        ("entry".into(), Json::Str(vid)),
                        ("ordinal".into(), Json::Int(0)),
                        ("amount".into(), Json::Str("40.00 USD".into())),
                    ])]),
                ));
            }
            post(intent(
                "partial-receipt",
                "2026-03-12",
                vec![leg("debit", "1000", "40.00 USD"), settle],
            ))
        }),
        trigger: |g| {
            Request::Argv(argv(&[
                "reverse",
                g.vid.as_deref().expect("invoice vid"),
                "--reason",
                "Duplicate",
                "--json",
            ]))
        },
        steps: &[("FA-REF-073", Apply::Inform)],
    },
    Case {
        name: "unknown-document",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "document",
                "show",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--json",
            ]))
        },
        steps: &[("FA-REF-081", Apply::Inform)],
    },
    Case {
        name: "proof-without-checkpoint",
        entities: &[],
        setup: &[],
        base: Some(rent_base),
        prepare: None,
        trigger: |g| {
            Request::Argv(argv(&[
                "proof",
                "inclusion",
                "--entry",
                g.vid.as_deref().expect("rent vid"),
                "--json",
            ]))
        },
        steps: &[("FA-REF-145", Apply::Alternative(0))],
    },
    Case {
        name: "not-issued-to-recipient",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "tb",
                "--period",
                "FY2026-P03",
                "--as-issued-to",
                "board",
                "--json",
            ]))
        },
        steps: &[("FA-REF-173", Apply::Inform)],
    },
    Case {
        name: "unknown-engagement",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "engagement",
                "show",
                "no-such-engagement",
                "--json",
            ]))
        },
        steps: &[("FA-REF-180", Apply::Inform)],
    },
    Case {
        name: "unknown-adjustment",
        entities: &[],
        setup: &[&[
            "engagement",
            "open",
            "fy26-audit",
            "--kind",
            "audit",
            "--period",
            "FY2026-P03",
            "--overall",
            "1000.00 USD",
            "--performance",
            "750.00 USD",
            "--clearly-trivial",
            "50.00 USD",
            "--json",
        ]],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "adjustment",
                "pass",
                "--engagement",
                "fy26-audit",
                "--proposal",
                "9",
                "--reason",
                "ClearlyTrivial",
                "--json",
            ]))
        },
        steps: &[("FA-REF-184", Apply::Inform)],
    },
    Case {
        name: "reclassification-exceeds-remaining",
        entities: &[],
        setup: &[],
        base: Some(rent_base),
        prepare: None,
        trigger: |g| {
            Request::Argv(argv(&[
                "reclass",
                g.vid.as_deref().expect("rent vid"),
                "--from",
                "6000",
                "--to",
                "6050",
                "--amount",
                "10.00 USD",
                "--reason",
                "WrongAccount",
                "--json",
            ]))
        },
        steps: &[("FA-REF-185", Apply::FieldChange)],
    },
    Case {
        name: "side-in-use",
        entities: &[],
        setup: &[],
        base: Some(rent_base),
        prepare: None,
        trigger: |_| Request::Argv(argv(&["chart", "side", "6000", "credit", "--json"])),
        steps: &[(
            "FA-REF-223",
            Apply::Judgment(
                "which amounts belong on an account with the other side is for the bookkeeper to say; asset_cost.rs follows the route to its end",
            ),
        )],
    },
    Case {
        name: "query-profile-unknown-period",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "query",
                "MATCH (e:Entry) FOR PERIOD 'FY2026-P99' RETURN e",
                "--json",
            ]))
        },
        steps: &[("FA-REF-021", Apply::Inform)],
    },
    Case {
        name: "query-names-an-unknown-label",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "query",
                "MATCH (a:account) RETURN a.code",
                "--json",
            ]))
        },
        // The right name goes inside the caller's own statement; the command
        // offered lists the names and the query profile.
        steps: &[("FA-REF-188", Apply::Inform)],
    },
    Case {
        name: "documentation-completion-after-window",
        entities: &[],
        setup: &[&[
            "engagement",
            "open",
            "fy26-audit",
            "--kind",
            "audit",
            "--period",
            "FY2026-P03",
            "--overall",
            "1000.00 USD",
            "--performance",
            "750.00 USD",
            "--clearly-trivial",
            "50.00 USD",
            "--json",
        ]],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "engagement",
                "complete",
                "fy26-audit",
                "--report-release",
                "2026-04-15",
                "--completion-date",
                "2026-05-31",
                "--json",
            ]))
        },
        steps: &[("FA-REF-190", Apply::FieldChange)],
    },
    Case {
        name: "carry-forward-self",
        entities: &[],
        setup: &[&[
            "engagement",
            "open",
            "fy26-audit",
            "--kind",
            "audit",
            "--period",
            "FY2026-P03",
            "--overall",
            "1000.00 USD",
            "--performance",
            "750.00 USD",
            "--clearly-trivial",
            "50.00 USD",
            "--json",
        ]],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "engagement",
                "carry-forward",
                "fy26-audit",
                "--from",
                "fy26-audit",
                "--json",
            ]))
        },
        steps: &[("FA-REF-191", Apply::Inform)],
    },
    Case {
        name: "intercompany-pair-mismatch",
        entities: &["A:Alpha", "B:Beta"],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            let entity_leg = |side: &str, account: &str, amount: &str, entity: &str| {
                Json::Obj(vec![
                    ("side".into(), Json::Str(side.into())),
                    ("account".into(), Json::Str(account.into())),
                    ("amount".into(), Json::Str(amount.into())),
                    ("entity".into(), Json::Str(entity.into())),
                ])
            };
            let mut entry = intent(
                "ic-mismatch",
                "2026-03-15",
                vec![
                    entity_leg("debit", "1200", "1.00 USD", "A"),
                    entity_leg("credit", "4000", "1.00 USD", "A"),
                    entity_leg("debit", "6000", "2.00 USD", "B"),
                    entity_leg("credit", "1010", "2.00 USD", "B"),
                ],
            );
            if let Json::Obj(fields) = &mut entry {
                fields.push((
                    "intercompany_pairs".into(),
                    Json::Arr(vec![Json::Obj(vec![
                        ("pair_key".into(), Json::Str("sale-A-B".into())),
                        ("left_leg".into(), Json::Int(1)),
                        ("right_leg".into(), Json::Int(2)),
                    ])]),
                ));
            }
            post(entry)
        },
        steps: &[(
            "FA-REF-209",
            Apply::Judgment(
                "which entity's leg carries the true reciprocal intercompany amount is the preparer's decision; a mechanical fix cannot invent or rewrite amounts",
            ),
        )],
    },
    Case {
        name: "unknown-close-run",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| Request::Argv(argv(&["close", "status", "--run", "no-such-run", "--json"])),
        steps: &[(
            "FA-REF-215",
            Apply::Judgment(
                "no command lists the close runs, and opening one needs a period and a task list only the preparer can choose",
            ),
        )],
    },
    Case {
        name: "unit-superseded",
        entities: &[],
        // EUR, not the base USD: a book refuses to version its base currency
        // (FA-REF-214 base_unit), while a non-base unit still can be.
        setup: &[&[
            "unit",
            "version",
            "EUR",
            "--scale",
            "4",
            "--effective-from",
            "2026-04-01",
            "--json",
        ]],
        base: None,
        prepare: None,
        trigger: |_| {
            post(intent(
                "old-eur-after-cutover",
                "2026-04-05",
                vec![
                    leg("debit", "6050", "50.00 EUR@v0"),
                    leg("credit", "1300", "50.00 EUR@v0"),
                ],
            ))
        },
        steps: &[("FA-REF-214", Apply::Inform)],
    },
    Case {
        name: "fiscal-scope-unavailable",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "jet",
                "--period",
                "FY2027",
                "--known-at",
                "6",
                "--json",
            ]))
        },
        steps: &[(
            "FA-REF-210",
            Apply::Judgment(
                "which registered fiscal year and retained sequence to audit is the reviewer's scope choice; a mechanical fix cannot invent the period under test",
            ),
        )],
    },
    Case {
        name: "fiscal-replay-mismatch",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "jet",
                "--period",
                "FY2026",
                "--known-at",
                "6",
                "--expect-population",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--json",
            ]))
        },
        steps: &[(
            "FA-REF-211",
            Apply::Judgment(
                "resolving a fiscal population commitment mismatch requires verifying the checkpoint and replaying the original reviewed scope; a mechanical fix cannot overwrite the expected digest",
            ),
        )],
    },
    Case {
        name: "by-reference-policy-required",
        entities: &[],
        setup: &[],
        base: None,
        prepare: None,
        trigger: |_| {
            Request::Argv(argv(&[
                "document",
                "add-by-reference",
                "--doc-commit",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--size",
                "10",
                "--kind",
                "Invoice",
                "--mime",
                "application/pdf",
                "--grade",
                "HumanUpload",
                "--json",
            ]))
        },
        steps: &[(
            "FA-REF-212",
            Apply::Judgment(
                "choosing between retaining canonical document bytes locally or activating a dual-human ByReferenceOnly policy is a governance decision",
            ),
        )],
    },
];
