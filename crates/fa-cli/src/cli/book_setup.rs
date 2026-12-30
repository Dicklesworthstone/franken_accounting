//! Shared CLI parsing helpers, `fa book create|info|fork`, `fa demo init`,
//! and pure `parse_cli_invocation` validation (extracted from `cli.rs`, `fa-r8zg.5`).

use std::path::{Path, PathBuf};

use fa::book::{Book, BookError, BookKeys, Entropy};
use fa_journal::BookSpec;
use fa_model::{Id128, principal_vid};
use fa_time::{DateDay, FiscalCalendar};
use fgdb_types::VId;

use crate::args::{self, Args, UsageError, nearest};
use crate::fx::strict_object;
use crate::json::{self, Json, s};
use crate::verbs;

use super::{
    Ctx, Fail, apply_flag_aliases, check_flags, expand_command, resolve_in, unhandled, usage,
};

/// The book directory `--book` (else `FA_BOOK`) names, resolved against the
/// caller's working directory `cwd` (fa-40l). The front door leases and
/// routes by this path, and a command opens it, so every spelling of one
/// directory reaches the same book.
pub(crate) fn named_book(args: &Args, cwd: Option<&Path>) -> Option<PathBuf> {
    if let Some(d) = args.flag("--book") {
        return Some(resolve_in(cwd, d));
    }
    std::env::var("FA_BOOK")
        .ok()
        .filter(|d| !d.is_empty())
        .map(|d| resolve_in(cwd, &d))
}

pub(super) fn book_dir(args: &Args, cwd: Option<&Path>) -> Result<PathBuf, Fail> {
    named_book(args, cwd).ok_or_else(|| {
        usage(
            "no book directory",
            "--book <dir> (or export FA_BOOK=<dir>)",
        )
    })
}

/// `--keys`, resolved against `cwd` like the book; else `<dir>/book.keys`.
pub(crate) fn keys_path(args: &Args, dir: &Path, cwd: Option<&Path>) -> PathBuf {
    args.flag("--keys")
        .map_or_else(|| dir.join("book.keys"), |k| resolve_in(cwd, k))
}

pub(crate) fn principal(args: &Args) -> VId {
    principal_vid(args.flag("--as").unwrap_or("operator"))
}

pub(crate) fn date_flag(args: &Args, default: DateDay) -> Result<DateDay, Fail> {
    match args.flag("--date") {
        None => Ok(default),
        Some(d) => DateDay::parse(d)
            .map_err(|e| usage(format!("--date `{d}`: {e:?}"), "--date YYYY-MM-DD")),
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn parse_json(path: &str, text: &str) -> Result<Json, Fail> {
    json::parse(text).map_err(|e| usage(format!("{path}: {e}"), "fa robot-docs examples"))
}

pub(super) fn req_str<'a>(doc: &'a Json, key: &str, what: &str) -> Result<&'a str, Fail> {
    doc.get(key).and_then(Json::as_str).ok_or_else(|| {
        usage(
            format!("{what}: `{key}` must be a string"),
            "fa robot-docs examples",
        )
    })
}

/// A text field that may be left out (or null). Any other value is refused:
/// it would otherwise read as if the author had left the field out.
pub(super) fn optional_str<'a>(
    doc: &'a Json,
    key: &str,
    what: &str,
) -> Result<Option<&'a str>, Fail> {
    match doc.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(_) => req_str(doc, key, what).map(Some),
    }
}

// ---------------------------------------------------------------------------
// book
// ---------------------------------------------------------------------------

fn parse_cli_weekday(text: &str) -> Option<fa_time::Weekday> {
    use fa_time::Weekday as W;
    match text.to_ascii_lowercase().as_str() {
        "monday" | "mon" => Some(W::Monday),
        "tuesday" | "tue" => Some(W::Tuesday),
        "wednesday" | "wed" => Some(W::Wednesday),
        "thursday" | "thu" => Some(W::Thursday),
        "friday" | "fri" => Some(W::Friday),
        "saturday" | "sat" => Some(W::Saturday),
        "sunday" | "sun" => Some(W::Sunday),
        _ => None,
    }
}

fn parse_cli_calendar(
    kind_arg: &str,
    ysm_arg: Option<&str>,
    adj: u8,
) -> Result<FiscalCalendar, Fail> {
    use fa_time::{WeekPattern, Weekday, YearEndRule};
    const FIX: &str = "--calendar monthly|4-4-5|4-5-4|5-4-4|52-53[:last|nearest:<weekday>[:<month>]] --year-start-month 1..=12 --adjustment-periods 0..=4";
    let ysm: Option<u8> = match ysm_arg {
        None => None,
        Some(raw) => {
            let m: u8 = raw
                .parse()
                .map_err(|_| usage("--year-start-month must be 1..=12", "--year-start-month 1"))?;
            if !(1..=12).contains(&m) {
                return Err(usage(
                    "--year-start-month must be 1..=12",
                    "--year-start-month 1",
                ));
            }
            Some(m)
        }
    };
    let parts: Vec<&str> = kind_arg.split(':').collect();
    let head = parts[0];
    if head == "monthly" {
        if parts.len() > 1 {
            return Err(usage(
                "monthly calendar uses --year-start-month 1..=12, not a weekday year-end rule",
                "--calendar monthly --year-start-month 1",
            ));
        }
        return FiscalCalendar::monthly("fiscal", ysm.unwrap_or(1), adj)
            .map_err(|e| usage(format!("calendar: {e}"), FIX));
    }
    let default_end_month = match ysm.unwrap_or(1) {
        1 => 12,
        m => m - 1,
    };
    let end_rule = match parts.as_slice() {
        [_] => YearEndRule::WeekdayNearestEnd {
            weekday: Weekday::Saturday,
            month: default_end_month,
        },
        [_, rule_name, weekday_name] | [_, rule_name, weekday_name, _] => {
            let weekday = parse_cli_weekday(weekday_name).ok_or_else(|| {
                usage(
                    format!("unknown weekday `{weekday_name}` in --calendar `{kind_arg}`"),
                    FIX,
                )
            })?;
            let month = if let Some(month_str) = parts.get(3) {
                if ysm.is_some() {
                    return Err(usage(
                        "pass either --year-start-month or an explicit month in --calendar, not both",
                        FIX,
                    ));
                }
                let m: u8 = month_str
                    .parse()
                    .map_err(|_| usage("calendar end month must be 1..=12", FIX))?;
                if !(1..=12).contains(&m) {
                    return Err(usage("calendar end month must be 1..=12", FIX));
                }
                m
            } else {
                default_end_month
            };
            match *rule_name {
                "last" => YearEndRule::LastWeekdayOfMonth { weekday, month },
                "nearest" => YearEndRule::WeekdayNearestEnd { weekday, month },
                _ => {
                    return Err(usage(
                        format!(
                            "unknown year-end rule `{rule_name}` in --calendar `{kind_arg}`; expected `last` or `nearest`"
                        ),
                        FIX,
                    ));
                }
            }
        }
        _ => {
            return Err(usage(format!("malformed --calendar `{kind_arg}`"), FIX));
        }
    };
    let calendar = match head {
        "4-4-5" | "445" => FiscalCalendar::weeks("fiscal", WeekPattern::W445, end_rule, adj),
        "4-5-4" | "454" => FiscalCalendar::weeks("fiscal", WeekPattern::W454, end_rule, adj),
        "5-4-4" | "544" => FiscalCalendar::weeks("fiscal", WeekPattern::W544, end_rule, adj),
        "52-53" | "52/53" | "13x4" => FiscalCalendar::week_52_53("fiscal", end_rule, adj),
        _ => {
            return Err(usage(format!("unknown calendar `{kind_arg}`"), FIX));
        }
    };
    calendar.map_err(|e| usage(format!("calendar: {e}"), FIX))
}

const CUSTOM_CALENDAR_EXAMPLE: &str = "fa book create --name \"My Co\" --calendar custom --periods periods.json   (periods.json: {\"years\":[{\"fiscal_year\":2026,\"periods\":[{\"start\":\"2026-01-04\",\"end\":\"2026-01-31\"},...]}]})";

/// A custom calendar (plan §7.2 `Custom`, fa-94qd) from `--periods`: each
/// declared fiscal year's normal periods as inclusive `start`/`end` days,
/// each period starting the day after the one before it ends.
fn custom_calendar(path: &str, text: &str, adj: u8) -> Result<FiscalCalendar, Fail> {
    let bad = |why: String| usage(format!("--periods {path}: {why}"), CUSTOM_CALENDAR_EXAMPLE);
    let doc = parse_json(path, text)?;
    let only = |value: &Json, fields: &[&str], what: &str| {
        strict_object(
            value,
            fields,
            &format!("--periods {path}: {what}"),
            CUSTOM_CALENDAR_EXAMPLE,
        )
    };
    only(&doc, &["years"], "calendar")?;
    let years = doc
        .get("years")
        .and_then(Json::as_arr)
        .ok_or_else(|| bad("needs a `years` array".into()))?;
    let mut declared = Vec::with_capacity(years.len());
    for (i, year) in years.iter().enumerate() {
        only(year, &["fiscal_year", "periods"], &format!("years[{i}]"))?;
        let fiscal_year = match year.get("fiscal_year") {
            Some(Json::Int(n)) => i32::try_from(*n)
                .map_err(|_| bad(format!("years[{i}].fiscal_year {n} is not a year")))?,
            _ => return Err(bad(format!("years[{i}] needs an integer `fiscal_year`"))),
        };
        let periods = year
            .get("periods")
            .and_then(Json::as_arr)
            .ok_or_else(|| bad(format!("fiscal year {fiscal_year} needs a `periods` array")))?;
        let mut spans = Vec::with_capacity(periods.len());
        for (p, period) in periods.iter().enumerate() {
            only(
                period,
                &["start", "end"],
                &format!("fiscal year {fiscal_year} period {}", p + 1),
            )?;
            let day = |field: &str| -> Result<DateDay, Fail> {
                let text = period.get(field).and_then(Json::as_str).ok_or_else(|| {
                    bad(format!(
                        "fiscal year {fiscal_year} period {} needs `{field}` as YYYY-MM-DD",
                        p + 1
                    ))
                })?;
                DateDay::parse(text).map_err(|e| {
                    bad(format!(
                        "fiscal year {fiscal_year} period {} {field} `{text}`: {e:?}",
                        p + 1
                    ))
                })
            };
            spans.push((day("start")?, day("end")?));
        }
        declared.push(
            fa_time::CustomYear::from_periods(fiscal_year, &spans)
                .map_err(|e| bad(e.to_string()))?,
        );
    }
    FiscalCalendar::custom("custom", declared, adj).map_err(|e| bad(e.to_string()))
}

pub(super) fn book_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    if args.flag("--time-zone").is_some()
        && args.positional.get(1).map(String::as_str) != Some("create")
    {
        return Err(usage(
            "--time-zone declares the policy of a new book; it belongs to book create",
            "fa book create --name \"My Co\" --time-zone UTC",
        ));
    }
    if args.flag("--opening-date").is_some()
        && args.positional.get(1).map(String::as_str) != Some("create")
    {
        return Err(usage(
            "--opening-date declares the opening date of a new book; it belongs to book create",
            "fa book create --name \"My Co\" --opening-date YYYY-MM-DD",
        ));
    }
    if args.flag("--entity").is_some()
        && args.positional.get(1).map(String::as_str) != Some("create")
    {
        return Err(usage(
            "--entity declares legal entities of a new book; it belongs to book create",
            "fa book create --name \"My Co\" --entity HOLDCO",
        ));
    }
    match args.positional.get(1).map(String::as_str) {
        Some("create") => {
            if args.flag_all("--time-zone").len() > 1 {
                return Err(usage(
                    "--time-zone may be supplied only once",
                    "--time-zone UTC",
                ));
            }
            if args.flag_all("--opening-date").len() > 1 {
                return Err(usage(
                    "--opening-date may be supplied only once",
                    "--opening-date YYYY-MM-DD",
                ));
            }
            let time_zone_policy = match args.flag("--time-zone") {
                None => None,
                Some("UTC") => Some(fa_journal::TimeZonePolicy::Utc),
                Some(zone) => {
                    let policy = zone
                        .strip_prefix("UTC")
                        .and_then(|offset| fa_time::instant::parse_utc_offset_minutes(offset).ok())
                        .and_then(fa_journal::TimeZonePolicy::fixed_offset_minutes)
                        .ok_or_else(|| {
                            usage(
                                format!("time zone `{zone}` is not supported"),
                                "use --time-zone UTC, or a fixed offset such as --time-zone UTC-05:00",
                            )
                        })?;
                    Some(policy)
                }
            };
            let opening_date = match args.flag("--opening-date") {
                None => None,
                Some(d) => Some(DateDay::parse(d).map_err(|e| {
                    usage(
                        format!("--opening-date `{d}`: {e:?}"),
                        "--opening-date YYYY-MM-DD",
                    )
                })?),
            };
            if ctx.books.is_held() {
                return Err(usage(
                    "`fa book create` makes a new book directory; a daemon serves an existing one",
                    "run `fa book create --book <new dir> --name \"My Co\"` without a daemon for that directory",
                ));
            }
            let dir = book_dir(args, ctx.files.cwd.as_deref())?;
            let name = args.require("--name", "\"My Co\"")?;
            let units = fa_money::UnitRegistry::embedded().map_err(BookError::Registry)?;
            let base = args.flag("--base-unit").unwrap_or("USD");
            let base_unit = units.lookup(base).ok_or_else(|| {
                usage(
                    format!("unknown base unit `{base}`"),
                    "--base-unit USD|EUR|GBP|JPY|CHF|CAD|AUD|KWD",
                )
            })?;
            let mut entities = Vec::new();
            for raw in args.flag_all("--entity") {
                let parts: Vec<&str> = raw.splitn(3, ':').collect();
                let (code, ent_name, functional_unit) = match parts.as_slice() {
                    [code] => (*code, *code, base_unit),
                    [code, second] => {
                        if let Some(u) = units.lookup(second) {
                            (*code, *code, u)
                        } else {
                            (*code, *second, base_unit)
                        }
                    }
                    [code, ent_name, unit_code] => {
                        let u = units.lookup(unit_code).ok_or_else(|| {
                            usage(
                                format!("unknown entity functional unit `{unit_code}`"),
                                "--entity <code>[:<name>][:<functional_unit>]",
                            )
                        })?;
                        (*code, *ent_name, u)
                    }
                    _ => unreachable!(),
                };
                if code.trim().is_empty() || ent_name.trim().is_empty() {
                    return Err(usage(
                        format!("invalid --entity `{raw}`: code and name must be non-empty"),
                        "--entity <code>[:<name>][:<functional_unit>]",
                    ));
                }
                entities.push(fa_journal::LegalEntitySpec {
                    code: code.to_string(),
                    name: ent_name.to_string(),
                    functional_unit,
                });
            }
            let kind = args.flag("--calendar").unwrap_or("monthly");
            let adj: u8 = args
                .flag("--adjustment-periods")
                .unwrap_or("1")
                .parse()
                .map_err(|_| {
                    usage(
                        "--adjustment-periods must be 0..=4",
                        "--adjustment-periods 1",
                    )
                })?;
            let calendar = if kind == "custom" {
                if args.flag("--year-start-month").is_some() {
                    return Err(usage(
                        "a custom calendar's years and periods come from --periods; --year-start-month belongs to monthly calendars",
                        CUSTOM_CALENDAR_EXAMPLE,
                    ));
                }
                let path = args.require("--periods", "<periods.json> (or - for stdin)")?;
                custom_calendar(path, &ctx.files.read_text(path)?, adj)?
            } else {
                if args.flag("--periods").is_some() {
                    return Err(usage(
                        "--periods lists a custom calendar's periods; pass it with --calendar custom",
                        CUSTOM_CALENDAR_EXAMPLE,
                    ));
                }
                parse_cli_calendar(kind, args.flag("--year-start-month"), adj)?
            };
            let has_time_zone = time_zone_policy.is_some();
            let entropy = Entropy::production();
            let keys = BookKeys::generate(&entropy)?;
            let mut id = [0u8; 16];
            entropy.fill(&mut id).map_err(BookError::Entropy)?;
            let book_id = Id128(id);
            let spec = BookSpec {
                book_id,
                name: name.to_string(),
                base_unit,
                calendar,
                time_zone_policy,
                entities,
                opening_date,
            };
            spec.validate_functional_units(&units)
                .map_err(Fail::Refusal)?;
            spec.validate()
                .map_err(|m| usage(m, "fa book create --book <dir> --name \"My Co\""))?;
            let keys_file = keys_path(args, &dir, ctx.files.cwd.as_deref());
            // Every argument is valid: only now prepare the directory and
            // take its writer lease, before any key or store byte.
            ctx.books.lease_for_genesis(&dir)?;
            std::fs::create_dir_all(&dir).map_err(|e| BookError::Io(dir.clone(), e))?;
            keys.save(&keys_file)?;
            let book = Book::create_dir(&dir, keys, spec, entropy)?;
            out.at_book(&book)?;
            if !has_time_zone {
                // Genesis is the only moment that can declare it.
                out.warn(
                    "this book has no time zone, and none can be added later: it will refuse accruals that take themselves back (--reverse-on), recurring entries and daily budgets. If it may ever need one of them, create another book now, with --time-zone UTC",
                );
            }
            out.event(
                "book_created",
                vec![
                    ("book_id", s(book_id.to_hex())),
                    ("dir", s(dir.display().to_string())),
                    ("keys", s(keys_file.display().to_string())),
                    ("name", s(name)),
                    ("base_unit", s(base)),
                    ("calendar", s(&book.context().calendar.id)),
                ],
                &format!(
                    "created book {} in {} (keys: {}; keep them, they are never regenerated)",
                    book_id.to_hex(),
                    dir.display(),
                    keys_file.display()
                ),
            );
            Ok(())
        }
        Some("info") => {
            let read_cap = ctx.capability(args, &["read"])?;
            let book = ctx.books.open(args)?;
            let spec = book.spec(&read_cap)??;
            let base_unit = spec.base_unit;
            let entities: Vec<Json> = spec.entities.iter().map(|e| s(&e.code)).collect();
            let periods = book.periods(&read_cap)??;
            let accounts_count = book.accounts(&read_cap)??.len();
            let ctx = book.context();
            let mut by_state: Vec<(String, i128)> = Vec::new();
            for p in &periods {
                match by_state.iter_mut().find(|(n, _)| *n == p.state.name()) {
                    Some((_, n)) => *n += 1,
                    None => by_state.push((p.state.name().to_string(), 1)),
                }
            }
            // The base unit journaled at genesis, not a guess.
            let unit = ctx
                .units
                .get(base_unit)
                .map(|u| u.code.clone())
                .unwrap_or_default();
            out.event(
                "book",
                vec![
                    ("book_id", s(ctx.book_id.to_hex())),
                    ("base_unit", s(&unit)),
                    ("calendar", s(&ctx.calendar.id)),
                    ("periods", Json::Int(periods.len() as i128)),
                    (
                        "periods_by_state",
                        Json::Obj(
                            by_state
                                .into_iter()
                                .map(|(k, v)| (k, Json::Int(v)))
                                .collect(),
                        ),
                    ),
                    ("accounts", Json::Int(accounts_count as i128)),
                    (
                        "units_registered",
                        Json::Int(ctx.units.iter().count() as i128),
                    ),
                    ("entities", Json::Arr(entities)),
                ],
                &format!(
                    "book {} · calendar {} · {} periods · {} accounts · base unit {}",
                    ctx.book_id.to_hex(),
                    ctx.calendar.id,
                    periods.len(),
                    accounts_count,
                    unit
                ),
            );
            Ok(())
        }
        Some("fork") => crate::scenario::fork_receivership(ctx, args),
        other => Err(unhandled("book", other)),
    }
}

/// The demo scenarios `fa_demo::Scenario::parse` accepts, as `a|b|c`: the
/// usage text and every fix name exactly these, so they cannot drift.
fn demo_scenarios() -> String {
    fa_demo::SCENARIO_NAMES.join("|")
}

pub(super) fn demo_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    match args.positional.get(1).map(String::as_str) {
        Some("init") => {
            if args.flag_all("--scenario").len() > 1 {
                return Err(usage(
                    "--scenario may be supplied only once",
                    format!("--scenario {}", demo_scenarios()),
                ));
            }
            if args.flag_all("--seed").len() > 1 {
                return Err(usage("--seed may be supplied only once", "--seed 7"));
            }
            let scenario_name = args.require("--scenario", &demo_scenarios())?;
            let scenario = fa_demo::Scenario::parse(scenario_name).ok_or_else(|| {
                usage(
                    format!("unknown demo scenario `{scenario_name}`"),
                    format!("--scenario {}", demo_scenarios()),
                )
            })?;
            let seed_raw = args.flag("--seed").unwrap_or("7");
            let seed: u64 = seed_raw.parse().map_err(|_| {
                usage(
                    format!("--seed `{seed_raw}` must be an unsigned integer"),
                    "--seed 7",
                )
            })?;
            if ctx.books.is_held() {
                return Err(usage(
                    "`fa demo init` initializes a new demo book directory; a daemon serves an existing one",
                    "run `fa demo init --scenario retail --seed 7 --book <new dir>` without a daemon for that directory",
                ));
            }
            let dir = book_dir(args, ctx.files.cwd.as_deref())?;
            let keys_file = keys_path(args, &dir, ctx.files.cwd.as_deref());
            ctx.books.prepare_create(&dir)?;
            let initialized =
                fa_demo::init_dir(&dir, &keys_file, scenario, seed).map_err(demo_error_to_fail)?;
            let book = ctx.books.open(args)?;
            out.at_book(&book)?;
            let planted_facts: Vec<Json> = initialized
                .planted_facts
                .iter()
                .map(|f| {
                    Json::Obj(vec![
                        ("id".into(), s(&f.id)),
                        ("kind".into(), s(&f.kind)),
                        ("period".into(), s(&f.period)),
                        (
                            "entry_vids".into(),
                            Json::Arr(
                                f.entry_vids
                                    .iter()
                                    .map(|v| s(format!("{:032x}", v.0)))
                                    .collect(),
                            ),
                        ),
                        ("summary".into(), s(&f.summary)),
                    ])
                })
                .collect();
            out.event(
                "demo_initialized",
                vec![
                    ("book_id", s(initialized.book_id.to_hex())),
                    ("dir", s(dir.display().to_string())),
                    ("keys", s(keys_file.display().to_string())),
                    ("readme", s(initialized.readme.display().to_string())),
                    ("name", s(&initialized.name)),
                    ("scenario", s(initialized.scenario.as_str())),
                    ("seed", Json::Int(i128::from(initialized.seed))),
                    ("base_unit", s(&initialized.base_unit)),
                    ("calendar", s(&initialized.calendar)),
                    ("chart_template", s(&initialized.chart_template)),
                    ("accounts", Json::Int(initialized.accounts as i128)),
                    ("periods", Json::Int(initialized.periods as i128)),
                    ("documents", Json::Int(initialized.documents as i128)),
                    ("entries", Json::Int(initialized.entries as i128)),
                    (
                        "migration_run_vid",
                        s(format!("{:032x}", initialized.migration_run_vid.0)),
                    ),
                    ("checkpoint_oid", s(hex(&initialized.checkpoint_oid.0))),
                    ("journal_digest", s(hex(&initialized.journal_digest))),
                    ("head_seq", Json::Int(i128::from(initialized.head_seq.0))),
                    ("planted_facts", Json::Arr(planted_facts)),
                ],
                &format!(
                    "initialized demo book {} ({}, seed {}) in {} · {} accounts · {} periods · {} entries · head #{}",
                    initialized.book_id.to_hex(),
                    initialized.scenario.as_str(),
                    initialized.seed,
                    dir.display(),
                    initialized.accounts,
                    initialized.periods,
                    initialized.entries,
                    initialized.head_seq.0
                ),
            );
            Ok(())
        }
        other => Err(unhandled("demo", other)),
    }
}

/// Parse a CLI invocation (`argv`) against the embedded verb registry,
/// expanding aliases, checking verb/subcommand/flag membership, and validating
/// pure flag syntax (`--calendar`, `--date`, `--opening-date`, `--fiscal-year`,
/// `--reason`, `--to`) without touching the filesystem or opening a book.
pub fn parse_cli_invocation(argv: &[String]) -> Result<Args, UsageError> {
    let reg = verbs::registry().map_err(|e| UsageError {
        message: format!("the embedded verb registry: {e}"),
        fix: "run `fa --help`".to_string(),
    })?;
    let aliased = apply_flag_aliases(argv, reg);
    let mut args = args::parse(&aliased, &reg.value_flags(), &reg.switches())?;
    if args.asks_version() {
        return Ok(args);
    }
    let typed = args.positional.clone();
    expand_command(&mut args, reg)?;
    let to_usage = |f: Fail| match f {
        Fail::Usage(u) => u,
        other => UsageError {
            message: match other {
                Fail::Internal(m) | Fail::Io(m) | Fail::Environment(m) => m,
                Fail::Refusal(r) => r.message,
                Fail::RefusalDetail(boxed) => boxed.0.message,
                Fail::Book(b) => b.to_string(),
                Fail::Verification { message, .. } => message,
                Fail::Usage(u) => u.message,
            },
            fix: "run `fa --help`".to_string(),
        },
    };
    let Some(word) = args.positional.first().cloned() else {
        check_flags(reg, None, &args, &typed).map_err(to_usage)?;
        return Ok(args);
    };
    let Some(verb) = reg.verb(&word) else {
        return Err(super::help_docs::unknown_command(reg, &args.positional));
    };
    if let Some(default) = &verb.default_subcommand
        && args.positional.len() == 1
        && !args.switch("--help")
    {
        args.positional.push(default.clone());
    }
    check_flags(reg, Some(verb), &args, &typed).map_err(to_usage)?;
    if args.switch("--help") {
        return Ok(args);
    }
    if !verb.subcommands.is_empty() {
        let joined = verb.subcommands.join("|");
        match args.positional.get(1) {
            Some(sub) if verb.subcommands.contains(sub) => {}
            Some(sub) => {
                return Err(UsageError {
                    message: format!("`fa {}` has no subcommand `{sub}`", verb.name),
                    fix: match nearest(
                        sub,
                        &verb
                            .subcommands
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>(),
                    ) {
                        Some(n) => format!("did you mean `fa {} {n}`?", verb.name),
                        None => format!("fa {} {joined}", verb.name),
                    },
                });
            }
            None => {
                return Err(UsageError {
                    message: format!("`fa {}` needs a subcommand: {joined}", verb.name),
                    fix: format!("fa {} {joined} (see `fa {} --help`)", verb.name, verb.name),
                });
            }
        }
    }
    let _ = date_flag(&args, DateDay(0)).map_err(&to_usage)?;
    if let Some(d) = args.flag("--opening-date") {
        DateDay::parse(d).map_err(|e| UsageError {
            message: format!("--opening-date `{d}`: {e:?}"),
            fix: "--opening-date YYYY-MM-DD".to_string(),
        })?;
    }
    if args.flag("--calendar").is_some()
        || args.flag("--year-start-month").is_some()
        || args.flag("--adjustment-periods").is_some()
    {
        let kind = args.flag("--calendar").unwrap_or("monthly");
        let adj: u8 = args
            .flag("--adjustment-periods")
            .unwrap_or("1")
            .parse()
            .map_err(|_| UsageError {
                message: "--adjustment-periods must be 0..=4".to_string(),
                fix: "--adjustment-periods 1".to_string(),
            })?;
        // A custom calendar's syntax is its --periods file, read by book create.
        if kind != "custom" {
            parse_cli_calendar(kind, args.flag("--year-start-month"), adj).map_err(&to_usage)?;
        }
    }
    if let Some(fy) = args.flag("--fiscal-year") {
        fy.parse::<i32>().map_err(|_| UsageError {
            message: "--fiscal-year must be a year".to_string(),
            fix: "--fiscal-year 2026".to_string(),
        })?;
    }
    if let Some(sc) = args.flag("--scenario") {
        fa_demo::Scenario::parse(sc).ok_or_else(|| UsageError {
            message: format!("unknown demo scenario `{sc}`"),
            fix: format!("--scenario {}", demo_scenarios()),
        })?;
    }
    if let Some(sd) = args.flag("--seed") {
        sd.parse::<u64>().map_err(|_| UsageError {
            message: format!("--seed `{sd}` must be an unsigned integer"),
            fix: "--seed 7".to_string(),
        })?;
    }
    Ok(args)
}

pub(crate) fn demo_error_to_fail(error: fa_demo::DemoError) -> Fail {
    match error {
        fa_demo::DemoError::Book(book) => Fail::Book(book),
        fa_demo::DemoError::Refusal(refusal) => Fail::Refusal(refusal),
        fa_demo::DemoError::Verification(message) => Fail::Verification {
            message,
            detail: Json::Null,
            cite: Some("plan §15.3 (exit 8 verification failure), §16 (self-verified demo init)".into()),
            fix: Some(
                "inspect the demo book with `fa verify book --book <dir>` and report the verification mismatch"
                    .into(),
            ),
        },
    }
}
