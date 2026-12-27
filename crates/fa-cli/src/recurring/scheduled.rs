//! Scheduled work and what each item waits for (`fa-r8zg.33`): scheduled
//! reversals, recurring entries and asset schedules in one list. `fa schedule
//! list`, `fa period open` and `fa triage` read it.

use fa::{Book, reversal_reason};
use fa_journal::{ClockWaitReason, DueReversal, ReversalStatus};
use fa_model::asset_cost::AssetCostKind;
use fa_policy::Capability;
use fa_time::{DateDay, PeriodKind, PeriodState};
use fgdb_types::VId;

use super::SWEEP_USAGE;
use crate::args::Args;
use crate::cli::{Ctx, Fail, usage};
use crate::json::{Json, obj, s};

/// Where one scheduled item stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// In the journal: an opening minted it.
    Minted,
    /// The book's clock has reached its date; the next sweep posts it.
    Due,
    /// Its date, its period or the book's clock has not come yet.
    Waiting,
    /// The scheduler may not post it; a person has to act.
    Blocked,
    /// A person charges it, period by period.
    ByCommand,
    Complete,
    Cancelled,
}

impl Stage {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Minted => "minted",
            Self::Due => "due",
            Self::Waiting => "waiting",
            Self::Blocked => "blocked",
            Self::ByCommand => "by_command",
            Self::Complete => "complete",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One scheduled item, for a person or an agent to act on.
#[derive(Clone, Debug)]
pub(crate) struct Item {
    pub(crate) kind: &'static str,
    /// The schedule's name; a reversal has none.
    name: Option<String>,
    /// The entry a reversal reverses, or the schedule itself.
    entry: VId,
    pub(crate) date: Option<DateDay>,
    pub(crate) period: Option<String>,
    pub(crate) stage: Stage,
    /// A stable code for a waiting or blocked item.
    pub(crate) reason: Option<&'static str>,
    detail: Option<String>,
    /// The reversal an opening minted.
    reversal: Option<VId>,
    next: Option<String>,
}

impl Item {
    pub(crate) fn json(&self) -> Json {
        obj(vec![
            ("kind", s(self.kind)),
            ("name", self.name.as_ref().map_or(Json::Null, s)),
            ("entry", s(format!("{:032x}", self.entry.0))),
            (
                "date",
                self.date.map_or(Json::Null, |date| s(date.render())),
            ),
            ("period", self.period.as_ref().map_or(Json::Null, s)),
            ("state", s(self.stage.name())),
            ("reason", self.reason.map_or(Json::Null, s)),
            ("detail", self.detail.as_ref().map_or(Json::Null, s)),
            (
                "reversal",
                self.reversal
                    .map_or(Json::Null, |vid| s(format!("{:032x}", vid.0))),
            ),
            ("next_command", self.next.as_ref().map_or(Json::Null, s)),
        ])
    }

    pub(crate) fn line(&self) -> String {
        let mut line = format!(
            "{} {}{}{}: {}",
            self.kind,
            self.name
                .clone()
                .unwrap_or_else(|| format!("of {:032x}", self.entry.0)),
            self.date
                .map_or_else(String::new, |date| format!(" on {}", date.render())),
            self.period
                .as_ref()
                .map_or_else(String::new, |period| format!(" ({period})")),
            self.stage.name(),
        );
        if let Some(detail) = &self.detail {
            line.push_str(&format!(", {detail}"));
        }
        if let Some(next) = &self.next {
            line.push_str(&format!("; next: {next}"));
        }
        line
    }

    /// Its period has been opened, or the book already holds later entries:
    /// only the book's clock is behind.
    pub(crate) fn waits_for_clock(&self) -> bool {
        self.stage == Stage::Waiting && self.reason != Some("period_not_open")
    }

    /// A sweep now would post it, or at least move it on: the clock is all
    /// it waits for, and no later date is known to be needed.
    pub(crate) fn wants_sweep(&self) -> bool {
        self.stage == Stage::Due
            || matches!(
                self.reason,
                Some("no_clock_record" | "clock_not_corroborated")
            )
    }

    /// No sweep helps until a person confirms the gap in the book's clock.
    pub(crate) fn wants_confirmation(&self) -> bool {
        self.reason == Some("clock_gap")
    }
}

fn clock_detail(reason: ClockWaitReason) -> String {
    match reason {
        ClockWaitReason::NoClockRecord => "the book has no clock record".into(),
        ClockWaitReason::ClockNotCorroborated => {
            "the latest clock record was not confirmed by its host's timer".into()
        }
        ClockWaitReason::ClockRecordBeforeDate {
            latest_tick_day,
            reverse_on,
        } => format!(
            "the latest clock record is from {latest_tick_day}; sweep on or after {reverse_on}"
        ),
        ClockWaitReason::ClockGap(gap) => format!(
            "the latest clock record says {}, {} days after the last confirmed one; if that is right, a person confirms it, otherwise correct this host's clock and run {SWEEP}",
            fa_time::UtcInstant::from_unix_ns(gap.latest.observed_utc_ns),
            gap.days(),
        ),
    }
}

const SWEEP: &str = "fa sweep now";
pub(crate) const CONFIRM_CLOCK: &str = "fa schedule confirm-clock --reason <why>";

/// The command that gives the book the clock record it lacks.
const fn clock_command(reason: ClockWaitReason) -> &'static str {
    match reason {
        ClockWaitReason::ClockGap(_) => CONFIRM_CLOCK,
        ClockWaitReason::NoClockRecord
        | ClockWaitReason::ClockNotCorroborated
        | ClockWaitReason::ClockRecordBeforeDate { .. } => SWEEP,
    }
}

/// The command that makes `period` admit postings.
fn open_command(
    book: &Book,
    periods: &[fa_journal::rows::PeriodRow],
    period: &str,
    date: DateDay,
) -> Option<String> {
    if periods.iter().any(|row| row.code == period) {
        return Some(format!("fa period open {period}"));
    }
    book.context()
        .calendar
        .fiscal_year_of(date)
        .ok()
        .map(|year| format!("fa period create --fiscal-year {year}"))
}

/// The command by which a person reverses `entry`, which was due on `due`. A
/// closed or locked period takes no more reversals, so the correction then
/// belongs to the first open period after it; with none open, the next
/// period is opened first.
fn by_hand(
    book: &Book,
    periods: &[fa_journal::rows::PeriodRow],
    entry: VId,
    due: &fa_journal::schedule::Schedule,
) -> Option<String> {
    let admits = |row: &&fa_journal::rows::PeriodRow| {
        row.kind == PeriodKind::Normal
            && matches!(row.state, PeriodState::Open | PeriodState::SoftClosed)
    };
    let own = periods.iter().find(|row| row.code == due.period);
    let day = match own {
        Some(row) if matches!(row.state, PeriodState::Closed | PeriodState::Locked) => {
            let later = || {
                periods
                    .iter()
                    .filter(|later| later.kind == PeriodKind::Normal && later.start >= row.end)
            };
            match later().filter(admits).min_by_key(|later| later.start) {
                Some(open) => open.start,
                None => {
                    return match later()
                        .filter(|later| later.state == PeriodState::Future)
                        .min_by_key(|later| later.start)
                    {
                        Some(next) => Some(format!("fa period open {}", next.code)),
                        // Every declared period is closed: `end` is the first
                        // day after a period, so the last one names the year
                        // to declare.
                        None => {
                            let day = later().map(|later| later.end).max().unwrap_or(row.end);
                            open_command(book, periods, "", day)
                        }
                    };
                }
            }
        }
        _ => due.reverse_on,
    };
    Some(format!(
        "fa reverse {:032x} --effective {} --reason Other --description <why>",
        entry.0,
        day.render()
    ))
}

/// A scheduled reversal that the journal does not hold.
pub(crate) fn unrecorded(
    book: &Book,
    periods: &[fa_journal::rows::PeriodRow],
    due: &DueReversal,
) -> Item {
    let schedule = &due.schedule;
    let (stage, reason, detail, next) = match &due.status {
        ReversalStatus::Due => (Stage::Due, None, None, Some(SWEEP.to_string())),
        ReversalStatus::Waiting { period } => (
            Stage::Waiting,
            Some("period_not_open"),
            Some(format!("{period} is not open")),
            open_command(book, periods, period, schedule.reverse_on),
        ),
        ReversalStatus::WaitingForClock { reason } => (
            Stage::Waiting,
            Some(reason.code()),
            Some(clock_detail(*reason)),
            Some(clock_command(*reason).to_string()),
        ),
        status @ ReversalStatus::Blocked { .. } => (
            Stage::Blocked,
            Some("scheduler_refused"),
            Some(reversal_reason(status)),
            by_hand(book, periods, schedule.target.vid, schedule),
        ),
        status @ ReversalStatus::Undone { standing } => (
            Stage::Blocked,
            Some("reversal_undone"),
            Some(reversal_reason(status)),
            by_hand(book, periods, *standing, schedule),
        ),
    };
    Item {
        kind: "reversal",
        name: None,
        entry: schedule.target.vid,
        date: Some(schedule.reverse_on),
        period: Some(schedule.period.clone()),
        stage,
        reason,
        detail,
        reversal: None,
        next,
    }
}

/// A scheduled reversal that a close went ahead without. Its period admits
/// no scheduled reversal any more, whatever it waited for.
pub(crate) fn left_out(due: &DueReversal) -> Item {
    let schedule = &due.schedule;
    Item {
        kind: "reversal",
        name: None,
        entry: schedule.target.vid,
        date: Some(schedule.reverse_on),
        period: Some(schedule.period.clone()),
        stage: Stage::Blocked,
        reason: Some("period_closed"),
        detail: Some(format!(
            "left out of the close ({})",
            reversal_reason(&due.status)
        )),
        reversal: None,
        next: None,
    }
}

/// A scheduled reversal that opening its period minted.
pub(crate) fn minted(period: &str, target: VId, reversal: VId) -> Item {
    Item {
        kind: "reversal",
        name: None,
        entry: target,
        date: None,
        period: Some(period.to_string()),
        stage: Stage::Minted,
        reason: None,
        detail: None,
        reversal: Some(reversal),
        next: None,
    }
}

/// Every scheduled reversal the journal does not hold, and every recurring
/// entry, each with what it waits for.
pub(crate) fn automatic(book: &Book, capability: &Capability) -> Result<Vec<Item>, Fail> {
    let periods = book.periods(capability)??;
    let mut items: Vec<Item> = book
        .reversal_schedules_status(capability)??
        .iter()
        .map(|due| unrecorded(book, &periods, due))
        .collect();
    let schedules = book.recurring_schedules(capability)??;
    if !schedules.is_empty() {
        let today = book.clock_day(capability)??;
        items.extend(
            schedules
                .iter()
                .map(|row| recurring(book, &periods, today, row)),
        );
    }
    Ok(items)
}

fn recurring(
    book: &Book,
    periods: &[fa_journal::rows::PeriodRow],
    today: Result<DateDay, ClockWaitReason>,
    row: &fa::RecurringView,
) -> Item {
    let mut item = Item {
        kind: "recurring",
        name: Some(row.name.clone()),
        entry: row.schedule,
        date: row.next_date,
        period: None,
        stage: Stage::Complete,
        reason: None,
        detail: None,
        reversal: None,
        next: None,
    };
    if row.cancelled_at.is_some() {
        item.stage = Stage::Cancelled;
        item.date = None;
        return item;
    }
    if let Some(refusal) = &row.blocked {
        item.stage = Stage::Blocked;
        item.reason = Some(
            if refusal.code == fa_journal::refusal::code::FOREIGN_UNVALUED {
                "foreign_unvalued"
            } else {
                "cadence_refused"
            },
        );
        item.detail = Some(refusal.message.clone());
        item.next = Some(format!(
            "fa schedule recurring cancel {} --reason <why>",
            crate::cli::quoted_argument(&row.name)
        ));
        return item;
    }
    let Some(date) = row.next_date else {
        return item;
    };
    let period = periods.iter().find(|period| {
        matches!(period.kind, PeriodKind::Normal | PeriodKind::Historical)
            && period.start <= date
            && date < period.end
    });
    item.period = period.map(|period| period.code.clone());
    item.stage = Stage::Waiting;
    let Some(period) = period.filter(|period| period.state != PeriodState::Future) else {
        let code = item.period.clone().unwrap_or_default();
        item.reason = Some("period_not_open");
        item.detail = Some(if code.is_empty() {
            format!("no period holds {date}")
        } else {
            format!("{code} is not open")
        });
        item.next = open_command(book, periods, &code, date);
        return item;
    };
    let wait = match today {
        Ok(today) if date > today => Some(ClockWaitReason::ClockRecordBeforeDate {
            latest_tick_day: today,
            reverse_on: date,
        }),
        Ok(_) => None,
        Err(reason) => Some(reason),
    };
    item.next = Some(wait.map_or(SWEEP, clock_command).to_string());
    if let Some(reason) = wait {
        item.reason = Some(reason.code());
        item.detail = Some(clock_detail(reason));
    } else if period.state == PeriodState::Open {
        item.stage = Stage::Due;
    } else {
        // The sweep names the refusal of a closed period and its fix.
        item.stage = Stage::Blocked;
        item.reason = Some("period_closed");
        item.detail = Some(format!("{} is {}", period.code, period.state.name()));
    }
    item
}

/// Every asset schedule. No sweep charges them: `fa depreciate` or
/// `fa amortize` does, one period at a time.
fn assets(book: &mut Book, capability: &Capability) -> Result<Vec<Item>, Fail> {
    let register = book.asset_register(None, capability)??;
    let mut periods = book.periods(capability)??;
    periods.sort_by_key(|period| period.start);
    let normal: Vec<&str> = periods
        .iter()
        .filter(|period| period.kind == PeriodKind::Normal)
        .map(|period| period.code.as_str())
        .collect();
    Ok(register
        .rows
        .iter()
        .map(|row| {
            let spec = &row.schedule.spec;
            let mut item = Item {
                kind: "asset",
                name: Some(spec.name.clone()),
                entry: row.schedule.entry.vid,
                date: None,
                period: None,
                stage: Stage::ByCommand,
                reason: None,
                detail: None,
                reversal: None,
                next: None,
            };
            if !row.source_live {
                item.stage = Stage::Cancelled;
                item.detail = Some("its acquisition was reversed".into());
                return item;
            }
            if row.remaining_depreciable.mantissa == 0 {
                item.stage = Stage::Complete;
                return item;
            }
            item.period = match &row.covered_through {
                None => Some(spec.first_period.code.clone()),
                Some(covered) => normal
                    .iter()
                    .position(|code| *code == covered.code)
                    .and_then(|at| normal.get(at + 1))
                    .map(|code| (*code).to_string()),
            };
            let verb = match spec.kind {
                AssetCostKind::Depreciation => "depreciate",
                AssetCostKind::Amortization => "amortize",
            };
            item.detail = Some(format!("fa {verb} charges it, one period at a time"));
            item.next = item.period.as_ref().map(|period| {
                format!(
                    "fa {verb} --schedule {name} --period {period} --key {name}-{period} --evidence D:<oid> --dry-run",
                    name = spec.name
                )
            });
            item
        })
        .collect())
}

/// `fa schedule list`.
pub(super) fn list(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const USAGE: &str = "fa schedule list --book <dir> [--json]";
    if args.positional.len() != 2 {
        return Err(usage("schedule list takes no name", USAGE));
    }
    super::options(args, &[], false)?;
    let capability = ctx.capability(args, &["read"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::cli::admit_whole_book_read(book, &capability, &[], "listing scheduled work")
    })?;
    let clock = book.clock_day(&capability)??;
    let mut items = automatic(&book, &capability)?;
    items.extend(assets(&mut book, &capability)?);
    items.sort_by_key(|item| (item.date.is_none(), item.date, item.kind, item.entry));
    let count =
        |stage: Stage| Json::Int(items.iter().filter(|item| item.stage == stage).count() as i128);
    let mut human = vec![match clock {
        Ok(day) => format!("The book's clock has reached {day}."),
        Err(reason @ ClockWaitReason::ClockGap(_)) => format!(
            "The book's clock gives no day: {}. {}",
            clock_detail(reason),
            super::CONFIRM_USAGE
        ),
        Err(reason) => format!(
            "The book's clock gives no day: {}. {SWEEP_USAGE}",
            clock_detail(reason)
        ),
    }];
    if items.is_empty() {
        human.push("Nothing is scheduled.".into());
    }
    human.extend(items.iter().map(Item::line));
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "scheduled_work",
        vec![
            ("clock_day", clock.map_or(Json::Null, |day| s(day.render()))),
            (
                "clock_wait",
                clock.err().map_or(Json::Null, |reason| s(reason.code())),
            ),
            ("due", count(Stage::Due)),
            ("waiting", count(Stage::Waiting)),
            ("blocked", count(Stage::Blocked)),
            (
                "scheduled",
                Json::Arr(items.iter().map(Item::json).collect()),
            ),
        ],
        &human.join("\n"),
    );
    Ok(())
}
