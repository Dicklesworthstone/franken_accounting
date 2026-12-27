//! Approved recurring fixed entries. Time is supplied only by committed ticks.

mod recognize;
pub(crate) mod scheduled;

use std::fmt::Write;
use std::num::NonZeroU32;

use fa::{RecurringPlan, RecurringRecorded, RecurringSpec};
use fa_model::{ApprovalRef, EntryClass};
use fa_time::{DateDay, MonthEndPolicy};
use fgdb_types::CommitSeq;

use crate::args::Args;
use crate::cli::{
    Ctx, Fail, hex, parse_json, parse_vid, read_review_bytes, recurring_template, usage,
};
use crate::json::{Json, obj, s};

const HELP: &str = "fa schedule recurring create <name> --template <entry.json|-> --every-months N --month-end PreserveDay|ClampToMonthEnd|LastDayStaysLast [--end YYYY-MM-DD] --dry-run [--plan-out <new-file>]; then create <name> --plan <file|hex|-> --approval <vid>; or list [--as-known-at HEAD|<seq>]; or cancel <name> --reason <text>";
const SWEEP_USAGE: &str = "fa sweep now --book <dir> [--no-tick] [--json]   (records this host's clock in the book, then releases due holds, mints due reversals and posts due recurring entries; --no-tick sweeps under the latest recorded clock time and records none)";
const CONFIRM_USAGE: &str = "fa schedule confirm-clock --reason <why> --yes [--as <principal>] --book <dir> [--json]   (a person confirms that the time since the book's last confirmed clock record really passed; records this host's clock under their name. Needed only after FA-REF-217)";
const FLAGS: &[&str] = &[
    "--account",
    "--source",
    "--start",
    "--template",
    "--every-months",
    "--month-end",
    "--end",
    "--plan",
    "--plan-out",
    "--approval",
    "--reason",
    "--as-known-at",
    "--known-at",
];

fn options(args: &Args, allowed: &[&str], dry_run: bool) -> Result<(), Fail> {
    for flag in FLAGS {
        let values = args.flag_all(flag);
        if !values.is_empty() && !allowed.contains(flag) {
            return Err(usage(
                format!("{flag} is not used by this recurring operation"),
                HELP,
            ));
        }
        if values.len() > 1 && *flag != "--approval" {
            return Err(usage(format!("{flag} must be supplied only once"), HELP));
        }
    }
    if args.switch("--dry-run") && !dry_run {
        return Err(usage(
            "--dry-run prepares a recurring creation proposal only",
            HELP,
        ));
    }
    Ok(())
}

fn month_end(value: &str) -> Result<MonthEndPolicy, Fail> {
    match value {
        "PreserveDay" => Ok(MonthEndPolicy::PreserveDay),
        "ClampToMonthEnd" => Ok(MonthEndPolicy::ClampToMonthEnd),
        "LastDayStaysLast" => Ok(MonthEndPolicy::LastDayStaysLast),
        _ => Err(usage(
            "--month-end must name an explicit registered calendar policy",
            HELP,
        )),
    }
}

fn month_end_name(value: MonthEndPolicy) -> &'static str {
    match value {
        MonthEndPolicy::PreserveDay => "PreserveDay",
        MonthEndPolicy::ClampToMonthEnd => "ClampToMonthEnd",
        MonthEndPolicy::LastDayStaysLast => "LastDayStaysLast",
    }
}

fn recorded(name: &str, value: &RecurringRecorded) -> Vec<(&'static str, Json)> {
    vec![
        ("name", s(name)),
        ("schedule", s(format!("{:032x}", value.schedule.0))),
        (
            "control_entry",
            s(format!("{:032x}", value.control_entry.vid.0)),
        ),
        ("recorded_at", Json::Int(i128::from(value.recorded_at.0))),
        ("already_recorded", Json::Bool(value.already_recorded)),
    ]
}

pub(crate) fn schedule_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.get(1).map(String::as_str) != Some("recognize")
        && (args.flag("--through-period").is_some()
            || args.flag("--revenue").is_some()
            || args.switch("--progress"))
    {
        return Err(usage(
            "--through-period, --revenue and --progress apply only to schedule recognize",
            HELP,
        ));
    }
    if args.switch("--no-tick") && args.positional.get(1).map(String::as_str) != Some("sweep") {
        return Err(usage("--no-tick applies only to the sweep", SWEEP_USAGE));
    }
    match args.positional.get(1).map(String::as_str) {
        Some("recognize") => recognize::forecast(ctx, args),
        Some("asset") => crate::asset::schedule_cmd(ctx, args),
        Some("recurring") => match args.positional.get(2).map(String::as_str) {
            Some("create") => create(ctx, args),
            Some("list") => list(ctx, args),
            Some("cancel") => cancel(ctx, args),
            _ => Err(usage("recurring needs create, list or cancel", HELP)),
        },
        Some("list") => scheduled::list(ctx, args),
        Some("sweep") => sweep(ctx, args),
        Some("confirm-clock") => confirm_clock(ctx, args),
        _ => Err(usage(
            "schedule needs list, asset, recurring, recognize, sweep or confirm-clock",
            HELP,
        )),
    }
}

fn sweep(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "sweep takes no extra positional arguments",
            SWEEP_USAGE,
        ));
    }
    options(args, &[], false)?;
    // A daemon has journaled its own clock for this command already. Any
    // other host records its clock here, or the book would have no time to
    // sweep under (plan 7.1a).
    let records_time = !args.switch("--no-tick") && !ctx.time_already_recorded();
    let user_cap =
        if ctx.authority().is_some() || args.flag("--as").is_some_and(|who| who != "system") {
            let ops: &[&str] = if records_time {
                &["post", "read", "witness"]
            } else {
                &["post", "read"]
            };
            Some(ctx.capability(args, ops)?)
        } else {
            None
        };
    let mut book = ctx.books.open_admitted(args, |book| {
        if let Some(cap) = &user_cap {
            let system = fa_journal::rows::system_principal(book.context().book_id);
            if cap.profile() != fa_policy::Profile::System || cap.holder() != system {
                return Err(Fail::Refusal(fa_journal::Refusal::new(
                    fa_journal::refusal::code::CAPABILITY,
                    fa_journal::exit::SAFETY,
                    format!(
                        "the sweep runs as the book's System principal {:032x}; this request is principal {:032x} under a {} capability",
                        system.0,
                        cap.holder().0,
                        cap.profile().name()
                    ),
                    "plan §5.4 (the sweep runs as the System principal), sod_policy.toml expiry-sweep / reversal-sweep",
                    "run the sweep from the daemon (its System capability); a person releases a hold with Resolution(Voids) or reverses an entry by hand",
                )));
            }
            if records_time && !cap.holds(fa_policy::Op::Witness) {
                let mut refusal = fa_journal::policy::refusal(&fa_policy::Denial::MissingOp {
                    op: fa_policy::Op::Witness,
                    what: "recording this host's clock before the sweep".into(),
                });
                refusal.fix = "run fa sweep now --no-tick to sweep under the book's latest recorded clock time, or use a System capability that also holds witness".into();
                return Err(Fail::Refusal(refusal));
            }
            book.admit_current(cap)??;
        }
        Ok(())
    })?;
    let capability = match user_cap {
        Some(cap) => cap,
        None => {
            let system = fa_journal::rows::system_principal(book.context().book_id);
            fa_policy::Capability::new(
                system,
                fa_policy::Profile::System,
                &[
                    fa_policy::Op::Post,
                    fa_policy::Op::Read,
                    fa_policy::Op::Witness,
                ],
                system,
            )
            .map_err(|e| Fail::Internal(e.to_string()))?
        }
    };
    if records_time {
        book.record_command_tick(&capability)??;
    }
    let (swept, index_through) =
        book.sweep_now_with_index_watermark(&capability, fa_model::limits::MAX_BATCH_ENTRIES)??;
    let index_through = index_through.unwrap_or(CommitSeq::ORIGIN).0;
    let head = book.head(&capability)??;
    let tick = book.corroborated_tick_at(&capability, head)??;
    let tick_source = match &tick {
        Some(tick) => tick_source(&book, &capability, tick.entry)?,
        None => None,
    };
    let due_holds_remaining = book.due_holds(&capability)??.len();
    let due_reversals_remaining = book
        .due_reversals(&capability)??
        .iter()
        .filter(|r| r.status == fa_journal::ReversalStatus::Due)
        .count();
    let expired: usize = swept.expiry.iter().map(|b| b.expired.len()).sum();
    let reversals_minted: usize = swept.reversals.iter().map(|b| b.minted.len()).sum();
    let reversals_blocked: usize = swept.reversals.iter().map(|b| b.blocked.len()).sum();
    let recurring_posted: usize = swept.recurring.iter().map(|b| b.posted.len()).sum();
    let recurring_blocked: usize = swept.recurring.iter().map(|b| b.blocked.len()).sum();
    let mut human = format!(
        "swept: {expired} hold(s) expired across {} batch(es), {reversals_minted} reversal(s) minted ({reversals_blocked} blocked) across {} batch(es), {recurring_posted} recurring occurrence(s) posted ({recurring_blocked} blocked) across {} batch(es); index through {index_through}",
        swept.expiry.len(),
        swept.reversals.len(),
        swept.recurring.len()
    );
    if let Some(tick) = &tick {
        let _ = write!(
            human,
            "\n  under the book's clock at {} ({})",
            fa_time::UtcInstant::from_unix_ns(tick.observed_utc_ns),
            match tick_source {
                Some("command_clock") => "read by a command on its host",
                Some("confirmed_clock") => "read by a command and confirmed by a person",
                _ => "read by the daemon",
            }
        );
    }
    let mut blocked_recurring = Vec::with_capacity(recurring_blocked);
    for blocked in swept.recurring.iter().flat_map(|batch| &batch.blocked) {
        let date = blocked.date.map(|date| date.to_string());
        let refusal = &blocked.refusal;
        let _ = write!(
            human,
            "\n  {} occurrence {} ({}) [{}] {}\n    Fix: {}",
            blocked.name,
            blocked.index,
            date.as_deref().unwrap_or("no calendar date"),
            refusal.code,
            refusal.message,
            refusal.fix,
        );
        blocked_recurring.push(obj(vec![
            ("schedule", s(&blocked.name)),
            ("index", Json::Int(i128::from(blocked.index))),
            ("date", date.map_or(Json::Null, s)),
            ("code", s(refusal.code)),
            ("message", s(&refusal.message)),
            ("cite", s(&refusal.cite)),
            ("fix_hint", s(&refusal.fix)),
        ]));
    }
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "swept",
        vec![
            (
                "tick_entry",
                tick.as_ref()
                    .map_or(Json::Null, |t| s(format!("{:032x}", t.entry.0))),
            ),
            (
                "tick_utc_ns",
                tick.as_ref()
                    .map_or(Json::Null, |t| Json::Int(i128::from(t.observed_utc_ns))),
            ),
            ("tick_source", tick_source.map_or(Json::Null, s)),
            ("expiry_batches", Json::Int(swept.expiry.len() as i128)),
            ("expired", Json::Int(expired as i128)),
            ("reversal_batches", Json::Int(swept.reversals.len() as i128)),
            ("reversals_minted", Json::Int(reversals_minted as i128)),
            ("reversals_blocked", Json::Int(reversals_blocked as i128)),
            (
                "recurring_batches",
                Json::Int(swept.recurring.len() as i128),
            ),
            ("recurring_posted", Json::Int(recurring_posted as i128)),
            ("recurring_blocked", Json::Int(recurring_blocked as i128)),
            (
                "blocked_recurring_occurrences",
                Json::Arr(blocked_recurring),
            ),
            (
                "due_holds_remaining",
                Json::Int(due_holds_remaining as i128),
            ),
            (
                "due_reversals_remaining",
                Json::Int(due_reversals_remaining as i128),
            ),
            ("index_through", Json::Int(i128::from(index_through))),
        ],
        &human,
    );
    Ok(())
}

/// `fa schedule confirm-clock` (plan 7.1a, `fa-r8zg.56`). One reading more
/// than 366 days after the last confirmed one proves nothing by itself: a
/// wrong clock looks the same. A person says the time passed, and why.
fn confirm_clock(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage("confirm-clock takes no name", CONFIRM_USAGE));
    }
    options(args, &["--reason"], false)?;
    let reason = args.require(
        "--reason",
        "why the book went so long without a clock record",
    )?;
    if reason.trim().is_empty() {
        return Err(usage("--reason must not be empty", CONFIRM_USAGE));
    }
    let capability = ctx.capability(args, &["read", "witness"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::cli::admit_whole_book_read(
            book,
            &capability,
            &[fa_policy::Op::Witness],
            "confirming a clock gap",
        )
    })?;
    let gap = book.clock_gap(&capability)??;
    // The kernel refuses a book without a gap, and anyone but a person.
    let confirmed = book.confirm_clock_gap(reason, &capability)??;
    let gap = gap.ok_or_else(|| Fail::Internal("a confirmed clock gap was not read".into()))?;
    let instant = fa_time::UtcInstant::from_unix_ns;
    let tick = |tick: fa_journal::Tick| {
        (
            s(format!("{:032x}", tick.entry.0)),
            Json::Int(i128::from(tick.observed_utc_ns)),
        )
    };
    let (last_entry, last_ns) = tick(gap.corroborated);
    let (first_entry, first_ns) = tick(gap.latest);
    let (tick_entry, tick_ns) = tick(confirmed.tick);
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "clock_gap_confirmed",
        vec![
            ("last_confirmed_entry", last_entry),
            ("last_confirmed_utc_ns", last_ns),
            ("first_reading_entry", first_entry),
            ("first_reading_utc_ns", first_ns),
            ("gap_days", Json::Int(i128::from(gap.days()))),
            ("tick_entry", tick_entry),
            ("tick_utc_ns", tick_ns),
            (
                "confirmed_by",
                s(format!("{:032x}", capability.holder().0)),
            ),
            (
                "recorded_at",
                Json::Int(i128::from(confirmed.recorded_at.0)),
            ),
        ],
        &format!(
            "Confirmed: {} days passed after the book's last confirmed clock record ({}). Its clock now stands at {}. Next: fa sweep now",
            gap.days(),
            instant(gap.corroborated.observed_utc_ns),
            instant(confirmed.tick.observed_utc_ns),
        ),
    );
    Ok(())
}

/// Who read the clock that a tick records.
fn tick_source(
    book: &fa::Book,
    capability: &fa_policy::Capability,
    entry: fgdb_types::VId,
) -> Result<Option<&'static str>, Fail> {
    let Some((entry, _)) = book.read_entry(capability, entry)?? else {
        return Ok(None);
    };
    Ok(match entry.proposal.control {
        Some(fa_model::ControlPayload::TimeTick { source, .. }) => Some(match source {
            fa_journal::sweep::SOURCE_COMMAND_CLOCK => "command_clock",
            fa_journal::sweep::SOURCE_CONFIRMED_CLOCK => "confirmed_clock",
            _ => "daemon_clock",
        }),
        _ => None,
    })
}

fn create(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, _, name] = args.positional.as_slice() else {
        return Err(usage(
            "recurring create needs exactly one schedule name",
            HELP,
        ));
    };
    options(
        args,
        &[
            "--template",
            "--every-months",
            "--month-end",
            "--end",
            "--plan",
            "--plan-out",
            "--approval",
        ],
        true,
    )?;
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let bound = ctx.authority().is_some();
    enum RecurringInput<'a> {
        Commit(Box<RecurringPlan>, Vec<ApprovalRef>),
        Prepare {
            document: Json,
            every_months: NonZeroU32,
            month_end: MonthEndPolicy,
            end: Option<DateDay>,
            plan_out: Option<&'a str>,
        },
    }
    let mut parsed_input = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit(
            &capability,
            &fa_policy::Intent {
                principal,
                trunk: true,
                op: fa_policy::Op::Post,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.read_scope(principal, &capability)??;
        if let Some(source) = args.flag("--plan") {
            if args.switch("--dry-run")
                || [
                    "--template",
                    "--every-months",
                    "--month-end",
                    "--end",
                    "--plan-out",
                ]
                .iter()
                .any(|flag| args.flag(flag).is_some())
            {
                return Err(usage(
                    "a saved recurring plan carries the complete approved template and cadence",
                    HELP,
                ));
            }
            let bytes = read_review_bytes(&ctx.files, source, bound)?;
            let plan = RecurringPlan::decode(&bytes)
                .map_err(|error| usage(format!("recurring plan: {error}"), HELP))?;
            if plan.spec().name != *name {
                return Err(usage(
                    "the saved recurring plan names a different schedule",
                    HELP,
                ));
            }
            let digest = plan.proposal_digest().map_err(fa::BookError::Kernel)?;
            let approvals = args
                .flag_all("--approval")
                .iter()
                .map(|value| {
                    Ok(ApprovalRef {
                        approval_vid: parse_vid(value, "--approval")?,
                        approved_digest: digest,
                    })
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            parsed_input = Some(RecurringInput::Commit(Box::new(plan), approvals));
        } else {
            if !args.switch("--dry-run") || args.flag("--approval").is_some() {
                return Err(usage(
                    "prepare a recurring plan with --dry-run, obtain its independent approval, then publish the unchanged --plan",
                    HELP,
                ));
            }
            let input = args.require("--template", "entry.json (or - for stdin)")?;
            let text = ctx.files.read_text(input)?;
            let document = parse_json(input, &text)?;
            let every_months = args
                .require("--every-months", "positive integer")?
                .parse::<NonZeroU32>()
                .map_err(|_| usage("--every-months must be a positive integer", HELP))?;
            let month_end = month_end(args.require("--month-end", "calendar policy")?)?;
            let end = args
                .flag("--end")
                .map(|value| {
                    DateDay::parse(value).map_err(|error| usage(format!("--end: {error}"), HELP))
                })
                .transpose()?;
            let plan_out = args.flag("--plan-out");
            if plan_out.is_some_and(|path| path.is_empty() || path == "-") {
                return Err(usage("--plan-out must name a new file", HELP));
            }
            parsed_input = Some(RecurringInput::Prepare {
                document,
                every_months,
                month_end,
                end,
                plan_out,
            });
        }
        Ok(())
    })?;
    let (document, every_months, month_end, end, plan_out) = match parsed_input
        .ok_or_else(|| Fail::Internal("recurring input missing after admission".into()))?
    {
        RecurringInput::Commit(plan, approvals) => {
            let result = book.create_recurring(&capability, *plan, approvals)??;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "recurring_recorded",
                recorded(name, &result),
                &format!(
                    "Recurring schedule {name} recorded at sequence {}{}",
                    result.recorded_at.0,
                    if result.already_recorded {
                        " (already recorded)"
                    } else {
                        ""
                    }
                ),
            );
            return Ok(());
        }
        RecurringInput::Prepare {
            document,
            every_months,
            month_end,
            end,
            plan_out,
        } => (document, every_months.get(), month_end, end, plan_out),
    };
    let template = recurring_template(
        &ctx.out,
        &mut book,
        args,
        &document,
        principal,
        capability.clone(),
    )?;
    if template.class != EntryClass::ORIGINAL {
        return Err(usage(
            "recurring templates must be Original fixed-entry intents",
            HELP,
        ));
    }
    let plan = book.plan_recurring(
        &capability,
        RecurringSpec {
            name: name.clone(),
            template,
            every_months,
            month_end,
            end,
        },
    )??;
    let bytes = plan.encode().map_err(fa::BookError::Kernel)?;
    let digest = hex(&plan.proposal_digest().map_err(fa::BookError::Kernel)?);
    if let Some(path) = plan_out {
        crate::proof::write_new(
            &ctx.files.resolve(path),
            path,
            &bytes,
            "recurring plan",
            "--plan-out",
        )?;
    }
    ctx.out.at_book(&book)?;
    ctx.out.event("recurring_plan", vec![
        ("name", s(name)),
        ("proposal_digest", s(&digest)),
        ("start", s(plan.spec().template.effective_date.render())),
        ("end", end.map_or(Json::Null, |day| s(day.render()))),
        ("every_months", Json::Int(i128::from(every_months))),
        ("month_end", s(month_end_name(month_end))),
        ("legs", Json::Int(plan.spec().template.legs.len() as i128)),
        ("bytes", s(hex(&bytes))),
        ("file", plan_out.map_or(Json::Null, s)),
        ("scope", s("fixed-effects-approval")),
    ], &format!("Prepared recurring schedule {name}; proposal {digest}. An independent Human approves this exact digest. Each occurrence will independently pass current posting and period laws."));
    Ok(())
}

fn list(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 3 {
        return Err(usage("recurring list takes no schedule name", HELP));
    }
    options(args, &["--as-known-at", "--known-at"], false)?;
    if args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk")
    {
        return Err(usage(
            "recurring schedules are governed by the trunk journal",
            HELP,
        ));
    }
    let selector = args.flag("--as-known-at");
    let alias = args.flag("--known-at");
    if selector.is_some() && alias.is_some() {
        return Err(usage(
            "--as-known-at and --known-at select the same prefix",
            HELP,
        ));
    }
    let known_at = match selector.or(alias) {
        None | Some("HEAD") => None,
        Some(value) => Some(CommitSeq(value.parse::<u64>().map_err(|_| {
            usage(
                "recurring schedule history requires HEAD or a recorded sequence",
                HELP,
            )
        })?)),
    };
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read"])?;
    let reach = fa_policy::Reach {
        observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
        ..fa_policy::Reach::whole_book(true)
    };
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        fa_policy::reach(&capability, &reach, None)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.read_scope(principal, &capability)??;
        // Check the requested prefix before a bound read can append its
        // receipt and make a previously future sequence exist.
        if let Some(at) = known_at
            && let crate::cli::RecordedSeqCheck::BeyondHead(head) =
                crate::cli::check_recorded_seq_not_future(book, &capability, at)?
        {
            let msg = match head {
                Some(head) => format!(
                    "recurring schedule prefix {} exceeds the current head {}",
                    at.0, head.0
                ),
                None => format!(
                    "recurring schedule prefix {} exceeds the current head",
                    at.0
                ),
            };
            return Err(usage(msg, HELP));
        }
        Ok(())
    })?;
    let (at, schedules) = book.recurring_schedules_at(&capability, known_at)??;
    let calendar = fa::recurring::weekday_business_calendar(Vec::new())
        .map_err(|e| Fail::Internal(e.to_string()))?;
    let mut rows = Vec::with_capacity(schedules.len());
    for row in &schedules {
        let next_date = fa::recurring::adjust_next_occurrence(
            row,
            &calendar,
            fa::recurring::BusinessDayConvention::Unadjusted,
        )
        .map_err(|e| Fail::Internal(e.to_string()))?
        .map(|occ| occ.adjusted);
        rows.push(obj(vec![
            ("name", s(&row.name)),
            ("schedule", s(format!("{:032x}", row.schedule.0))),
            ("principal", s(format!("{:032x}", row.principal.0))),
            ("start", s(row.start.render())),
            ("end", row.end.map_or(Json::Null, |day| s(day.render()))),
            ("every_months", Json::Int(i128::from(row.every_months))),
            ("month_end", s(month_end_name(row.month_end))),
            ("created_at", Json::Int(i128::from(row.created_at.0))),
            (
                "cancelled_at",
                row.cancelled_at
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
            ("next_index", Json::Int(i128::from(row.next_index))),
            (
                "next_date",
                next_date.map_or(Json::Null, |day| s(day.render())),
            ),
            (
                "blocked",
                row.blocked
                    .as_ref()
                    .map_or(Json::Null, |refusal| s(&refusal.message)),
            ),
        ]));
    }
    let human = schedules
        .iter()
        .map(|row| {
            format!(
                "{}: {} every {} month(s), next {}, {}",
                row.name,
                row.start,
                row.every_months,
                row.next_date.map_or_else(|| "none".into(), |d| d.render()),
                if row.cancelled_at.is_some() {
                    "cancelled"
                } else if row.blocked.is_some() {
                    "blocked"
                } else {
                    "active"
                }
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    ctx.out.at_prefix(&book, at);
    ctx.out.event(
        "recurring_schedules",
        vec![("schedules", Json::Arr(rows))],
        if human.is_empty() {
            "No recurring schedules."
        } else {
            &human
        },
    );
    Ok(())
}

fn cancel(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, _, name] = args.positional.as_slice() else {
        return Err(usage(
            "recurring cancel needs exactly one schedule name",
            HELP,
        ));
    };
    options(args, &["--reason"], false)?;
    let reason = args.require("--reason", "why future occurrences should stop")?;
    if reason.trim().is_empty() {
        return Err(usage("--reason must not be empty", HELP));
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::require(
            &capability,
            fa_policy::Op::Post,
            "cancelling a recurring schedule",
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.read_scope(principal, &capability)??;
        Ok(())
    })?;
    let result = book.cancel_recurring(&capability, name, reason)??;
    ctx.out.at_book(&book)?;
    ctx.out.event("recurring_cancelled", recorded(name, &result),
        &format!("Recurring schedule {name} cancelled at sequence {}; existing entries remain journaled.", result.recorded_at.0));
    Ok(())
}
