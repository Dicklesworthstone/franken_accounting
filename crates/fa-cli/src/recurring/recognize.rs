//! Read-only preview for a prepayment earned evenly by service day.
use fa_model::{
    AccountType, EntryClass, account_vid,
    service_recognition::{MAX_SERVICE_PERIODS, daily_releases},
};
use fa_money::{Amount, RoundingLaw, Side, UnitKind};
use fa_time::{DateDay, PeriodKind};

use crate::args::Args;
use crate::cli::{Ctx, Fail, hex, known_at_read_flag, parse_vid, render_amount, usage};
use crate::json::{Json, obj, s};

const USAGE: &str = "fa schedule recognize --account <deferred revenue liability> --source <funding entry VID> --leg <ordinal> --start <first service date> --end <last service date, inclusive> [--rounding-law HalfEven] [--as-known-at SEQ]";

pub(super) fn forecast(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.as_slice() != ["schedule", "recognize"] {
        return Err(usage(
            "recognize takes named funding and service selectors",
            USAGE,
        ));
    }
    for (name, values) in &args.flags {
        if !matches!(
            name.as_str(),
            "--account"
                | "--source"
                | "--leg"
                | "--start"
                | "--end"
                | "--rounding-law"
                | "--as-known-at"
                | "--book"
                | "--keys"
                | "--as"
                | "--via"
                | "--format"
                | "--token"
                | "--grant"
        ) || (values.len() != 1 && name != "--grant")
        {
            return Err(usage(
                format!("unexpected or repeated recognition option {name}"),
                USAGE,
            ));
        }
    }
    if args.switches.iter().any(|name| {
        !matches!(
            name.as_str(),
            "--json" | "--no-color" | "--help" | "--version"
        )
    }) {
        return Err(usage("unsupported recognition forecast switch", USAGE));
    }
    let code = args.require("--account", "<deferred revenue liability account>")?;
    let source = args.require("--source", "<32-hex funding entry VID>")?;
    if source.len() != 32 || !source.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(usage("--source must be a 32-hex funding entry VID", USAGE));
    }
    let entry = parse_vid(source, "--source")?;
    let ordinal = args
        .require("--leg", "<funding credit ordinal>")?
        .parse::<u16>()
        .map_err(|_| usage("--leg requires an unsigned entry ordinal", USAGE))?;
    let date = |name| {
        DateDay::parse(args.require(name, "YYYY-MM-DD")?)
            .map_err(|error| usage(format!("{name}: {error}"), USAGE))
    };
    let start = date("--start")?;
    let last = date("--end")?;
    let end = last
        .add_days(1)
        .map_err(|error| usage(error.to_string(), USAGE))?;
    if end <= start {
        return Err(usage(
            "the last service day must not precede the first",
            USAGE,
        ));
    }
    let rounding = RoundingLaw::from_name(args.flag("--rounding-law").unwrap_or("HalfEven"))
        .ok_or_else(|| usage("choose a registered rounding law", USAGE))?;
    let cap = ctx.capability(args, &["read"])?;
    let who = cap.holder();
    let mut selected = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        let (requested, _) = known_at_read_flag(args, book, &ctx.out, &cap)?;
        selected = Some(scope.admit_whole_book(requested)??);
        Ok(())
    })?;
    let at = selected.ok_or_else(|| {
        Fail::Internal("recognition forecast is missing its admitted prefix".into())
    })?;
    book.prepare_report_history(who, &cap, Some(at))??;
    let account = account_vid(book.context().book_id, code);
    let funding = book.open_items_report(Some(account), Some(at))?;
    let leaf = funding
        .accounts
        .get(&account)
        .ok_or_else(|| usage("funding account is absent at the book prefix", USAGE))?;
    if !leaf.is_leaf || leaf.account_type != AccountType::LIABILITY.0 || leaf.normal_balance != 1 {
        return Err(usage(
            "funding must be held on a credit-normal liability leaf",
            USAGE,
        ));
    }
    let item = funding
        .items
        .iter()
        .find(|item| item.entry == entry && item.ordinal == ordinal)
        .ok_or_else(|| {
            usage(
                "funding leg is absent or reversed at the book prefix",
                USAGE,
            )
        })?;
    let unit = fa_money::UnitId(item.unit_id);
    if item.side != Side::Credit
        || item.original <= 0
        || item.open != item.original
        || item.applied != 0
        || item.applied_out != 0
        || item.effective_date > start
    {
        return Err(usage(
            "funding must be a positive, live, unapplied credit dated on or before service starts",
            USAGE,
        ));
    }
    // An unallocated debit may have released or refunded this consideration
    // without a SETTLES link. Its destination cannot establish which contract.
    if funding.items.iter().any(|leg| {
        leg.unit_id == item.unit_id && leg.side == Side::Debit && leg.applied_out != leg.original
    }) {
        return Err(usage(
            "the liability contains a debit that cannot be attributed to individual funding items",
            USAGE,
        ));
    }
    let scope = book.read_scope(who, &cap)??;
    let (retained, recorded) = scope
        .read_entry(entry, Some(at))??
        .ok_or_else(|| usage("funding entry is absent at this recorded prefix", USAGE))?;
    if !matches!(
        retained.proposal.class,
        EntryClass::ORIGINAL | EntryClass::ADJUSTING
    ) || recorded != item.recorded_at
    {
        return Err(usage(
            "funding must come from an ordinary Original or Adjusting entry at this prefix",
            USAGE,
        ));
    }
    let spec = scope
        .spec_at(Some(at))??
        .ok_or_else(|| usage("book spec is absent at the recorded prefix", USAGE))?;
    let units = &book.context().units;
    if unit != spec.base_unit
        || !units
            .get(unit)
            .is_some_and(|u| matches!(u.kind, UnitKind::Currency { .. }))
    {
        return Err(usage(
            "funding must use the book's functional currency",
            USAGE,
        ));
    }
    let amount = Amount::new(unit, item.open);
    let calendar = &spec.calendar;
    let first_year = calendar
        .fiscal_year_of(start)
        .map_err(|e| usage(e.to_string(), USAGE))?;
    let last_year = calendar
        .fiscal_year_of(last)
        .map_err(|e| usage(e.to_string(), USAGE))?;
    if i64::from(last_year) - i64::from(first_year) >= MAX_SERVICE_PERIODS as i64 {
        return Err(usage(
            "service term exceeds 1200 normal fiscal periods",
            USAGE,
        ));
    }
    let mut periods = Vec::new();
    for year in first_year..=last_year {
        for period in calendar
            .periods_for_year(year)
            .map_err(|e| usage(e.to_string(), USAGE))?
        {
            if period.kind != PeriodKind::Normal || period.start >= end || period.end <= start {
                continue;
            }
            if periods.len() == MAX_SERVICE_PERIODS {
                return Err(usage(
                    "service term exceeds 1200 normal fiscal periods",
                    USAGE,
                ));
            }
            let actual = scope.period_at(&period.code, Some(at))??.ok_or_else(|| {
                usage(
                    format!(
                        "period {} has not been materialized at this prefix",
                        period.code
                    ),
                    USAGE,
                )
            })?;
            if actual.calendar_id != calendar.id
                || actual.start != period.start
                || actual.end != period.end
                || actual.kind != PeriodKind::Normal
            {
                return Err(usage(
                    "materialized period differs from the book calendar",
                    USAGE,
                ));
            }
            periods.push(period);
        }
    }
    let releases = daily_releases(amount.into(), start, end, rounding, periods)
        .map_err(|error| usage(error, USAGE))?;
    let mut rows = Vec::with_capacity(releases.len());
    for part in releases {
        rows.push(obj(vec![
            ("period", s(&part.period)),
            ("service_start", s(part.start.render())),
            ("service_end_exclusive", s(part.end.render())),
            ("days", Json::Int(i128::from(part.days))),
            ("release", s(render_amount(part.charge.into(), units)?)),
            ("remaining", s(render_amount(part.remaining.into(), units)?)),
        ]));
    }
    let formatted = render_amount(amount, units)?;
    ctx.out.known_at(at);
    ctx.out.event("service_recognition_forecast",vec![
        ("known_at",Json::Int(i128::from(at.0))),
        ("account",s(code)),
        ("funding_entry",s(format!("{:032x}",entry.0))),
        ("funding_ordinal",Json::Int(i128::from(ordinal))),
        ("funding_date",s(item.effective_date.render())),
        ("funding_recorded_at",Json::Int(i128::from(recorded.0))),
        ("funding_digest",s(hex(&retained.entry_digest))),
        ("rounding_law",s(rounding.name())),
        ("unapplied_funding",s(&formatted)),
        ("service_start",s(start.render())),
        ("service_end",s(last.render())),
        ("periods",Json::Arr(rows)),
    ],&format!("Daily service forecast for {formatted} of unapplied funding on {code}, {start} through {last}."));
    Ok(())
}
