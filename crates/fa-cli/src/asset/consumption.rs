//! Forecast charges from the native asset register and caller-supplied capacity
//! estimates and usage. There is no journal action on this command path.
use fa_money::{Amount, UnitKind, UnitRegistry, bounded::consumption::ConsumptionSchedule};
use fa_time::PeriodKind;

use super::{known_at_read_flag, options, stored_json};
use crate::args::Args;
use crate::cli::{Ctx, Fail, parse_json, render_amount, usage};
use crate::fx::strict_object;
use crate::json::{Json, obj, s};

const USAGE: &str =
    "fa schedule asset consumption NAME --from-json <forecast.json|-> [--as-known-at SEQ]";

fn string<'a>(value: &'a Json, key: &str) -> Result<&'a str, Fail> {
    value.get(key).and_then(Json::as_str).ok_or_else(|| {
        usage(
            format!("consumption forecast requires a string for {key}"),
            USAGE,
        )
    })
}

fn amount(value: &Json, key: &str, units: &UnitRegistry) -> Result<Amount, Fail> {
    Amount::parse(string(value, key)?, units)
        .map_err(|error| usage(format!("{key}: {error}"), USAGE))
}

pub(super) fn forecast(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, _, name] = args.positional.as_slice() else {
        return Err(usage(
            "consumption forecast requires one schedule name",
            USAGE,
        ));
    };
    options(args, &["--as-known-at", "--from-json"], &[])?;
    let path = args.require("--from-json", "<forecast.json|->")?;
    let cap = ctx.capability(args, &["read"])?;
    let who = cap.holder();
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_read(&cap, who, book.context().book_id)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.read_scope(who, &cap)??;
        Ok(())
    })?;
    let (requested, _) = known_at_read_flag(args, &book, &ctx.out, &cap)?;
    let at = book.read_scope(who, &cap)??.admit_whole_book(requested)??;
    let register = book.asset_register(Some(at), &cap)??;
    let asset = register
        .rows
        .iter()
        .find(|row| row.schedule.spec.name == *name)
        .ok_or_else(|| {
            usage(
                format!("unknown asset schedule {name} at this recorded prefix"),
                USAGE,
            )
        })?;
    if !asset.source_live {
        return Err(usage(
            "the acquisition was reversed at this recorded prefix",
            USAGE,
        ));
    }

    let forecast = parse_json(path, &ctx.files.read_text(path)?)?;
    strict_object(
        &forecast,
        &["remaining_capacity", "periods"],
        "consumption forecast",
        USAGE,
    )?;
    let periods = forecast
        .get("periods")
        .and_then(Json::as_arr)
        .filter(|rows| {
            !rows.is_empty() && rows.len() <= fa_model::asset_cost::MAX_ASSET_LIFE_PERIODS as usize
        })
        .ok_or_else(|| usage("forecast requires 1 through 1200 fiscal periods", USAGE))?;
    let units = &book.context().units;
    let opening_capacity = amount(&forecast, "remaining_capacity", units)?;
    if !units
        .get(opening_capacity.unit)
        .is_some_and(|u| !matches!(u.kind, UnitKind::Currency { .. }))
    {
        return Err(usage(
            "remaining_capacity requires a registered physical or statistical unit",
            USAGE,
        ));
    }
    let spec = &asset.schedule.spec;
    let mut schedule = ConsumptionSchedule::new(
        asset.remaining_depreciable.into(),
        opening_capacity.into(),
        spec.rounding_law,
    )
    .map_err(|error| usage(error, USAGE))?;
    let scope = book.read_scope(who, &cap)??;
    let period_at = |code: &str| -> Result<_, Fail> {
        let p = scope.period_at(code, Some(at))??.ok_or_else(|| {
            usage(
                format!("period {code} is absent at the selected recorded prefix"),
                USAGE,
            )
        })?;
        if p.calendar_id != spec.first_period.calendar || p.kind != PeriodKind::Normal {
            return Err(usage(
                "forecast periods must be normal periods of the asset's calendar",
                USAGE,
            ));
        }
        Ok(p)
    };
    let mut start = match &asset.covered_through {
        Some(last) => period_at(&last.code)?.end,
        None => period_at(&spec.first_period.code)?.start,
    };
    let mut rows = Vec::with_capacity(periods.len());
    for reading in periods {
        strict_object(
            reading,
            &["period", "consumed", "revised_remaining_capacity"],
            "period reading",
            USAGE,
        )?;
        let code = string(reading, "period")?;
        let period = period_at(code)?;
        if period.start != start {
            return Err(usage(
                format!("period {code} must start on {start}, at the next unprojected boundary"),
                USAGE,
            ));
        }
        let consumed = amount(reading, "consumed", units)?;
        let revision = reading
            .get("revised_remaining_capacity")
            .map(|_| amount(reading, "revised_remaining_capacity", units))
            .transpose()?;
        let opening = schedule.remaining_capacity();
        let charge = schedule
            .charge(consumed.into(), revision.map(Into::into))
            .map_err(|error| usage(format!("period {code}: {error}"), USAGE))?;
        rows.push(obj(vec![
            ("period", s(code)),
            ("opening_capacity", s(render_amount(opening.into(), units)?)),
            (
                "revised_remaining_capacity",
                match revision {
                    Some(value) => s(render_amount(value, units)?),
                    None => Json::Null,
                },
            ),
            ("consumed", s(render_amount(consumed, units)?)),
            ("charge", s(render_amount(charge.into(), units)?)),
            (
                "remaining_capacity",
                s(render_amount(schedule.remaining_capacity().into(), units)?),
            ),
            (
                "remaining_depreciable",
                s(render_amount(schedule.remaining_cost().into(), units)?),
            ),
        ]));
        start = period.end;
    }

    let remaining = render_amount(schedule.remaining_cost().into(), units)?;
    ctx.out.known_at(at);
    ctx.out.event("asset_consumption_forecast", vec![
        ("schedule", stored_json(&asset.schedule, &book)?),
        ("known_at", Json::Int(i128::from(at.0))),
        ("covered_through", asset.covered_through.as_ref().map_or(Json::Null, |period| s(&period.code))),
        ("booked_recognition", s(render_amount(asset.recognized, units)?)),
        ("opening_depreciable", s(render_amount(asset.remaining_depreciable, units)?)),
        ("remaining_depreciable", s(&remaining)),
        ("periods", Json::Arr(rows)),
    ], &format!("Asset {name}: {} forecast periods, {remaining} depreciable cost remaining. Capacity and usage are supplied estimates.", periods.len()));
    Ok(())
}
