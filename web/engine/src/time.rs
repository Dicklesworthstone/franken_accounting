//! Chapter 02, time: fa-time's fiscal calendars, business days, recurrences
//! and instant resolution, and the production admissibility matrix
//! (fa-registry, the table the journal enforces at commit) checked cell by
//! cell against the oracle's independent transcription of plan Appendix C.

use fa_registry::Decision;
use fa_time::{
    BusinessCalendar, BusinessDayConvention, FiscalCalendar, MonthEndPolicy,
    MonthlyRecurrence, PeriodDef, PeriodKind, PeriodState, PeriodTransition, TimeObservation,
    UtcInstant, WeekPattern, Weekday, YearEndRule,
};

use crate::json::{Json, Out};
use crate::{R, day, state_name};

pub fn handle(op: &str, req: &Json, out: &mut Out) -> Option<R> {
    Some(match op {
        "time.calendar" => calendar(req, out),
        "time.matrix" => matrix(out),
        "time.instant" => instant(req, out),
        "time.recur" => recur(req, out),
        _ => return None,
    })
}

fn kind_name(k: PeriodKind) -> &'static str {
    match k {
        PeriodKind::Normal => "Normal",
        PeriodKind::Adjustment => "Adjustment",
        PeriodKind::Opening => "Opening",
        PeriodKind::Closing => "Closing",
        PeriodKind::Historical => "Historical",
    }
}

fn weekday(n: i64) -> Result<Weekday, String> {
    u8::try_from(n)
        .ok()
        .and_then(Weekday::from_iso)
        .ok_or_else(|| format!("weekday {n} is not 1 (Monday) to 7 (Sunday)"))
}

fn small(req: &Json, key: &str, default: i64) -> Result<u8, String> {
    u8::try_from(req.int(key).unwrap_or(default)).map_err(|_| format!("`{key}` is out of range"))
}

/// The fiscal calendar a request describes, built by fa-time's own
/// constructors (which validate it).
fn fiscal(req: &Json) -> Result<FiscalCalendar, String> {
    let adjustments = small(req, "adjustments", 0)?;
    let rule = || -> Result<YearEndRule, String> {
        let weekday = weekday(req.int("weekday").unwrap_or(6))?;
        let month = small(req, "month", 1)?;
        Ok(match req.str("rule").unwrap_or("nearest") {
            "last" => YearEndRule::LastWeekdayOfMonth { weekday, month },
            _ => YearEndRule::WeekdayNearestEnd { weekday, month },
        })
    };
    let err = |e: fa_time::DateError| format!("{e:?}");
    match req.str("kind").unwrap_or("monthly") {
        "monthly" => {
            FiscalCalendar::monthly("site", small(req, "start_month", 1)?, adjustments).map_err(err)
        }
        "weeks" => {
            let pattern = match req.str("pattern").unwrap_or("445") {
                "454" => WeekPattern::W454,
                "544" => WeekPattern::W544,
                _ => WeekPattern::W445,
            };
            FiscalCalendar::weeks("site", pattern, rule()?, adjustments).map_err(err)
        }
        "thirteen" => FiscalCalendar::week_52_53("site", rule()?, adjustments).map_err(err),
        other => Err(format!("unknown calendar kind `{other}`")),
    }
}

fn business(req: &Json) -> Result<BusinessCalendar, String> {
    let mut working = Vec::new();
    for w in req.arr("workdays") {
        working.push(weekday(w.as_i128().and_then(|n| i64::try_from(n).ok()).unwrap_or(0))?);
    }
    if working.is_empty() {
        working = vec![
            Weekday::Monday,
            Weekday::Tuesday,
            Weekday::Wednesday,
            Weekday::Thursday,
            Weekday::Friday,
        ];
    }
    let mut holidays = Vec::new();
    for h in req.arr("holidays") {
        holidays.push(day(h.as_str().ok_or("holidays are ISO dates")?)?);
    }
    BusinessCalendar::new(&working, holidays).map_err(|e| format!("{e:?}"))
}

fn convention(name: &str) -> BusinessDayConvention {
    match name {
        "Following" => BusinessDayConvention::Following,
        "Preceding" => BusinessDayConvention::Preceding,
        "ModifiedPreceding" => BusinessDayConvention::ModifiedPreceding,
        "Unadjusted" => BusinessDayConvention::Unadjusted,
        _ => BusinessDayConvention::ModifiedFollowing,
    }
}

/// Fiscal years of a calendar, each period with its civil dates, and a close
/// calendar: the business day `close_bd` business days after each normal
/// period's last day, under an explicit holiday table. `probes` resolve
/// dates to periods the way an entry's effective date is resolved (§7.3).
fn calendar(req: &Json, out: &mut Out) -> R {
    let cal = fiscal(req)?;
    let bd = business(req)?;
    let close_bd = req.int("close_bd").unwrap_or(0);
    let from = i32::try_from(req.int("from").unwrap_or(2026)).map_err(|_| "from")?;
    let to = i32::try_from(req.int("to").unwrap_or(i64::from(from))).map_err(|_| "to")?;
    if to < from || to - from > 60 {
        return Err("ask for 1 to 61 fiscal years".into());
    }
    let err = |e: fa_time::DateError| format!("{e:?}");
    out.arr_at("years");
    for fy in from..=to {
        let (start, end) = cal.year_bounds(fy).map_err(err)?;
        let periods = cal.periods_for_year(fy).map_err(err)?;
        out.obj()
            .n("fy", i64::from(fy))
            .s("start", &start.render())
            .s("end", &end.render())
            .n("days", i64::from(end.0 - start.0 + 1));
        out.arr_at("periods");
        for p in &periods {
            let last = p.last_day();
            out.obj()
                .s("code", &p.code)
                .n("ordinal", i64::from(p.ordinal))
                .s("kind", kind_name(p.kind))
                .s("start", &p.start.render())
                .s("last", &last.render())
                .n("days", i64::from(p.end.0 - p.start.0));
            if p.kind == PeriodKind::Normal && close_bd > 0 {
                let due = bd
                    .add_business_days(last, close_bd)
                    .map_err(|e| format!("{e:?}"))?;
                // Weekday holidays the close had to step over.
                let skipped: Vec<String> = bd
                    .holidays()
                    .iter()
                    .filter(|h| h.0 > last.0 && h.0 <= due.0 && !matches!(h.weekday(), Weekday::Saturday | Weekday::Sunday))
                    .map(|h| h.render())
                    .collect();
                out.s("due", &due.render())
                    .n("calendar_days", i64::from(due.0 - last.0));
                out.arr_at("holidays");
                for h in &skipped {
                    out.item_s(h);
                }
                out.end_arr();
            }
            out.end_obj();
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    out.arr_at("probes");
    for p in req.arr("probes") {
        let text = p.str("day").ok_or("probe day")?;
        let d = day(text)?;
        let named = p.str("named");
        out.obj().s("day", text).opt_s("named", named);
        let fy = cal.fiscal_year_of(d).map_err(err)?;
        let periods: Vec<PeriodDef> = cal.periods_for_year(fy).map_err(err)?;
        out.n("fy", i64::from(fy));
        match fa_time::resolve_period(&periods, d, named) {
            Ok(p) => {
                out.s("period", &p.code).s("kind", kind_name(p.kind));
            }
            Err(e) => {
                out.s("refused", &e.to_string());
            }
        }
        out.arr_at("candidates");
        for c in periods.iter().filter(|c| c.contains(d)) {
            out.item_s(&c.code);
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    Ok(())
}

fn decision(out: &mut Out, key: &str, d: Option<&Decision>) {
    out.obj_at(key);
    match d {
        Some(Decision::Admit) => {
            out.s("d", "admit");
        }
        Some(Decision::With { op, approvals }) => {
            out.s("d", "with")
                .s("op", op)
                .n("approvals", i64::from(*approvals));
        }
        Some(Decision::Refuse) => {
            out.s("d", "refuse");
        }
        None => {
            out.s("d", "absent");
        }
    }
    out.end_obj();
}

/// Appendix C twice: the production registry's decision for every posting
/// class in every state and disposition family, and the oracle's
/// hand-transcribed decision for the same cell, with whether they agree.
/// The period state machine is compared the same way: fa-time's
/// `transition` against the oracle's `oracle_transition`.
fn matrix(out: &mut Out) -> R {
    use fa_reference::admissibility::{decide_disposition, oracle_transition};
    let classes = fa_registry::EntryClasses::embedded().map_err(|e| format!("{e:?}"))?;
    let adm = fa_registry::Admissibility::embedded(&classes).map_err(|e| format!("{e:?}"))?;
    let states = fa_registry::ALL_STATES;
    out.arr_at("states");
    for s in states {
        out.item_s(state_name(s));
    }
    out.end_arr();
    let (mut compared, mut agreed) = (0i64, 0i64);
    out.arr_at("cells");
    for class in classes.posting() {
        let name = class.name.as_str();
        out.obj().s("class", name).n("tag", i64::from(class.tag));
        out.arr_at("by_state");
        for s in states {
            out.obj();
            for (key, release) in [("posts", false), ("releases", true)] {
                let prod = adm.decide_disposition(name, s, release);
                let oracle = decide_disposition(name, s, release);
                compared += 1;
                let same = prod == oracle;
                agreed += i64::from(same);
                decision(out, key, prod.as_ref());
                if !same {
                    decision(out, &format!("{key}_oracle"), oracle.as_ref());
                }
            }
            out.opt_s("note", adm.note(name, s))
                .opt_s("qualifier", adm.qualifier_tag(name, s));
            out.end_obj();
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    let transitions: [(&str, PeriodTransition); 6] = [
        ("Open", PeriodTransition::Open),
        ("SoftClose", PeriodTransition::SoftClose),
        ("Close", PeriodTransition::Close),
        ("Lock", PeriodTransition::Lock),
        (
            "Reopen→Open",
            PeriodTransition::Reopen {
                to: PeriodState::Open,
            },
        ),
        (
            "Reopen→SoftClosed",
            PeriodTransition::Reopen {
                to: PeriodState::SoftClosed,
            },
        ),
    ];
    let (mut edges_compared, mut edges_agreed) = (0i64, 0i64);
    out.arr_at("transitions");
    for (from_i, from) in states.iter().enumerate() {
        for (name, t) in &transitions {
            let prod = fa_time::period::transition(*from, *t).ok();
            let oracle = oracle_transition(*from, *t).ok();
            edges_compared += 1;
            edges_agreed += i64::from(prod == oracle);
            if let Some(to) = prod {
                out.obj()
                    .n("from", from_i as i64)
                    .s("via", name)
                    .s("to", state_name(to))
                    .b("oracle_agrees", prod == oracle)
                    .end_obj();
            }
        }
    }
    out.end_arr();
    // What the special periods of a fiscal year admit, whatever their state.
    out.arr_at("kinds");
    for kind in [
        PeriodKind::Opening,
        PeriodKind::Adjustment,
        PeriodKind::Closing,
        PeriodKind::Historical,
    ] {
        let (admits, refusal) = if let Some(r) = adm.special_period_rule(kind) {
            (r.admits.clone(), r.refusal.clone())
        } else if let Some(r) = adm.kind_rule(kind) {
            (r.admits.clone(), r.refusal.clone())
        } else {
            (Vec::new(), String::new())
        };
        out.obj().s("kind", kind_name(kind)).s("refusal", &refusal);
        out.arr_at("admits");
        for a in &admits {
            out.item_s(a);
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    out.n("compared", compared)
        .n("agreed", agreed)
        .n("edges_compared", edges_compared)
        .n("edges_agreed", edges_agreed)
        .n("registry_rows", adm.len() as i64);
    Ok(())
}

/// Resolve an RFC 3339 instant to a recorded sequence over retained
/// TimeEvidence ticks (plan §7.1a): the commit just before the first tick
/// later than the instant, or the frontier when the bracket is still open.
fn instant(req: &Json, out: &mut Out) -> R {
    let mut ticks = Vec::new();
    for t in req.arr("ticks") {
        let seq = u64::try_from(t.get("seq").and_then(Json::as_i128).ok_or("tick seq")?)
            .map_err(|_| "tick seq")?;
        let at = UtcInstant::parse(t.str("at").ok_or("tick at")?).map_err(|e| format!("tick: {e:?}"))?;
        ticks.push(TimeObservation {
            recorded_at: seq,
            observed_utc_ns: at.unix_ns(),
            source: 0,
            monotonic_ok: true,
        });
    }
    let frontier = u64::try_from(req.int("frontier").unwrap_or(0)).map_err(|_| "frontier")?;
    let mut results = Vec::new();
    for text in req.arr("at") {
        let text = text.as_str().ok_or("instants are RFC 3339 strings")?;
        results.push((text, UtcInstant::parse(text)));
    }
    let show = |ns: u64| UtcInstant::from_unix_ns(ns).to_string();
    out.arr_at("resolved");
    for (text, parsed) in results {
        out.obj().s("asked", text);
        match parsed {
            Err(e) => {
                out.s("refused", &format!("{e:?}"));
            }
            Ok(at) => {
                out.s("utc", &at.to_string());
                match fa_time::resolve_instant(&ticks, at.unix_ns(), frontier) {
                    Ok(r) => {
                        out.n("seq", r.resolved_seq as i64)
                            .n("lower_seq", r.lower.recorded_at as i64)
                            .s("lower_at", &show(r.lower.observed_utc_ns))
                            .opt_n("upper_seq", r.upper.map(|u| u.recorded_at as i64))
                            .opt_s("upper_at", r.upper.map(|u| show(u.observed_utc_ns)).as_deref())
                            .s("precision", r.precision_grade())
                            .s("grade", r.source_grade());
                    }
                    Err(e) => {
                        out.s("refused", &e.to_string());
                    }
                }
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

/// A monthly schedule from one anchor under each month-end law, adjusted to
/// business days under a named convention.
fn recur(req: &Json, out: &mut Out) -> R {
    let anchor = day(req.str("anchor").unwrap_or("2026-01-31"))?;
    let every = u32::try_from(req.int("every").unwrap_or(1)).map_err(|_| "every")?;
    let count = u64::try_from(req.int("count").unwrap_or(12).clamp(1, 60)).unwrap_or(12);
    let bd = business(req)?;
    let conv = convention(req.str("convention").unwrap_or("ModifiedFollowing"));
    out.arr_at("laws");
    for (name, policy) in [
        ("PreserveDay", MonthEndPolicy::PreserveDay),
        ("ClampToMonthEnd", MonthEndPolicy::ClampToMonthEnd),
        ("LastDayStaysLast", MonthEndPolicy::LastDayStaysLast),
    ] {
        out.obj().s("law", name);
        out.arr_at("dates");
        match MonthlyRecurrence::new(anchor, every, policy) {
            Err(e) => {
                out.obj().s("refused", &format!("{e:?}")).end_obj();
            }
            Ok(r) => {
                for i in 0..count {
                    out.obj().n("index", i as i64);
                    match r.occurrence(i) {
                        Ok(o) => {
                            out.s("date", &o.date.render());
                            match o.adjust(&bd, conv) {
                                Ok(a) => {
                                    out.s("adjusted", &a.adjusted.render());
                                }
                                Err(e) => {
                                    out.s("adjust_refused", &format!("{e:?}"));
                                }
                            }
                        }
                        Err(e) => {
                            out.s("refused", &format!("{e:?}"));
                        }
                    }
                    out.end_obj();
                }
            }
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    Ok(())
}
