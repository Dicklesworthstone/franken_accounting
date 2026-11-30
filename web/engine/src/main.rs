//! The website's engine: FrankenAccounting's own crates, compiled to a WASI
//! command. One JSON request on stdin, one JSON response on stdout, exactly
//! the posture of `fa --robot`. Every number that names money is an integer
//! mantissa and travels as a decimal string; nothing here is a float.
//!
//! Provenance, op by op (the page badges each figure the same way):
//! - `ledger`, `trace`, `scenario` procedures, `translate`, `ownership`,
//!   `matrix`: `fa-reference`, the independent oracle every production
//!   kernel is differentially tested against.
//! - `allocate`, `fx`: `fa-money`, the production arithmetic, checked live
//!   against the oracle's independent `round_convert` where one exists.
//! - `canon`: `fa-canon`, the production rule compiler and evaluator.
//! - `scenario` corpora: `fa-gen`, the production planted-truth generator.
//! - `merkle`: `fa-verify`, the production offline verifier's tree and BLAKE3.
//!
//! Each chapter of the site keeps its own ops in its own module, named
//! `<chapter>.<op>` and gated by the chapter's cargo feature, so chapters can
//! be developed and built independently. The shared helpers below are visible
//! to every chapter module.

#![forbid(unsafe_code)]

mod json;

#[cfg(feature = "agents")]
mod agents;
#[cfg(feature = "banks")]
mod banks;
#[cfg(feature = "exact")]
mod exact;
#[cfg(feature = "forensics")]
mod forensics;
#[cfg(feature = "group")]
mod group;
#[cfg(feature = "journal")]
mod journal;
#[cfg(feature = "projects")]
mod projects;
#[cfg(feature = "proof")]
mod proof;
#[cfg(feature = "statements")]
mod statements;
#[cfg(feature = "time")]
mod time;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use fa_reference::lantern::{self, IntradayOrder, TraceLaw};
use fa_reference::{Account, Intent, Leg, Oracle, Side, Verdict};
use fa_time::{DateDay, FiscalCalendar, PeriodState, PeriodTransition};
use json::{Json, Out};

fn main() {
    let mut input = String::new();
    let _ = std::io::stdin().read_to_string(&mut input);
    let mut out = Out::new();
    out.obj();
    match json::parse(&input) {
        Err(e) => {
            out.b("ok", false)
                .s("error", &format!("request is not JSON: {e}"));
        }
        Ok(req) => {
            let op = req.str("op").unwrap_or("").to_string();
            out.s("op", &op);
            let result = match op.as_str() {
                "info" => info(&mut out),
                "ledger" => ledger(&req, &mut out),
                "matrix" => matrix(&mut out),
                "allocate" => allocate(&req, &mut out),
                "fx" => fx(&req, &mut out),
                "translate" => translate(&req, &mut out),
                "ownership" => ownership(&req, &mut out),
                "canon" => canon(&req, &mut out),
                "scenario" => scenario(&req, &mut out),
                "trace" => trace(&req, &mut out),
                "merkle" => merkle(&req, &mut out),
                "parse" => parse_amounts(&req, &mut out),
                other => chapter_op(other, &req, &mut out)
                    .unwrap_or_else(|| Err(format!("unknown op `{other}`"))),
            };
            match result {
                Ok(()) => {
                    out.b("ok", true);
                }
                Err(e) => {
                    // An op can fail midway through its output: discard the partial reply, so the
                    // page always receives well-formed JSON with just the error.
                    out = Out::new();
                    out.obj().s("op", &op).b("ok", false).s("error", &e);
                }
            }
        }
    }
    out.end_obj();
    let mut stdout = std::io::stdout();
    let _ = stdout.write_all(out.buf.as_bytes());
    let _ = stdout.flush();
}

type R = Result<(), String>;

/// A chapter module's op, if any enabled chapter claims the name.
#[allow(unused_variables)]
fn chapter_op(op: &str, req: &Json, out: &mut Out) -> Option<R> {
    #[cfg(feature = "journal")]
    if let Some(r) = journal::handle(op, req, out) {
        return Some(r);
    }
    #[cfg(feature = "time")]
    if let Some(r) = time::handle(op, req, out) {
        return Some(r);
    }
    #[cfg(feature = "exact")]
    if let Some(r) = exact::handle(op, req, out) {
        return Some(r);
    }
    #[cfg(feature = "statements")]
    if let Some(r) = statements::handle(op, req, out) {
        return Some(r);
    }
    #[cfg(feature = "proof")]
    if let Some(r) = proof::handle(op, req, out) {
        return Some(r);
    }
    #[cfg(feature = "forensics")]
    if let Some(r) = forensics::handle(op, req, out) {
        return Some(r);
    }
    #[cfg(feature = "group")]
    if let Some(r) = group::handle(op, req, out) {
        return Some(r);
    }
    #[cfg(feature = "banks")]
    if let Some(r) = banks::handle(op, req, out) {
        return Some(r);
    }
    #[cfg(feature = "projects")]
    if let Some(r) = projects::handle(op, req, out) {
        return Some(r);
    }
    #[cfg(feature = "agents")]
    if let Some(r) = agents::handle(op, req, out) {
        return Some(r);
    }
    None
}

fn day(text: &str) -> Result<DateDay, String> {
    DateDay::parse(text).map_err(|e| format!("`{text}` is not a date: {e}"))
}

fn big_of(v: &Json, what: &str) -> Result<i128, String> {
    v.as_i128()
        .ok_or_else(|| format!("{what} is not an integer"))
}

fn u128_of(v: &Json, what: &str) -> Result<u128, String> {
    let n = big_of(v, what)?;
    u128::try_from(n).map_err(|_| format!("{what} is negative"))
}

fn hex(bytes: &[u8]) -> String {
    fa_verify::blake3::hex(bytes)
}

fn units() -> fa_money::UnitRegistry {
    fa_money::UnitRegistry::with_defaults()
}

fn state_name(s: PeriodState) -> &'static str {
    match s {
        PeriodState::Future => "Future",
        PeriodState::Open => "Open",
        PeriodState::SoftClosed => "SoftClosed",
        PeriodState::Closed => "Closed",
        PeriodState::Locked => "Locked",
    }
}

// ---------------------------------------------------------------- info

fn info(out: &mut Out) -> R {
    out.s("engine", env!("CARGO_PKG_NAME"));
    out.s("version", env!("CARGO_PKG_VERSION"));
    let reg = units();
    out.arr_at("units");
    for (spelling, _) in [
        ("USD", 0),
        ("EUR", 1),
        ("GBP", 2),
        ("JPY", 3),
        ("CHF", 4),
        ("KWD", 7),
        ("BTC", 8),
    ] {
        if let Some(id) = reg.lookup(spelling)
            && let Some(u) = reg.get(id)
        {
            out.obj()
                .s("code", spelling)
                .n("id", i64::from(id.0))
                .n("scale", i64::from(u.scale))
                .end_obj();
        }
    }
    out.end_arr();
    Ok(())
}

// ---------------------------------------------------------------- ledger

/// A scripted book on the reference oracle: accounts, period transitions and
/// posting intents, run in order. Each step reports its verdict; the result
/// carries the journal, every period's state, the trial balance, and (when
/// asked) the bitemporal grid: one account's stock at each effective day as
/// known after each accepted entry.
fn ledger(req: &Json, out: &mut Out) -> R {
    let fy = req.int("fy").unwrap_or(2026) as i32;
    let calendar = FiscalCalendar::monthly("cal", 1, 1).map_err(|e| format!("{e:?}"))?;
    let mut o = Oracle::new(calendar);
    for a in req.arr("accounts") {
        let code = a.str("code").ok_or("account without code")?;
        let unit = a.int("unit").map(|u| u as u32);
        o.add_account(Account {
            code: code.into(),
            is_leaf: a.bool("leaf").unwrap_or(true),
            unit,
        });
    }
    o.create_periods(fy);
    let entities: Vec<&str> = req
        .arr("entities")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    if !entities.is_empty() {
        o.declare_entities(&entities);
    }
    out.arr_at("steps");
    for step in req.arr("steps") {
        out.obj();
        match step.str("t").unwrap_or("post") {
            "period" => {
                let code = step.str("period").ok_or("period step without period")?;
                let t = match step.str("to").unwrap_or("") {
                    "open" => PeriodTransition::Open,
                    "soft_close" => PeriodTransition::SoftClose,
                    "close" => PeriodTransition::Close,
                    "lock" => PeriodTransition::Lock,
                    "reopen" => PeriodTransition::Reopen {
                        to: PeriodState::Open,
                    },
                    "reopen_soft" => PeriodTransition::Reopen {
                        to: PeriodState::SoftClosed,
                    },
                    other => return Err(format!("unknown transition `{other}`")),
                };
                out.s("t", "period").s("period", code);
                match o.transition(code, t) {
                    Ok((from, to)) => {
                        out.s("verdict", "transitioned")
                            .s("from", state_name(from))
                            .s("to", state_name(to));
                    }
                    Err(code) => {
                        out.s("verdict", "refused").s("code", code);
                    }
                }
            }
            _ => {
                let mut legs = Vec::new();
                for l in step.arr("legs") {
                    let side = match l.str("side").unwrap_or("D") {
                        "C" | "credit" | "Credit" => Side::Credit,
                        _ => Side::Debit,
                    };
                    legs.push(Leg {
                        side,
                        account: l.str("account").ok_or("leg without account")?.into(),
                        unit: l.int("unit").unwrap_or(0) as u32,
                        entity: l.str("entity").map(str::to_string),
                        mantissa: l.i128("m").ok_or("leg without mantissa `m`")?,
                    });
                }
                let ops = match step.get("ops") {
                    Some(Json::Arr(items)) => items
                        .iter()
                        .filter_map(|i| i.as_str().map(str::to_string))
                        .collect(),
                    _ => vec!["post".to_string()],
                };
                let intent = Intent {
                    class: step.str("class").unwrap_or("Original").into(),
                    date: day(step.str("date").ok_or("post step without date")?)?,
                    discriminator: None,
                    legs,
                    key: step.str("key").unwrap_or("").as_bytes().to_vec(),
                    ops,
                    approvals: step.int("approvals").unwrap_or(0) as usize,
                    reverses: step.int("reverses").map(|r| r as usize),
                    supersession_reason: step.int("reason").unwrap_or(1) as u16,
                    resolves: None,
                    settles: Vec::new(),
                };
                out.s("t", "post");
                match o.post(&intent) {
                    Verdict::Posted { index, period } => {
                        out.s("verdict", "posted")
                            .n("index", index as i64)
                            .s("period", &period);
                    }
                    Verdict::Recorded { index } => {
                        out.s("verdict", "recorded").n("index", index as i64);
                    }
                    Verdict::Refused { code } => {
                        out.s("verdict", "refused").s("code", code);
                    }
                }
            }
        }
        out.end_obj();
    }
    out.end_arr();

    let entries = o.entries();
    out.arr_at("journal");
    for (i, e) in entries.iter().enumerate() {
        out.obj()
            .n("index", i as i64)
            .s("class", &e.class)
            .s("date", &e.date.render())
            .s("period", &e.period);
        out.opt_n("reverses", e.reverses.map(|r| r as i64));
        out.arr_at("legs");
        for l in &e.legs {
            out.obj()
                .s("side", if l.side == Side::Debit { "D" } else { "C" })
                .s("account", &l.account)
                .n("unit", i64::from(l.unit))
                .big("m", l.mantissa)
                .end_obj();
        }
        out.end_arr().end_obj();
    }
    out.end_arr();

    out.arr_at("periods");
    let cal = FiscalCalendar::monthly("cal", 1, 1).map_err(|e| format!("{e:?}"))?;
    for p in cal.periods_for_year(fy).map_err(|e| format!("{e:?}"))? {
        let state = o.period_state(&p.code).map_or("Unknown", state_name);
        out.obj()
            .s("code", &p.code)
            .s("start", &p.start.render())
            .s("end", &DateDay(p.end.0 - 1).render())
            .s("state", state)
            .end_obj();
    }
    out.end_arr();

    // The trial balance as known now, through the end of the year.
    let horizon = DateDay::from_ymd(fy + 1, 12, 31).map_err(|e| format!("{e:?}"))?;
    let tb = o.stock_known(horizon, o.known());
    out.arr_at("tb");
    for ((account, unit), cell) in &tb {
        out.obj()
            .s("account", account)
            .n("unit", i64::from(*unit))
            .big("debits", cell.debits.to_i128().unwrap_or(0))
            .big("credits", cell.credits.to_i128().unwrap_or(0))
            .n("entries", cell.entry_count as i64)
            .end_obj();
    }
    out.end_arr();

    // One period's activity by legal entity (plan §5.3), for multi-entity books.
    if let Some(period) = req.str("entity_period") {
        out.arr_at("by_entity");
        for ((account, unit, entity), cell) in &o.fold_by_entity(period) {
            out.obj()
                .s("account", account)
                .n("unit", i64::from(*unit))
                .opt_s("entity", entity.as_deref())
                .big("debits", cell.debits.to_i128().unwrap_or(0))
                .big("credits", cell.credits.to_i128().unwrap_or(0))
                .end_obj();
        }
        out.end_arr();
    }

    // The trial balance as of each requested effective day, as known now.
    if let Some(Json::Arr(days)) = req.get("asof") {
        out.arr_at("asof");
        for d in days {
            let d = day(d.as_str().ok_or("asof day is not a string")?)?;
            out.arr();
            for ((account, unit), cell) in &o.stock_known(d, o.known()) {
                out.obj()
                    .s("account", account)
                    .n("unit", i64::from(*unit))
                    .big("debits", cell.debits.to_i128().unwrap_or(0))
                    .big("credits", cell.credits.to_i128().unwrap_or(0))
                    .end_obj();
            }
            out.end_arr();
        }
        out.end_arr();
    }

    // The trial balance as known after each accepted entry: what the books said, entry by entry.
    if req.bool("history") == Some(true) {
        out.arr_at("history");
        for k in 0..=entries.len() {
            out.arr();
            for ((account, unit), cell) in &o.stock_known(horizon, o.known_after(k)) {
                out.obj()
                    .s("account", account)
                    .n("unit", i64::from(*unit))
                    .big("debits", cell.debits.to_i128().unwrap_or(0))
                    .big("credits", cell.credits.to_i128().unwrap_or(0))
                    .end_obj();
            }
            out.end_arr();
        }
        out.end_arr();
    }

    // The bitemporal grid: effective time across, knowledge time down.
    if let Some(grid) = req.get("grid") {
        let account = grid.str("account").ok_or("grid without account")?;
        let mut days = Vec::new();
        for d in grid.arr("days") {
            days.push(day(d.as_str().ok_or("grid day is not a string")?)?);
        }
        out.obj_at("grid").s("account", account);
        out.arr_at("days");
        for d in &days {
            out.item_s(&d.render());
        }
        out.end_arr();
        out.arr_at("rows");
        for k in 0..=entries.len() {
            out.arr();
            let known = o.known_after(k);
            for d in &days {
                let fold = o.stock_known(*d, known);
                let net: i128 = fold
                    .iter()
                    .filter(|((a, _), _)| a == account)
                    .map(|(_, c)| {
                        c.debits.to_i128().unwrap_or(0) - c.credits.to_i128().unwrap_or(0)
                    })
                    .sum();
                out.item_big(net);
            }
            out.end_arr();
        }
        out.end_arr().end_obj();
    }
    Ok(())
}

// ---------------------------------------------------------------- matrix

/// The period law and the Appendix C admissibility matrix, as the oracle
/// transcribes them by hand (independently of the registry it checks).
fn matrix(out: &mut Out) -> R {
    use fa_reference::admissibility::{decide_disposition, oracle_transition};
    use fa_registry::Decision;
    let states = [
        PeriodState::Future,
        PeriodState::Open,
        PeriodState::SoftClosed,
        PeriodState::Closed,
        PeriodState::Locked,
    ];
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
    out.arr_at("states");
    for s in states {
        out.item_s(state_name(s));
    }
    out.end_arr();
    out.arr_at("transitions");
    for (from_i, from) in states.iter().enumerate() {
        for (name, t) in &transitions {
            if let Ok(to) = oracle_transition(*from, *t) {
                out.obj()
                    .n("from", from_i as i64)
                    .s("via", name)
                    .s("to", state_name(to))
                    .end_obj();
            }
        }
    }
    out.end_arr();
    let classes = [
        "Original",
        "Reversal",
        "Replacement",
        "Adjusting",
        "Reclassification",
        "Allocation",
        "Revaluation",
        "Elimination",
        "Closing",
        "Revision",
        "Restatement",
        "PriorPeriodAdjustment",
        "Migration",
    ];
    out.arr_at("cells");
    for class in classes {
        out.obj().s("class", class).arr_at("by_state");
        for s in states {
            out.obj();
            match decide_disposition(class, s, false) {
                Some(Decision::Admit) => {
                    out.s("d", "admit");
                }
                Some(Decision::Refuse) | None => {
                    out.s("d", "refuse");
                }
                Some(Decision::With { op, approvals }) => {
                    out.s("d", "with")
                        .s("op", &op)
                        .n("approvals", i64::from(approvals));
                }
            }
            out.end_obj();
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    Ok(())
}

// ---------------------------------------------------------------- money

fn amount_of(req: &Json, key: &str, unit_key: &str) -> Result<fa_money::Amount, String> {
    let reg = units();
    let unit = req.str(unit_key).unwrap_or("USD");
    let id = reg
        .lookup(unit)
        .ok_or_else(|| format!("unknown unit `{unit}`"))?;
    let m = req
        .i128(key)
        .ok_or_else(|| format!("`{key}` is not an integer mantissa"))?;
    Ok(fa_money::Amount::new(id, m))
}

fn list_u128(req: &Json, key: &str) -> Result<Vec<u128>, String> {
    req.arr(key).iter().map(|v| u128_of(v, key)).collect()
}

fn amounts(out: &mut Out, key: &str, shares: &[fa_money::Amount]) {
    out.arr_at(key);
    for a in shares {
        out.item_big(a.mantissa);
    }
    out.end_arr();
}

/// The allocation laws over one total: every result conserves the total to
/// the last minor unit, by construction, and says where the residual went.
fn allocate(req: &Json, out: &mut Out) -> R {
    use fa_money::allocation::{equal_split_residual_first, pro_rata_residual_to_named, waterfall};
    let total = amount_of(req, "total", "unit")?;
    let weights = list_u128(req, "weights")?;
    let fail = |e: fa_money::AmountError| format!("{e:?}");
    out.obj_at("laws");
    let lr = fa_money::largest_remainder(total, &weights).map_err(fail)?;
    amounts(out, "largest_remainder", &lr);
    let eq = equal_split_residual_first(total, weights.len()).map_err(fail)?;
    amounts(out, "equal_split_residual_first", &eq);
    let target = req.int("residual_target").unwrap_or(0) as usize;
    let pr = pro_rata_residual_to_named(total, &weights, target, fa_money::RoundingLaw::HalfEven)
        .map_err(fail)?;
    out.obj_at("pro_rata_residual_to_named");
    amounts(out, "rounded", &pr.rounded_shares);
    out.big("residual", pr.residual.mantissa)
        .n("target", target as i64);
    out.end_obj();
    let caps = list_u128(req, "caps")?;
    if !caps.is_empty() {
        let wf = waterfall(total, &caps).map_err(fail)?;
        amounts(out, "waterfall", &wf);
    }
    let quantities = list_u128(req, "quantities")?;
    let values = list_u128(req, "values")?;
    if !quantities.is_empty() && quantities.len() == values.len() {
        let uv =
            fa_money::allocation::by_units_then_value(total, &quantities, &values).map_err(fail)?;
        amounts(out, "by_units_then_value", &uv);
    }
    let mut brackets = Vec::new();
    for b in req.arr("brackets") {
        brackets.push(fa_money::allocation::AllocationBracket {
            upper_bound: u128_of(b.get("upper").ok_or("bracket upper")?, "upper")?,
            weights: b
                .arr("weights")
                .iter()
                .map(|w| u128_of(w, "weight"))
                .collect::<Result<_, _>>()?,
        });
    }
    if !brackets.is_empty() {
        let tr = fa_money::allocation::tiered(total, &brackets).map_err(fail)?;
        amounts(out, "tiered", &tr);
    }
    // Every rounding law applied to each share independently, without a residual
    // rule: what naive per-line rounding leaves unallocated.
    out.arr_at("pro_rata_by_law");
    for law in fa_money::RoundingLaw::ALL {
        if let Ok(p) = pro_rata_residual_to_named(total, &weights, target, law) {
            out.obj().s("law", law.name());
            amounts(out, "rounded", &p.rounded_shares);
            out.big("residual", p.residual.mantissa).end_obj();
        }
    }
    out.end_arr();
    out.end_obj();
    Ok(())
}

/// One conversion under all nine rounding laws, through the production
/// arithmetic (`Amount::convert`, exact rationals under a metered budget),
/// each checked against the oracle's independent limb arithmetic.
fn fx(req: &Json, out: &mut Out) -> R {
    use fa_money::{ArithmeticBudget, BudgetLimits, Rate, RoundingLaw};
    let reg = units();
    let from = amount_of(req, "m", "from")?;
    let to_code = req.str("to").unwrap_or("USD");
    let to = reg
        .lookup(to_code)
        .ok_or_else(|| format!("unknown unit `{to_code}`"))?;
    let num = req
        .get("rate_num")
        .map(|v| u128_of(v, "rate_num"))
        .transpose()?
        .ok_or("rate_num")?;
    let den = req
        .get("rate_den")
        .map(|v| u128_of(v, "rate_den"))
        .transpose()?
        .ok_or("rate_den")?;
    let from_scale = reg.get(from.unit).ok_or("unit")?.scale;
    let to_scale = reg.get(to).ok_or("unit")?.scale;
    out.n("from_scale", i64::from(from_scale))
        .n("to_scale", i64::from(to_scale));
    let cx = asupersync::Cx::detached_cancel_context();
    out.arr_at("laws");
    for law in RoundingLaw::ALL {
        let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 8192);
        let rate = Rate::new(&mut budget, num, den).map_err(|e| format!("{e:?}"))?;
        out.obj().s("law", law.name());
        match from.convert(&mut budget, to, &rate, law, &reg) {
            Ok(a) => {
                out.big("m", a.mantissa);
                let oracle = fa_reference::fx::round_convert(
                    from.mantissa.abs(),
                    from_scale as u8,
                    to_scale as u8,
                    num,
                    den,
                    law.name(),
                );
                match oracle {
                    Ok(m) if from.mantissa >= 0 => {
                        out.big("oracle", m).b("agree", m == a.mantissa);
                    }
                    _ => {
                        out.null("oracle");
                    }
                }
            }
            Err(e) => {
                out.s("error", &format!("{e:?}"));
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

fn quote(
    v: Option<&Json>,
    unit: u32,
    scale: u8,
) -> Result<fa_reference::fx::OracleRateQuote, String> {
    let v = v.ok_or("missing rate quote")?;
    Ok(fa_reference::fx::OracleRateQuote {
        quote_unit: unit,
        quote_scale: scale,
        rate_num: u128_of(v.get("num").ok_or("quote num")?, "num")?,
        rate_den: u128_of(v.get("den").ok_or("quote den")?, "den")?,
        rounding_law: v.str("law").unwrap_or("HalfEven").into(),
    })
}

/// Current-rate translation (ASC 830-30 / IAS 21.39) of one subsidiary's
/// functional-currency trial balance: assets and liabilities at the closing
/// rate, income at the average rate, contributed equity at historical rates,
/// and the cumulative translation adjustment as the balancing figure.
fn translate(req: &Json, out: &mut Out) -> R {
    use fa_reference::fx::{
        OracleTranslationKind as K, OracleTranslationLine, translate_current_rate_oracle,
    };
    let mut lines = Vec::new();
    for (i, l) in req.arr("lines").iter().enumerate() {
        let date = |k: &str| -> Result<i32, String> { Ok(day(l.str(k).ok_or("line date")?)?.0) };
        let kind = match l.str("kind").unwrap_or("") {
            "asset" => K::Asset,
            "liability" => K::Liability,
            "equity" => K::ContributedEquity {
                originating_date: date("date")?,
            },
            "revenue" => K::Revenue,
            "expense" => K::Expense,
            "dividend" => K::Dividend {
                declaration_date: date("date")?,
            },
            other => return Err(format!("unknown line kind `{other}`")),
        };
        let side = if l.str("side") == Some("C") {
            Side::Credit
        } else {
            Side::Debit
        };
        lines.push(OracleTranslationLine {
            account: i as u128 + 1,
            kind,
            side,
            functional_mantissa: l.i128("m").ok_or("line mantissa")?,
        });
    }
    let fscale = req.int("functional_scale").unwrap_or(2) as u8;
    let rscale = req.int("reporting_scale").unwrap_or(2) as u8;
    let runit = req.int("reporting_unit").unwrap_or(0) as u32;
    let closing = quote(req.get("closing"), runit, rscale)?;
    let average = quote(req.get("average"), runit, rscale)?;
    let mut historical = BTreeMap::new();
    for h in req.arr("historical") {
        historical.insert(
            day(h.str("date").ok_or("historical date")?)?.0,
            quote(Some(h), runit, rscale)?,
        );
    }
    let t = translate_current_rate_oracle(
        &lines,
        fscale,
        rscale,
        &closing,
        &average,
        &historical,
        req.i128("prior_re_functional").unwrap_or(0),
        req.i128("prior_re_reporting").unwrap_or(0),
        req.i128("prior_cta").unwrap_or(0),
    )?;
    amounts_i128(out, "reporting", &t.reporting_mantissas);
    out.big("assets", t.total_assets_reporting)
        .big("liabilities", t.total_liabilities_reporting)
        .big("contributed_equity", t.total_contributed_equity_reporting)
        .big("revenue", t.total_revenue_reporting)
        .big("expense", t.total_expense_reporting)
        .big("net_income", t.translated_net_income_reporting)
        .big("dividends", t.total_dividends_reporting)
        .big("retained_earnings", t.ending_retained_earnings_reporting)
        .big("cta", t.ending_cumulative_cta_credit)
        .big("cta_delta", t.delta_cta_credit);
    Ok(())
}

fn amounts_i128(out: &mut Out, key: &str, values: &[i128]) {
    out.arr_at(key);
    for v in values {
        out.item_big(*v);
    }
    out.end_arr();
}

/// Effective ownership through a chain of dated OWNS edges, as exact
/// rationals, at each requested day.
fn ownership(req: &Json, out: &mut Out) -> R {
    use fa_reference::rea::{
        RefRelationshipEdge, RefRelationshipKind, naive_effective_ownership_as_of,
    };
    let mut edges = Vec::new();
    for e in req.arr("edges") {
        edges.push(RefRelationshipEdge {
            from: u128_of(e.get("from").ok_or("edge from")?, "from")?,
            to: u128_of(e.get("to").ok_or("edge to")?, "to")?,
            kind: RefRelationshipKind::Owns {
                num: e.i128("num").ok_or("edge num")?,
                den: u128_of(e.get("den").ok_or("edge den")?, "den")?,
            },
            basis: "share_count".into(),
            valid_from: day(e.str("from_day").unwrap_or("2000-01-01"))?,
            valid_to: e.str("to_day").map(day).transpose()?,
        });
    }
    let owner = u128_of(req.get("owner").ok_or("owner")?, "owner")?;
    out.arr_at("targets");
    for t in req.arr("targets") {
        let target = u128_of(t, "target")?;
        out.obj().big("target", target as i128).arr_at("by_day");
        for d in req.arr("days") {
            let d = d.as_str().ok_or("day")?;
            out.obj().s("day", d);
            match naive_effective_ownership_as_of(&edges, owner, target, day(d)?, 16) {
                Some((num, den)) => {
                    out.big("num", num).big("den", den as i128);
                }
                None => {
                    out.null("num");
                }
            }
            out.end_obj();
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    Ok(())
}

// ---------------------------------------------------------------- canon

/// Compile a Canon rule with the production compiler, and when it compiles,
/// evaluate it over a recorded event: the legs it derives, and the digests
/// that bind the posted entry to this rule version, event and inputs.
fn canon(req: &Json, out: &mut Out) -> R {
    use fa_canon::{InputType, InputValue, Inputs};
    use fa_model::{Erasable, EventKind, EventResource, EventSpec, EvidenceRef, Oid, SealKey};
    let reg = units();
    let source = req.str("source").ok_or("canon without source")?;
    let rule = match fa_canon::compile(source, &reg) {
        Ok(rule) => rule,
        Err(e) => {
            out.b("compiled", false)
                .n("line", i64::from(e.line))
                .n("column", i64::from(e.column))
                .s("message", &e.message);
            return Ok(());
        }
    };
    out.b("compiled", true)
        .s("name", rule.name())
        .s("ir_digest", &hex(&rule.ir_digest()));
    out.arr_at("inputs");
    for i in rule.inputs() {
        let ty = match i.ty {
            InputType::Date => "date".to_string(),
            InputType::Amount(u) => {
                format!("amount {}", reg.get(u).map_or("?", |u| u.code.as_str()))
            }
        };
        out.obj().s("name", &i.name).s("type", &ty).end_obj();
    }
    out.end_arr();
    let Some(event) = req.get("event") else {
        return Ok(());
    };
    let kind_name = event.str("kind").unwrap_or("Sale");
    let kind = EventKind::ALL
        .iter()
        .copied()
        .find(|k| format!("{k:?}") == kind_name)
        .ok_or_else(|| format!("unknown event kind `{kind_name}`"))?;
    let mut resources = Vec::new();
    for r in event.arr("resources") {
        let amount = fa_money::Amount::parse(r.str("amount").ok_or("resource amount")?, &reg)
            .map_err(|e| format!("resource amount: {e:?}"))?;
        resources.push(EventResource {
            label: r.str("label").unwrap_or("").into(),
            amount,
            instrument: None,
        });
    }
    let occurred = day(event.str("occurred_on").unwrap_or("2026-03-20"))?;
    let key = SealKey([9u8; 32]);
    let spec = EventSpec {
        code: event.str("code").unwrap_or("EVT-1").into(),
        kind,
        occurred_on: occurred,
        description: Erasable::seal(
            &"a recorded event".to_string(),
            None,
            &key,
            [1u8; 32],
            [2u8; 24],
        ),
        participants: Vec::new(),
        resources,
        evidence: vec![EvidenceRef {
            document_oid: Oid([11u8; 32]),
            doc_commit: [12u8; 32],
            role: 1,
        }],
        external_ids: Vec::new(),
    };
    let mut inputs = Inputs::new();
    if let Some(Json::Obj(fields)) = req.get("inputs") {
        for (name, v) in fields {
            let text = v.as_str().ok_or("input values are strings")?;
            let value = if text.contains(' ') {
                InputValue::Amount(
                    fa_money::Amount::parse(text, &reg)
                        .map_err(|e| format!("input {name}: {e:?}"))?,
                )
            } else {
                InputValue::Date(day(text)?)
            };
            inputs.set(name.clone(), value);
        }
    }
    match fa_canon::evaluate(&rule, &spec, &inputs) {
        Ok(d) => {
            out.obj_at("derivation")
                .s("effective", &d.effective.render())
                .opt_s("reverse_on", d.reverse_on.map(|r| r.render()).as_deref())
                .s("rule_version_oid", &hex(&d.rule_version_oid))
                .s("event_digest", &hex(&d.event_digest))
                .s("inputs_digest", &hex(&d.inputs_digest));
            out.arr_at("legs");
            let (mut dr, mut cr) = (0i128, 0i128);
            for l in &d.legs {
                let debit = l.side == fa_money::Side::Debit;
                if debit {
                    dr += l.amount.mantissa;
                } else {
                    cr += l.amount.mantissa;
                }
                out.obj()
                    .s("side", if debit { "D" } else { "C" })
                    .s("account", &l.account)
                    .s("amount", &l.amount.render(&reg))
                    .big("m", l.amount.mantissa);
                out.arr_at("dims");
                for (k, v) in &l.dims {
                    out.item_s(&format!("{k}={v}"));
                }
                out.end_arr().end_obj();
            }
            out.end_arr();
            out.b("balanced", dr == cr).end_obj();
        }
        Err(e) => {
            out.s("eval_error", &e.to_string());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- forensics

/// A planted-truth book from `fa-gen`, and the reference Lantern procedures
/// run over it. The generator records what it planted; the page reveals it
/// only after the procedures have spoken, so the reader can score them.
fn scenario(req: &Json, out: &mut Out) -> R {
    use fa_gen::{GenConfig, ScenarioKind, generate};
    let name = req.str("name").unwrap_or("ponzi");
    let kind = ScenarioKind::from_name(name).ok_or_else(|| format!("unknown scenario `{name}`"))?;
    let seed = req.int("seed").unwrap_or(7) as u64;
    let scale = req.int("scale").unwrap_or(1).clamp(1, 4) as usize;
    let corpus = generate(GenConfig::new(kind, seed).with_scale(scale));
    out.s("slug", kind.slug())
        .s("title", kind.title())
        .s("summary", kind.summary())
        .n("fiscal_year", i64::from(corpus.fiscal_year))
        .s("corpus_digest", &hex(&corpus.corpus_digest().0));
    let types: BTreeMap<&str, u8> = corpus
        .accounts
        .iter()
        .map(|a| (a.code.as_str(), a.account_type))
        .collect();
    out.arr_at("accounts");
    for a in &corpus.accounts {
        out.obj()
            .s("code", &a.code)
            .s("name", &a.name)
            .n("type", i64::from(a.account_type))
            .end_obj();
    }
    out.end_arr();
    out.arr_at("parties");
    for p in &corpus.parties {
        out.obj()
            .s("code", &p.code)
            .s("name", &p.name)
            .s("role", &p.role)
            .end_obj();
    }
    out.end_arr();

    let cal = FiscalCalendar::monthly("cal", 1, 1).map_err(|e| format!("{e:?}"))?;
    let mut periods = Vec::new();
    for fy in [
        corpus.fiscal_year - 1,
        corpus.fiscal_year,
        corpus.fiscal_year + 1,
    ] {
        periods.extend(cal.periods_for_year(fy).map_err(|e| format!("{e:?}"))?);
    }
    let period_of = |d: DateDay| -> Option<&fa_time::PeriodDef> {
        fa_time::period::resolve_period(&periods, d, None).ok()
    };

    let mut rows = Vec::with_capacity(corpus.entries.len());
    out.arr_at("entries");
    for (i, e) in corpus.entries.iter().enumerate() {
        let p = period_of(e.effective_date).ok_or("entry outside the calendar")?;
        let mut approvers = Vec::new();
        if e.self_approve {
            approvers.push("preparer".to_string());
        }
        if e.review {
            approvers.push("reviewer".to_string());
        }
        rows.push(lantern::Row {
            index: i,
            date: e.effective_date,
            document_date: e.document_date,
            period: p.code.clone(),
            period_start: Some(p.start),
            period_end: p.end,
            legs: e
                .legs
                .iter()
                .map(|l| lantern::Leg {
                    account: l.account_code.clone(),
                    debit: l.side == fa_money::Side::Debit,
                    unit: 0,
                    scale: 2,
                    mantissa: l.cents,
                })
                .collect(),
            preparer: "preparer".into(),
            approvers,
            description_chars: Some(e.description.chars().count()),
            external_ids: e.external_ids.clone(),
            recorded_after_close: e.post_after_soft_close,
            reverses: None,
            replaces: None,
        });
        out.obj()
            .s("key", &e.key)
            .s("date", &e.effective_date.render())
            .opt_s("doc_date", e.document_date.map(|d| d.render()).as_deref())
            .s("period", &p.code)
            .s("class", e.class.name().unwrap_or("Original"))
            .s("desc", &e.description)
            .opt_s("party", e.party_code.as_deref())
            .b("self_approved", e.self_approve)
            .b("after_close", e.post_after_soft_close);
        out.arr_at("legs");
        for l in &e.legs {
            out.obj()
                .s("a", &l.account_code)
                .s(
                    "s",
                    if l.side == fa_money::Side::Debit {
                        "D"
                    } else {
                        "C"
                    },
                )
                .big("m", l.cents)
                .end_obj();
        }
        out.end_arr();
        out.arr_at("ids");
        for (system, id) in &e.external_ids {
            out.item_s(&format!("{system}:{id}"));
        }
        out.end_arr().end_obj();
    }
    out.end_arr();

    let mut findings: Vec<(&str, BTreeSet<usize>)> = Vec::new();
    findings.push((
        "jet.round_amounts",
        lantern::round_amounts(&rows, 3)
            .into_iter()
            .map(|(i, _)| i)
            .collect(),
    ));
    findings.push((
        "jet.period_end_timing",
        lantern::period_end_timing(&rows, 3).into_iter().collect(),
    ));
    findings.push((
        "jet.post_closing",
        lantern::post_closing(&rows).into_iter().collect(),
    ));
    findings.push(("jet.weekend", lantern::weekend(&rows).into_iter().collect()));
    findings.push((
        "jet.self_approved",
        lantern::self_approved(&rows).into_iter().collect(),
    ));
    findings.push((
        "jet.thin_descriptions",
        lantern::thin_descriptions(&rows, 4).into_iter().collect(),
    ));
    findings.push((
        "duplicates.same_same_same",
        lantern::same_same_same(&rows)
            .into_iter()
            .flatten()
            .collect(),
    ));
    findings.push((
        "duplicates.same_same_different",
        lantern::same_same_different(&rows, 30)
            .into_iter()
            .flat_map(|(a, b)| [a, b])
            .collect(),
    ));
    let period_code = |d: DateDay| period_of(d).map_or_else(String::new, |p| p.code.clone());
    findings.push((
        "cutoff.period_boundary",
        lantern::cutoff(&rows, &period_code).into_iter().collect(),
    ));
    let is_asset = |a: &str| types.get(a) == Some(&1);
    findings.push((
        "graph.round_trips",
        lantern::round_trips(&rows, 5, &is_asset)
            .into_iter()
            .flat_map(|(a, b)| [a, b])
            .collect(),
    ));
    findings.push((
        "graph.structuring",
        lantern::structuring(&rows, 1_000_000, 800_000, 7, 3)
            .into_iter()
            .flat_map(|(_, _, ix)| ix)
            .collect(),
    ));
    findings.push((
        "jet.unusual_accounts",
        lantern::unusual_accounts(&rows, 1, 5).into_iter().collect(),
    ));
    // A gap names missing numbers, not entries: cite the two entries that
    // bracket each gap in the series the oracle flagged.
    let gaps = lantern::sequence_gaps(&rows);
    let flagged: BTreeSet<&str> = gaps.iter().map(|(s, _)| s.as_str()).collect();
    let mut bracketing = BTreeSet::new();
    for system in &flagged {
        let mut numbered: Vec<(String, u64, usize)> = Vec::new();
        for r in &rows {
            for (s, id) in &r.external_ids {
                let digits = id.trim_start_matches(|c: char| !c.is_ascii_digit());
                if s == system
                    && let Ok(n) = digits.parse::<u64>()
                {
                    numbered.push((id[..id.len() - digits.len()].to_string(), n, r.index));
                }
            }
        }
        numbered.sort();
        for w in numbered.windows(2) {
            if w[0].0 == w[1].0 && w[1].1 > w[0].1 + 1 {
                bracketing.insert(w[0].2);
                bracketing.insert(w[1].2);
            }
        }
    }
    findings.push(("numbers.sequence_gaps", bracketing));
    out.arr_at("findings");
    for (id, hits) in &findings {
        out.obj().s("procedure", id).arr_at("entries");
        for h in hits {
            out.item_n(*h as i64);
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    out.arr_at("sequence_gaps");
    for (series, missing) in gaps {
        out.obj()
            .s("series", &series)
            .n("missing", missing as i64)
            .end_obj();
    }
    out.end_arr();

    let counts = lantern::first_digit_counts_for(&rows, 0, true);
    out.obj_at("benford").arr_at("counts");
    for c in counts {
        out.item_n(c as i64);
    }
    out.end_arr()
        .big("mad_1e9", lantern::benford_mad_1e9(&counts))
        .end_obj();

    // The planted truth, and whether a procedure it names flagged its entries.
    let by_id: BTreeMap<&str, &BTreeSet<usize>> = findings.iter().map(|(k, v)| (*k, v)).collect();
    out.arr_at("planted");
    for f in &corpus.labels {
        let caught = f.entry_indices.iter().all(|i| {
            f.procedures
                .iter()
                .any(|p| by_id.get(p.as_str()).is_some_and(|hits| hits.contains(i)))
        });
        out.obj()
            .s("id", &f.fact_id)
            .s("kind", f.kind.slug())
            .s("rationale", &f.rationale)
            .b("flagged", caught);
        out.arr_at("procedures");
        for p in &f.procedures {
            out.item_s(p);
        }
        out.end_arr().arr_at("entries");
        for i in &f.entry_indices {
            out.item_n(*i as i64);
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    Ok(())
}

/// Tracing tainted money through a commingled account under the four
/// tracing laws, side by side: same statement, four defensible answers.
fn trace(req: &Json, out: &mut Out) -> R {
    let claim = day(req.str("claim").ok_or("trace without claim day")?)?;
    let horizon = DateDay(claim.0 + 4000);
    let mut rows = Vec::new();
    for (i, m) in req.arr("moves").iter().enumerate() {
        let amount = m.i128("m").ok_or("move without mantissa")?;
        if amount == 0 {
            return Err("a move of zero moves nothing".into());
        }
        let deposit = amount > 0;
        rows.push(lantern::Row {
            index: i,
            date: day(m.str("date").ok_or("move without date")?)?,
            document_date: None,
            period: "P".into(),
            period_start: None,
            period_end: horizon,
            legs: vec![
                lantern::Leg {
                    account: "1010".into(),
                    debit: deposit,
                    unit: 0,
                    scale: 2,
                    mantissa: amount.abs(),
                },
                lantern::Leg {
                    account: "9000".into(),
                    debit: !deposit,
                    unit: 0,
                    scale: 2,
                    mantissa: amount.abs(),
                },
            ],
            preparer: "p".into(),
            approvers: Vec::new(),
            description_chars: Some(10),
            external_ids: Vec::new(),
            recorded_after_close: false,
            reverses: None,
            replaces: None,
        });
    }
    let source = req.int("source").ok_or("trace without source")? as usize;
    let src = rows.get(source).ok_or("source out of range")?;
    if !src.legs[0].debit || src.date > claim {
        return Err("the source must be a deposit on or before the claim day".into());
    }
    let order = match req.str("order").unwrap_or("statement") {
        "withdrawals_first" => IntradayOrder::WithdrawalsFirst,
        "deposits_first" => IntradayOrder::DepositsFirst,
        _ => IntradayOrder::StatementOrdinal,
    };
    out.arr_at("laws");
    for (name, law) in [
        ("LIBR", TraceLaw::Libr),
        ("FIFO", TraceLaw::Fifo),
        ("LIFO", TraceLaw::Lifo),
        ("ProRata", TraceLaw::ProRata),
    ] {
        let (traced, carriers) =
            lantern::trace_with_order(&rows, "1010", source, claim, law, order);
        out.obj()
            .s("law", name)
            .big("traced", traced)
            .arr_at("carriers");
        for c in carriers {
            out.item_n(c as i64);
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    // The running balance, for the chart.
    out.arr_at("balance");
    let mut running = 0i128;
    let mut ordered: Vec<&lantern::Row> = rows.iter().collect();
    ordered.sort_by_key(|r| (r.date.0, r.index));
    for r in ordered {
        running += if r.legs[0].debit {
            r.legs[0].mantissa
        } else {
            -r.legs[0].mantissa
        };
        out.obj()
            .n("index", r.index as i64)
            .s("date", &r.date.render())
            .big("balance", running)
            .end_obj();
    }
    out.end_arr();
    Ok(())
}

/// Amount text through fa-money's own parser: `"1250.00 USD"` to a mantissa,
/// or the typed error it gives (never a guess, never a rounding).
fn parse_amounts(req: &Json, out: &mut Out) -> R {
    let reg = units();
    out.arr_at("amounts");
    for t in req.arr("texts") {
        let text = t.as_str().unwrap_or("");
        out.obj().s("text", text);
        match fa_money::Amount::parse(text, &reg) {
            Ok(a) => {
                out.b("ok", true)
                    .big("m", a.mantissa)
                    .n("unit", i64::from(a.unit.0));
            }
            Err(e) => {
                out.b("ok", false).s("error", &format!("{e:?}"));
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

// ---------------------------------------------------------------- proof

fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// RFC 6962 audit path for leaf `m` of `leaves`, leaf to root.
fn path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    use fa_verify::tree::root_of;
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    if m < k {
        let mut p = path(m, &leaves[..k]);
        p.push(root_of(&leaves[k..]));
        p
    } else {
        let mut p = path(m - k, &leaves[k..]);
        p.push(root_of(&leaves[..k]));
        p
    }
}

/// RFC 6962 SUBPROOF(m, D[n], b): the consistency proof from size `m`.
fn subproof(m: usize, leaves: &[[u8; 32]], complete: bool) -> Vec<[u8; 32]> {
    use fa_verify::tree::root_of;
    let n = leaves.len();
    if m == n {
        return if complete {
            Vec::new()
        } else {
            vec![root_of(leaves)]
        };
    }
    let k = split(n);
    if m <= k {
        let mut p = subproof(m, &leaves[..k], complete);
        p.push(root_of(&leaves[k..]));
        p
    } else {
        let mut p = subproof(m - k, &leaves[k..], false);
        p.push(root_of(&leaves[..k]));
        p
    }
}

fn node(out: &mut Out, leaves: &[[u8; 32]], offset: usize) {
    use fa_verify::tree::root_of;
    out.obj().s("h", &hex(&root_of(leaves)));
    if leaves.len() == 1 {
        out.n("leaf", offset as i64);
    } else {
        let k = split(leaves.len());
        out.arr_at("kids");
        node(out, &leaves[..k], offset);
        node(out, &leaves[k..], offset + k);
        out.end_arr();
    }
    out.end_obj();
}

/// The accumulator the offline verifier checks: domain-separated BLAKE3
/// leaves, the RFC 6962 tree, an inclusion proof for one leaf and its
/// verification by `fa-verify`'s own `root_from_inclusion`.
fn merkle(req: &Json, out: &mut Out) -> R {
    use fa_verify::tree::{leaf_hash, root_from_inclusion, root_of};
    let texts: Vec<&str> = req.arr("leaves").iter().filter_map(Json::as_str).collect();
    if texts.is_empty() || texts.len() > 64 {
        return Err("between 1 and 64 leaves".into());
    }
    let leaves: Vec<[u8; 32]> = texts.iter().map(|t| leaf_hash(t.as_bytes())).collect();
    let root = root_of(&leaves);
    out.s("root", &hex(&root));
    out.arr_at("leaves");
    for l in &leaves {
        out.item_s(&hex(l));
    }
    out.end_arr();
    // The nested tree, root first, for the page to draw.
    out.arr_at("nodes");
    node(out, &leaves, 0);
    out.end_arr();
    // Consistency from an earlier size: the log only grew, nothing before it changed.
    if let Some(old) = req.int("old_size").map(|o| o.max(0) as usize)
        && old >= 1
        && old <= leaves.len()
    {
        let proof = subproof(old, &leaves, true);
        let old_root = root_of(&leaves[..old]);
        out.obj_at("consistency")
            .n("old_size", old as i64)
            .s("old_root", &hex(&old_root))
            .arr_at("path");
        for h in &proof {
            out.item_s(&hex(h));
        }
        out.end_arr();
        out.b(
            "verified",
            fa_verify::tree::consistent(old as u64, leaves.len() as u64, &old_root, &root, &proof),
        );
        out.end_obj();
    }
    let index = req.int("index").unwrap_or(0).max(0) as usize;
    if index < leaves.len() {
        let p = path(index, &leaves);
        let rebuilt = root_from_inclusion(index as u64, leaves.len() as u64, &leaves[index], &p);
        out.obj_at("proof").n("index", index as i64).arr_at("path");
        for h in &p {
            out.item_s(&hex(h));
        }
        out.end_arr();
        out.b("verified", rebuilt == Some(root));
        out.end_obj();
    }
    Ok(())
}
