//! Recorded audit samples (bead fa-r8zg.54).
//!
//! `fa engagement draw` reads the population, journals an `EngagementControl`
//! Draw record naming it, the method and its parameters and a commitment to
//! the seed, and only then shows the items. The seed used is derived from
//! the stated seed, the auditor's secret and the chain commitment at the
//! record's own sequence, and a sample redrawn with another seed on the book
//! leaves another record.
//!
//! `fa sample evaluate --engagement <id> --draw <n>` evaluates one recorded
//! draw at its own confidence and stated largest error, and counts every
//! draw of the account, in every engagement, at the head of the book. A draw
//! counts in the fiscal year of its as-of day, else in those of its
//! engagement's periods, never by its record's date, which the drawer
//! states; one that names no year counts in every year. The population is
//! also read at the head, and the evaluation says when it is no longer the
//! one drawn.
//!
//! Limits: the chain commitment follows from what the record commits, so
//! whoever holds the book's keys can draw on a copy of the book, see the
//! items, and then record the seed they prefer on the book itself, which
//! then shows one draw. (By reading, not yet run: the same command at the
//! same sequence commits the same bytes.) A random value from outside, fixed
//! after the record and named in it, would close that gap; it is not built.
//! Reading an engagement is admitted for the whole book or not at all, so
//! every draw that is counted is also listed.

use super::*;
use crate::cli::{Files, control_date};
use crate::engagement::{admit_writer, one_flag as one, require_one as required, unknown};
use fa_journal::{DrawMethod, DrawView, SampleDraw};
use fa_lantern::sample::{SequentialObservation, StringerEvaluation};

const DRAW_EXAMPLE: &str = "fa engagement draw <id> --account <code> --method mus --seed <u64> --secret <file> --interval \"<amount> <UNIT>\" --confidence 95 [--max-tainting <n>] [--as-of YYYY-MM-DD] --json; --tolerable and --expected in place of --interval plan it; fa engagement draw <id> --account <code> --method sequential --seed <u64> --secret <file> --tolerable \"<amount> <UNIT>\" --confidence 95 [--count <k>] draws items one at a time. The secret file holds 64 hex digits the auditor keeps (openssl rand -hex 32 > auditor.secret)";
const RECORDED_EXAMPLE: &str = "fa sample evaluate --engagement <id> --draw <n> --seed <u64> --secret <file> --audited <audited.json|-> --json";
const SEQUENTIAL_AUDITED_SHAPE: &str = "{\"items\": [{\"draw\": 1, \"item_id\": \"<entry vid hex>:<ordinal>\", \"audited\": \"95.00 USD\"}, {\"draw\": 2, \"item_id\": \"...\", \"unauditable\": \"why it could not be audited\"}]}, draws 1 to k with no gap";
/// Items a sequential draw shows when `--count` is not given.
const DEFAULT_SEQUENTIAL_COUNT: usize = 20;
/// The most items one sequential command shows.
const MAX_SEQUENTIAL_COUNT: usize = 10_000;

fn confidence(text: &str, example: &str) -> Result<u32, Fail> {
    match text {
        "90" => Ok(9_000),
        "95" => Ok(9_500),
        "99" => Ok(9_900),
        other => Err(usage(
            format!("--confidence `{other}` is not 90, 95 or 99 (percent)"),
            example,
        )),
    }
}

fn seed_flag(args: &Args, example: &str) -> Result<u64, Fail> {
    required(args, "--seed", example)?
        .parse::<u64>()
        .map_err(|_| {
            usage(
                "--seed must be an unsigned 64-bit integer",
                "--seed 20260115",
            )
        })
}

fn count_flag(args: &Args, example: &str) -> Result<usize, Fail> {
    one(args, "--count", example)?.map_or(Ok(DEFAULT_SEQUENTIAL_COUNT), |text| {
        text.parse::<usize>()
            .ok()
            .filter(|n| (1..=MAX_SEQUENTIAL_COUNT).contains(n))
            .ok_or_else(|| {
                usage(
                    format!("--count is a number of items, 1..={MAX_SEQUENTIAL_COUNT}"),
                    "--count 20",
                )
            })
    })
}

/// The auditor's secret: 64 hex digits (32 random bytes) in a file the
/// auditor keeps. It is never written to the book.
fn read_secret(files: &Files, path: &str) -> Result<[u8; 32], Fail> {
    const FIX: &str = "openssl rand -hex 32 > auditor.secret makes one; keep it with the working papers, never in the book";
    if path == "-" {
        return Err(usage("--secret names a file, not stdin", FIX));
    }
    let text = files.read_text(path)?;
    let digits = text.trim();
    let bytes = digits.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(usage(
            "--secret names a file holding 64 hex digits (32 random bytes)",
            FIX,
        ));
    }
    let mut secret = [0u8; 32];
    for (i, byte) in secret.iter_mut().enumerate() {
        let pair = digits
            .get(2 * i..2 * i + 2)
            .ok_or_else(|| Fail::Internal("secret digits".into()))?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| Fail::Internal("secret digits".into()))?;
    }
    // One byte repeated (all zeros, all `f`) is no secret: anyone can try it.
    // This catches only that; it cannot judge how random other digits are.
    // ubs:ignore[rust.security.constant-time-compare] — the caller's own file, compared with itself.
    if secret.iter().all(|byte| *byte == secret[0]) {
        return Err(usage(
            "--secret repeats one byte 32 times, which anyone can guess; use 32 random bytes",
            FIX,
        ));
    }
    Ok(secret)
}

/// A risk in basis points as a percentage with two decimals.
fn percent(bps: u32) -> String {
    format!("{}.{:02}%", bps / 100, bps % 100)
}

/// A recorded draw (shape `sample_draw`).
fn draw_json(view: &DrawView, units: &fa_money::UnitRegistry) -> Result<Json, Fail> {
    let d = &view.draw;
    let render = |mantissa: i128| render_amount(Amount::new(d.limit.unit, mantissa), units).map(s);
    let (interval, tolerable, expected) = match (d.method, d.planned) {
        (DrawMethod::Mus, Some((tolerable, expected))) => (
            render(d.limit.mantissa)?,
            render(tolerable)?,
            render(expected)?,
        ),
        (DrawMethod::Mus, None) => (render(d.limit.mantissa)?, Json::Null, Json::Null),
        (DrawMethod::Sequential, _) => (Json::Null, render(d.limit.mantissa)?, Json::Null),
    };
    Ok(obj(vec![
        ("number", Json::Int(i128::from(view.number))),
        ("engagement", s(&d.engagement)),
        ("method", s(d.method.name())),
        ("account", s(format!("{:032x}", d.account.0))),
        ("as_of", d.as_of.map_or(Json::Null, |day| s(day.render()))),
        ("population_seq", Json::Int(i128::from(d.population_seq.0))),
        ("population_digest", s(hex(&d.population_digest))),
        ("seed_commitment", s(hex(&d.seed_commitment))),
        (
            "confidence_percent",
            Json::Int(i128::from(d.confidence_bps / 100)),
        ),
        ("max_tainting", Json::Int(i128::from(d.max_tainting))),
        ("interval", interval),
        ("tolerable", tolerable),
        ("expected", expected),
        ("record", s(format!("{:032x}", view.record.0))),
        ("recorded_at", Json::Int(i128::from(view.recorded_at.0))),
        ("recorded_by", s(format!("{:032x}", view.recorded_by.0))),
        ("recorded_on", s(view.recorded_on.render())),
        (
            "added_after_completion",
            Json::Bool(view.added_after_completion),
        ),
    ]))
}

/// `fa engagement show`'s draws, numbered in journal order.
pub(crate) fn draws_json(
    draws: &[DrawView],
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    draws.iter().map(|d| draw_json(d, units)).collect()
}

/// The population of `account` at `seq`, as of `as_of` when given: its open
/// items on the account's normal side, and the account's code.
struct Population {
    code: String,
    population: SamplePopulation,
    excluded: usize,
    units: fa_money::UnitRegistry,
}

fn read_population(
    book: &fa::Book,
    who: VId,
    capability: &fa::Capability,
    account: VId,
    as_of: Option<DateDay>,
    seq: Option<CommitSeq>,
) -> Result<(CommitSeq, Population), Fail> {
    let (known_at, items) = match as_of {
        Some(day) => {
            book.read_scope(who, capability)??.admit_as_of(day, seq)??;
            let snapshot = book.open_items_as_of(capability, Some(account), day, seq)??;
            (snapshot.known_at, snapshot.items)
        }
        None => {
            book.read_scope(who, capability)??.admit_report(
                &fa::ReportSelection::OpenItems {
                    account: Some(account),
                },
                seq,
            )??;
            let report = book.open_items_report(capability, Some(account), seq)??;
            (report.known_at, report.items)
        }
    };
    let accounts = match as_of {
        Some(day) => book
            .read_scope(who, capability)??
            .accounts_as_of(day, Some(known_at))??,
        None => book.accounts_at(known_at, capability)??,
    };
    let row = accounts
        .into_iter()
        .find(|row| row.vid == account)
        .ok_or_else(|| fa_journal::Refusal::unknown_account(account, known_at))?;
    let normal = if row.normal_balance == 0 {
        Side::Debit
    } else {
        Side::Credit
    };
    let units = crate::cli::units_at_known_at(book, known_at).into_owned();
    let (population, excluded) = population(&row.code, &items, account, normal, as_of, &units)?;
    let excluded = excluded.len();
    Ok((
        known_at,
        Population {
            code: row.code,
            population,
            excluded,
            units,
        },
    ))
}

/// The selected MUS items (shape `sample_item`).
fn mus_rows(
    plan: &sample::MusSamplePlan,
    unit: UnitId,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    let render = |amount: Amount| render_amount(amount, units);
    plan.selected
        .iter()
        .map(|item| {
            let (basis, hit) = match item.basis {
                MusSelectionBasis::TopStratumHighValue => ("top_stratum", None),
                MusSelectionBasis::SystematicHit {
                    hit_dollar_mantissa,
                } => ("systematic", Some(Amount::new(unit, hit_dollar_mantissa))),
            };
            let item = PopulationItem {
                item_id: item.item_id.clone(),
                reference_vid: item.reference_vid,
                stratum: None,
                book_value: item.book_value,
            };
            selected_row(&item, Some(basis), hit, &render)
        })
        .collect()
}

/// Sequential draws `from..` (shape `sequential_draw_item`).
fn sequential_rows(
    draws: &[sample::SequentialDrawItem],
    unit: UnitId,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    draws
        .iter()
        .map(|item| {
            Ok(obj(vec![
                ("draw", Json::Int(item.draw_number as i128)),
                ("item_id", s(&item.item_id)),
                ("book_value", s(render_amount(item.book_value, units)?)),
                (
                    "hit",
                    s(render_amount(
                        Amount::new(unit, item.hit_dollar_mantissa),
                        units,
                    )?),
                ),
                (
                    "repeat_of",
                    item.repeat_of_draw
                        .map_or(Json::Null, |d| Json::Int(d as i128)),
                ),
            ]))
        })
        .collect()
}

/// `fa engagement draw <id>`: record a sample before showing its items.
pub(crate) fn draw(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let engagement = match args.positional.as_slice() {
        [_, _, id] => id.clone(),
        _ => {
            return Err(usage(
                "engagement draw takes exactly one engagement id",
                DRAW_EXAMPLE,
            ));
        }
    };
    let code = required(args, "--account", DRAW_EXAMPLE)?.to_string();
    let method = DrawMethod::from_name(required(args, "--method", DRAW_EXAMPLE)?)
        .ok_or_else(|| usage("--method is mus or sequential", DRAW_EXAMPLE))?;
    let seed = seed_flag(args, DRAW_EXAMPLE)?;
    let secret_path = required(args, "--secret", DRAW_EXAMPLE)?.to_string();
    let confidence_bps = confidence(required(args, "--confidence", DRAW_EXAMPLE)?, DRAW_EXAMPLE)?;
    let max_tainting = one(args, "--max-tainting", DRAW_EXAMPLE)?
        .map_or(Ok(1), |text| {
            text.parse::<u32>()
                .ok()
                .filter(|n| (1..=fa_journal::MAX_STATED_TAINTING).contains(n))
                .ok_or_else(|| {
                    usage(
                        format!(
                            "--max-tainting is the largest error per unit of book value, 1..={}",
                            fa_journal::MAX_STATED_TAINTING
                        ),
                        "--max-tainting 3 states that no item is wrong by more than three times its book value; it costs about three times as many items",
                    )
                })
        })?;
    let as_of = one(args, "--as-of", DRAW_EXAMPLE)?
        .map(|text| {
            DateDay::parse(text)
                .map_err(|e| usage(format!("--as-of `{text}`: {e}"), "--as-of YYYY-MM-DD"))
        })
        .transpose()?;
    let interval = one(args, "--interval", DRAW_EXAMPLE)?;
    let tolerable = one(args, "--tolerable", DRAW_EXAMPLE)?;
    let expected = one(args, "--expected", DRAW_EXAMPLE)?;
    match (method, interval, tolerable, expected) {
        (DrawMethod::Mus, Some(_), None, None)
        | (DrawMethod::Mus, None, Some(_), Some(_))
        | (DrawMethod::Sequential, None, Some(_), None) => {}
        (DrawMethod::Mus, ..) => {
            return Err(usage(
                "an MUS draw states --interval, or plans it from --tolerable and --expected",
                DRAW_EXAMPLE,
            ));
        }
        (DrawMethod::Sequential, ..) => {
            return Err(usage(
                "a sequential draw states only its --tolerable misstatement: it has no interval",
                DRAW_EXAMPLE,
            ));
        }
    }
    let count = match method {
        DrawMethod::Sequential => count_flag(args, DRAW_EXAMPLE)?,
        DrawMethod::Mus if args.flag("--count").is_some() => {
            return Err(usage(
                "--count is how many items a sequential draw shows; an MUS draw selects by its interval",
                DRAW_EXAMPLE,
            ));
        }
        DrawMethod::Mus => 0,
    };
    let key = one(args, "--key", DRAW_EXAMPLE)?.map(str::to_string);
    // Authority precedes observation (doctrine 8): recording needs current
    // produce authority, and the population is read under read authority,
    // judged by the scope's caveats as `fa open-items` is.
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["produce", "read"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_writer(book, &capability, "recording an audit sample")?;
        let scope = book.read_scope(who, &capability)??;
        match as_of {
            Some(day) => {
                scope.admit_as_of(day, None)??;
            }
            None => {
                scope.admit_report(
                    &fa::ReportSelection::OpenItems {
                        account: Some(account_vid(book.context().book_id, &code)),
                    },
                    None,
                )??;
            }
        }
        Ok(())
    })?;
    let account = account_vid(book.context().book_id, &code);
    let (known_at, read) = read_population(&book, who, &capability, account, as_of, None)?;
    let Population {
        code,
        population,
        excluded,
        units,
    } = read;
    let unit_code = registered_unit_code(population.unit, &units)?;
    let parse = |flag: &str, text: &str| -> Result<Amount, Fail> {
        Amount::parse(text, &units)
            .map_err(|e| format!("{flag}: {e}"))
            .and_then(|amount| {
                if amount.unit == population.unit {
                    Ok(amount)
                } else {
                    Err(format!(
                        "{flag} is not in the population's unit {unit_code}"
                    ))
                }
            })
            .map_err(|message| {
                usage(
                    message,
                    format!("{flag} \"5000.00 {unit_code}\", in the population's unit"),
                )
            })
    };
    let (limit, planned) = match (method, interval, tolerable, expected) {
        (DrawMethod::Mus, Some(text), _, _) => (parse("--interval", text)?, None),
        (DrawMethod::Mus, None, Some(t), Some(e)) => {
            let (t, e) = (parse("--tolerable", t)?, parse("--expected", e)?);
            // Planning divides the interval by the stated largest error, or a
            // clean sample could never pass.
            let interval = sample::mus_interval_with_max_tainting(t, e, confidence_bps, max_tainting)
                .map_err(|error| match error {
                    LanternError::Parameter { message, .. } => usage(
                        format!("engagement draw: {message}"),
                        "state a tolerable misstatement above the expected misstatement times its expansion factor (1.5 at 90%, 1.6 at 95%, 1.9 at 99%)",
                    ),
                    other => sample_error(other),
                })?;
            (interval, Some((t.mantissa, e.mantissa)))
        }
        (_, _, Some(t), _) => (parse("--tolerable", t)?, None),
        _ => return Err(Fail::Internal("draw parameters".into())),
    };
    if method == DrawMethod::Sequential {
        let ceiling = population
            .total_book_value
            .mantissa
            .checked_mul(i128::from(max_tainting))
            .ok_or_else(|| Fail::Internal("sequential ceiling overflows".into()))?;
        if limit.mantissa >= ceiling {
            return Err(usage(
                format!(
                    "the tolerable misstatement {} is not below {} times the population, {}: nothing could be rejected",
                    render_amount(limit, &units)?,
                    max_tainting,
                    render_amount(Amount::new(population.unit, ceiling), &units)?
                ),
                "state a tolerable misstatement below the population's book value",
            ));
        }
    }
    let date = control_date(args, &book, &capability)?;
    // Authority precedes input consumption: the secret is read only now.
    let secret = read_secret(&ctx.files, &secret_path)?;
    let commitment = sample::compute_seed_commitment(seed, &secret);
    let draw = SampleDraw {
        engagement: engagement.clone(),
        account,
        as_of,
        population_seq: known_at,
        population_digest: population.population_digest,
        method,
        seed_commitment: commitment,
        confidence_bps,
        max_tainting,
        limit,
        planned,
    };
    // The same draw again (the same population, seed commitment and
    // parameters, read at a later sequence) is the draw already recorded:
    // its items are shown again and nothing is journaled. Recording it anew
    // would show other items, since the seed used depends on the record.
    let existing = book
        .engagement(&capability, &engagement)??
        .and_then(|view| {
            view.draws.into_iter().find(|v| {
                SampleDraw {
                    population_seq: v.draw.population_seq,
                    ..draw.clone()
                } == v.draw
            })
        });
    let (view, chain, already_recorded) = match existing {
        Some(view) => {
            let chain = book.chain_commitment_at(&capability, view.recorded_at)??;
            (view, chain, true)
        }
        None => {
            let key = key.unwrap_or_else(|| {
                hex(&fa_model::domain_digest(
                    b"fa:sample-draw-key:v1",
                    &[
                        &population.population_digest,
                        &commitment,
                        &[method.tag()],
                        &confidence_bps.to_le_bytes(),
                        &max_tainting.to_le_bytes(),
                        &limit.mantissa.to_le_bytes(),
                        &known_at.0.to_le_bytes(),
                    ],
                ))
            });
            let holder = capability.holder();
            let (recorded, chain) =
                book.record_draw(capability.clone(), draw, date, key.as_bytes())??;
            let view = DrawView {
                draw: recorded.draw,
                number: recorded.number,
                record: recorded.control_entry,
                recorded_at: recorded.recorded_at,
                recorded_by: holder,
                recorded_on: date,
                added_after_completion: recorded.added_after_completion,
            };
            (view, chain, recorded.already_recorded)
        }
    };
    let effective = sample::derive_effective_seed(seed, &secret, &chain);
    let (selected, sequence, sample_digest, shown) = match method {
        DrawMethod::Mus => {
            let plan = sample::sample_mus(&population, effective, limit).map_err(sample_error)?;
            let rows = mus_rows(&plan, population.unit, &units)?;
            let shown = rows.len();
            (
                Json::Arr(rows),
                Json::Null,
                s(hex(&plan.certificate.certificate_oid.0)),
                shown,
            )
        }
        DrawMethod::Sequential => {
            let draws = sample::sample_sequential_draws(&population, effective, count)
                .map_err(sample_error)?;
            let rows = sequential_rows(&draws, population.unit, &units)?;
            let shown = rows.len();
            (Json::Null, Json::Arr(rows), Json::Null, shown)
        }
    };
    let evaluate = format!(
        "fa sample evaluate --engagement {engagement} --draw {} --seed {seed} --secret {secret_path} --audited <audited.json>",
        view.number
    );
    let human = format!(
        "engagement {engagement}: draw {} recorded at sequence {} ({} sample of {code}, {} items, {}){}; {shown} items shown\n{evaluate}",
        view.number,
        view.recorded_at.0,
        method.name(),
        population.items.len(),
        render_amount(population.total_book_value, &units)?,
        if already_recorded {
            ", already recorded"
        } else {
            ""
        },
    );
    ctx.out
        .at_write(&book, view.recorded_at, already_recorded)?;
    ctx.out.event(
        "engagement_sample_drawn",
        vec![
            ("engagement", s(&engagement)),
            ("draw", draw_json(&view, &units)?),
            ("account", s(&code)),
            ("unit", s(&unit_code)),
            (
                "population_count",
                Json::Int(population.items.len() as i128),
            ),
            (
                "population_total",
                s(render_amount(population.total_book_value, &units)?),
            ),
            ("excluded_count", Json::Int(excluded as i128)),
            ("seed", Json::Int(i128::from(seed))),
            ("chain_commitment", s(hex(&chain))),
            ("effective_seed", Json::Int(i128::from(effective))),
            ("selected", selected),
            ("sequence", sequence),
            ("sample_digest", sample_digest),
            ("control_entry", s(format!("{:032x}", view.record.0))),
            ("already_recorded", Json::Bool(already_recorded)),
            ("evaluate_command", s(evaluate)),
        ],
        &human,
    );
    Ok(())
}

/// One draw of the account (shape `account_draw`).
fn account_draw_json(view: &DrawView) -> Json {
    let d = &view.draw;
    obj(vec![
        ("engagement", s(&d.engagement)),
        ("number", Json::Int(i128::from(view.number))),
        ("method", s(d.method.name())),
        ("as_of", d.as_of.map_or(Json::Null, |day| s(day.render()))),
        ("population_seq", Json::Int(i128::from(d.population_seq.0))),
        ("population_digest", s(hex(&d.population_digest))),
        ("recorded_at", Json::Int(i128::from(view.recorded_at.0))),
        (
            "confidence_percent",
            Json::Int(i128::from(d.confidence_bps / 100)),
        ),
    ])
}

/// The chance that at least one of `draws` passed wrongly is at most the
/// sum of their risks, and at most 100%, in basis points.
fn risk_bps<'a>(draws: impl Iterator<Item = &'a DrawView>) -> u32 {
    draws
        .map(|v| 10_000u32.saturating_sub(v.draw.confidence_bps))
        .fold(0u32, u32::saturating_add)
        .min(10_000)
}

/// Parse the audited values of a sequential draw against its draws.
fn sequential_observations(
    text: &str,
    draws: &[sample::SequentialDrawItem],
    units: &fa_money::UnitRegistry,
    unit: UnitId,
    unit_code: &str,
) -> Result<Vec<SequentialObservation>, Fail> {
    let doc = crate::json::parse(text).map_err(|e| {
        usage(
            format!("invalid --audited JSON: {e}"),
            SEQUENTIAL_AUDITED_SHAPE,
        )
    })?;
    let rows = match &doc {
        Json::Obj(fields) if matches!(fields.as_slice(), [(key, _)] if key == "items") => {
            doc.get("items").and_then(Json::as_arr).ok_or_else(|| {
                usage(
                    "--audited `items` is not an array",
                    SEQUENTIAL_AUDITED_SHAPE,
                )
            })?
        }
        _ => {
            return Err(usage(
                "--audited is not an object with only `items`",
                SEQUENTIAL_AUDITED_SHAPE,
            ));
        }
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Json::Obj(fields) = row else {
            return Err(usage(
                "an --audited row is not an object",
                SEQUENTIAL_AUDITED_SHAPE,
            ));
        };
        let number = row
            .get("draw")
            .and_then(|v| match v {
                Json::Int(n) => usize::try_from(*n).ok(),
                _ => None,
            })
            .filter(|n| *n >= 1)
            .ok_or_else(|| {
                usage(
                    "each --audited row of a sequential draw names its `draw`, a number from 1",
                    SEQUENTIAL_AUDITED_SHAPE,
                )
            })?;
        let id = row.get("item_id").and_then(Json::as_str).ok_or_else(|| {
            usage(
                "each --audited row names its item_id",
                SEQUENTIAL_AUDITED_SHAPE,
            )
        })?;
        let Some(drawn) = draws.get(number - 1) else {
            return Err(usage(
                format!("draw {number} is beyond the draws evaluated"),
                SEQUENTIAL_AUDITED_SHAPE,
            ));
        };
        if drawn.item_id != id {
            return Err(Fail::Verification {
                message: format!(
                    "draw {number} of this sample is item {}, not {id}: the audited values answer another sample (an MUS sample's items are spaced at its interval and cannot be used)",
                    drawn.item_id
                ),
                detail: obj(vec![
                    ("draw", Json::Int(number as i128)),
                    ("expected_item", s(&drawn.item_id)),
                    ("given_item", s(id)),
                ]),
                cite: None,
                fix: Some("audit the items this draw shows, in draw order".into()),
            });
        }
        let observation = match (
            fields.len(),
            row.get("audited").and_then(Json::as_str),
            row.get("unauditable").and_then(Json::as_str),
        ) {
            (3, Some(text), None) => {
                let audited_value = Amount::parse(text, units)
                    .map_err(|e| format!("audited value of draw {number}: {e}"))
                    .and_then(|value| {
                        if value.unit == unit {
                            Ok(value)
                        } else {
                            Err(format!(
                                "audited value of draw {number} is not in the sample's unit {unit_code}"
                            ))
                        }
                    })
                    .map_err(|message| usage(message, SEQUENTIAL_AUDITED_SHAPE))?;
                SequentialObservation::Audited {
                    draw_number: number,
                    item_id: id.to_string(),
                    book_value: drawn.book_value,
                    audited_value,
                }
            }
            (3, None, Some(reason)) => SequentialObservation::Unauditable {
                draw_number: number,
                item_id: id.to_string(),
                book_value: drawn.book_value,
                reason: reason.to_string(),
            },
            _ => {
                return Err(usage(
                    "each --audited row has draw, item_id and exactly one of audited or unauditable",
                    SEQUENTIAL_AUDITED_SHAPE,
                ));
            }
        };
        out.push(observation);
    }
    Ok(out)
}

/// The capitals of a sequential evaluation, in units of 10^-18.
fn capitals_json(capitals: &[u128]) -> Json {
    Json::Arr(capitals.iter().map(|c| s(c.to_string())).collect())
}

/// `fa sample evaluate --engagement <id> --draw <n>`: evaluate one recorded
/// draw and count every draw of its account.
pub(crate) fn evaluate_draw(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    for flag in [
        "--account",
        "--population",
        "--interval",
        "--tolerable",
        "--expected",
        "--as-of",
        "--as-known-at",
        "--known-at",
        "--size",
        "--band",
        "--period",
        "--expect-chain",
        "--expect-population",
    ] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!("{flag}: the draw record states what a recorded draw samples"),
                RECORDED_EXAMPLE,
            ));
        }
    }
    let engagement = required(args, "--engagement", RECORDED_EXAMPLE)?.to_string();
    let number = required(args, "--draw", RECORDED_EXAMPLE)?
        .parse::<u32>()
        .ok()
        .filter(|n| *n >= 1)
        .ok_or_else(|| {
            usage(
                "--draw is a draw's number in its engagement, from 1",
                RECORDED_EXAMPLE,
            )
        })?;
    let seed = seed_flag(args, RECORDED_EXAMPLE)?;
    let secret_path = required(args, "--secret", RECORDED_EXAMPLE)?.to_string();
    let audited = required(args, "--audited", RECORDED_EXAMPLE)?.to_string();
    let stated_confidence = one(args, "--confidence", RECORDED_EXAMPLE)?
        .map(|text| confidence(text, RECORDED_EXAMPLE))
        .transpose()?;
    let count = count_flag(args, RECORDED_EXAMPLE)?;
    let who = ctx.principal(args);
    // Counting reads every engagement of the book, so the read is admitted
    // for the whole book, as `fa engagement show` is.
    let capability = ctx.capability(args, &["read"])?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| crate::rea::admit_read(book, who, &capability))?;
    let view = book
        .engagement(&capability, &engagement)??
        .ok_or_else(|| unknown(&engagement))?;
    // ubs:ignore[rust.security.constant-time-compare] — draw numbers; nothing secret is compared.
    let Some(drawn) = view.draws.iter().find(|d| d.number == number).cloned() else {
        return Err(usage(
            format!(
                "engagement `{engagement}` has {} draws; there is no draw {number}",
                view.draws.len()
            ),
            format!("fa engagement show {engagement} --json lists its draws"),
        ));
    };
    let d = drawn.draw.clone();
    if let Some(stated) = stated_confidence
        && stated != d.confidence_bps
    {
        return Err(usage(
            format!(
                "draw {number} was recorded at {}% confidence; it is evaluated at that confidence, never another (going from 95% to 90% afterwards cuts a clean limit by 23%)",
                d.confidence_bps / 100
            ),
            "leave out --confidence, or record a new draw",
        ));
    }
    let (known_at, read) = read_population(
        &book,
        who,
        &capability,
        d.account,
        d.as_of,
        Some(d.population_seq),
    )?;
    let Population {
        code,
        population,
        units,
        ..
    } = read;
    if population.population_digest != d.population_digest {
        return Err(Fail::Verification {
            message: format!(
                "the population of {code} at sequence {} does not have the digest draw {number} recorded",
                d.population_seq.0
            ),
            detail: obj(vec![
                ("recorded", s(hex(&d.population_digest))),
                ("read", s(hex(&population.population_digest))),
            ]),
            cite: None,
            fix: Some("the book no longer reproduces the population this draw was taken from; do not evaluate it".into()),
        });
    }
    // The evaluation speaks of the population as drawn. The same population
    // read at the head shows whether entries recorded since (a late invoice
    // dated before the as-of day, a settlement) have changed it, so the
    // result is not carried over to a population it was not drawn from.
    let (head_known_at, at_head) =
        read_population(&book, who, &capability, d.account, d.as_of, None)?;
    let changed_since_draw = at_head.population.population_digest != population.population_digest;
    // Authority precedes input consumption: the secret and the audited
    // values are read only once the reads have been admitted.
    let secret = read_secret(&ctx.files, &secret_path)?;
    sample::verify_seed_commitment(&d.seed_commitment, seed, &secret).map_err(|_| {
        Fail::Verification {
            message: format!("the seed and the secret do not open draw {number}'s commitment"),
            detail: obj(vec![("seed_commitment", s(hex(&d.seed_commitment)))]),
            cite: None,
            fix: Some("give the seed and the secret file the draw was recorded with".into()),
        }
    })?;
    let chain = book.chain_commitment_at(&capability, drawn.recorded_at)??;
    let effective = sample::derive_effective_seed(seed, &secret, &chain);
    let audited_text = ctx.files.read_text(&audited)?;
    let unit_code = registered_unit_code(population.unit, &units)?;
    let render = |amount: Amount| render_amount(amount, &units);

    // Every draw of the account, in every engagement, at the head: counting
    // at the sample's sequence would never see a later draw.
    let head = book.head(&capability)??;
    let all = book.engagements(&capability)??;
    // The fiscal years a draw counts in: its as-of day's, else those of its
    // engagement's periods. Never its record's date, which the drawer states
    // (`--date`, and the book's opening date without it).
    let calendar = &book.context().calendar;
    let period_years: std::collections::BTreeMap<String, i32> = book
        .periods(&capability)??
        .iter()
        .filter_map(|p| {
            calendar
                .fiscal_year_of(p.start)
                .ok()
                .map(|year| (p.code.clone(), year))
        })
        .collect();
    let years_of = |view: &DrawView, scope: &[String]| -> std::collections::BTreeSet<i32> {
        match view.draw.as_of {
            Some(day) => calendar.fiscal_year_of(day).ok().into_iter().collect(),
            None => scope
                .iter()
                .filter_map(|code| period_years.get(code).copied())
                .collect(),
        }
    };
    let mut of_account: Vec<(DrawView, std::collections::BTreeSet<i32>)> = all
        .iter()
        .flat_map(|e| e.draws.iter().map(move |v| (v, &e.profile.scope_periods)))
        .filter(|(v, _)| v.draw.account == d.account)
        .map(|(v, scope)| (v.clone(), years_of(v, scope)))
        .collect();
    of_account.sort_by_key(|(v, _)| (v.recorded_at, v.record.0));
    let years = of_account
        .iter()
        .find(|(v, _)| v.record == drawn.record)
        .map(|(_, years)| years.clone())
        .unwrap_or_default();
    // A draw that names no year counts in every year; for a draw of more
    // than one year the worst year is the bound. None when the draw itself
    // names no year.
    let year_risk = years
        .iter()
        .map(|year| {
            risk_bps(
                of_account
                    .iter()
                    .filter(|(_, counted)| counted.is_empty() || counted.contains(year))
                    .map(|(v, _)| v),
            )
        })
        .max();
    let all_risk = risk_bps(of_account.iter().map(|(v, _)| v));
    let draws_json: Vec<Json> = of_account
        .iter()
        .map(|(v, _)| account_draw_json(v))
        .collect();
    let assumptions = Json::Arr(vec![
        s("the population was fixed before the draw"),
        s("each item was audited correctly"),
        s(format!(
            "no item is wrong by more than {} times its book value",
            d.max_tainting
        )),
    ]);

    let (limit, stringer_json, sequential_json, summary) = match d.method {
        DrawMethod::Mus => {
            let plan = sample::sample_mus(&population, effective, d.limit).map_err(sample_error)?;
            let evaluated = Evaluated {
                code: &code,
                unit_code: &unit_code,
                as_of: d.as_of,
                known_at,
                seed: effective,
                population: &population,
                planning: None,
            };
            let items = audited_items(&units, &evaluated, &plan, &audited_text)?;
            let result: StringerEvaluation =
                stringer(&plan, d.confidence_bps, d.max_tainting, &items)?;
            let (misstatements, understatements) =
                misstatement_rows(&items, &result, &plan, population.unit, &units)?;
            let summary = format!(
                "Stringer limit {} at {}% over {} items",
                render(result.upper_misstatement_limit)?,
                d.confidence_bps / 100,
                items.len()
            );
            (
                result.upper_misstatement_limit,
                obj(vec![
                    ("sample_digest", s(hex(&plan.certificate.certificate_oid.0))),
                    ("interval", s(render(plan.interval)?)),
                    ("sample_size", Json::Int(items.len() as i128)),
                    (
                        "misstatement_count",
                        Json::Int(result.misstatement_count as i128),
                    ),
                    (
                        "understatement_count",
                        Json::Int(understatements.len() as i128),
                    ),
                    (
                        "top_stratum_misstatement",
                        s(render(result.top_stratum_misstatement)?),
                    ),
                    ("basic_precision", s(render(result.basic_precision)?)),
                    ("most_likely_error", s(render(result.most_likely_error)?)),
                    (
                        "incremental_allowance",
                        s(render(result.incremental_allowance)?),
                    ),
                    (
                        "upper_misstatement_limit_exact",
                        s(result.upper_misstatement_limit_exact.to_string()),
                    ),
                    ("misstatements", Json::Arr(misstatements)),
                    ("understatements", Json::Arr(understatements)),
                ]),
                Json::Null,
                summary,
            )
        }
        DrawMethod::Sequential => {
            // Enough draws to check every audited one and show the next ones.
            let probe = crate::json::parse(&audited_text).ok();
            let audited_draws = probe
                .as_ref()
                .and_then(|doc| doc.get("items"))
                .and_then(Json::as_arr)
                .map_or(0, <[Json]>::len);
            let wanted = audited_draws
                .checked_add(count)
                .filter(|n| *n <= MAX_SEQUENTIAL_COUNT.saturating_mul(2))
                .ok_or_else(|| {
                    usage(
                        "too many sequential draws in one evaluation",
                        RECORDED_EXAMPLE,
                    )
                })?;
            let draws = sample::sample_sequential_draws(&population, effective, wanted)
                .map_err(sample_error)?;
            let observations = sequential_observations(
                &audited_text,
                &draws,
                &units,
                population.unit,
                &unit_code,
            )?;
            // No sampling policy is activated in this build, so the decision
            // card takes its pinned bets and weights and says why.
            let enforced = fa_model::domain_digest(
                b"fa:sampling-policy:v1",
                &[book.context().book_id.0.as_slice()],
            );
            let result = sample::evaluate_sequential_sample(
                &population,
                effective,
                d.confidence_bps,
                d.limit,
                d.max_tainting,
                &observations,
                None,
                enforced,
            )
            .map_err(|error| match error {
                LanternError::Parameter { message, .. } => usage(
                    format!("sample evaluate, draw {number}: {message}"),
                    format!("give audited values for draws 1 to k with no gap, at least one; an item that cannot be audited is listed as unauditable and counts as wrong by the stated maximum: {SEQUENTIAL_AUDITED_SHAPE}"),
                ),
                other => sample_error(other),
            })?;
            let card = result
                .decision_card
                .canonical_bytes()
                .map_err(|e| Fail::Internal(format!("sampling decision card: {e}")))?;
            let card_digest = result
                .decision_card
                .digest()
                .map_err(|e| Fail::Internal(format!("sampling decision card: {e}")))?;
            let steps = result
                .step_logs
                .iter()
                .map(|step| {
                    Ok(obj(vec![
                        ("draw", Json::Int(step.draw_number as i128)),
                        ("item_id", s(&step.item_id)),
                        (
                            "tainting",
                            s(format!(
                                "{}/{}",
                                step.scaled_tainting_num, step.scaled_tainting_den
                            )),
                        ),
                        ("unauditable", Json::Bool(step.unauditable)),
                        ("capitals_e18", capitals_json(&step.capitals)),
                        ("average_capital_e18", s(step.average_capital.to_string())),
                        ("upper_limit", s(render(step.current_upper_limit)?)),
                        ("rejected", Json::Bool(step.rejected)),
                    ]))
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            let understatements = result
                .understatements
                .iter()
                .map(|(id, amount)| {
                    Ok(obj(vec![
                        ("item_id", s(id)),
                        ("understatement", s(render(*amount)?)),
                    ]))
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            let next = sequential_rows(
                draws.get(observations.len()..).unwrap_or_default(),
                population.unit,
                &units,
            )?;
            let summary = match result.rejected_at_draw {
                Some(at) => format!(
                    "rejected at draw {at}: the overstatement is below {} at {}% confidence; the auditor may stop",
                    render(d.limit)?,
                    d.confidence_bps / 100
                ),
                None => format!(
                    "not rejected after {} draws: go on, or stop without the assurance",
                    result.draws_evaluated
                ),
            };
            (
                result.lowest_upper_limit_so_far,
                Json::Null,
                obj(vec![
                    ("tolerable", s(render(d.limit)?)),
                    (
                        "rejection_threshold_e18",
                        s(result.rejection_threshold.to_string()),
                    ),
                    ("draws_evaluated", Json::Int(result.draws_evaluated as i128)),
                    ("capitals_e18", capitals_json(&result.capitals)),
                    ("average_capital_e18", s(result.average_capital.to_string())),
                    (
                        "rejected_at_draw",
                        result
                            .rejected_at_draw
                            .map_or(Json::Null, |at| Json::Int(at as i128)),
                    ),
                    ("upper_limit", s(render(result.upper_misstatement_limit)?)),
                    (
                        "lowest_upper_limit",
                        s(render(result.lowest_upper_limit_so_far)?),
                    ),
                    (
                        "exact_misstatement",
                        result
                            .exact_misstatement_if_complete
                            .map(render)
                            .transpose()?
                            .map_or(Json::Null, s),
                    ),
                    (
                        "has_unauditable_items",
                        Json::Bool(result.has_unauditable_items),
                    ),
                    ("understatements", Json::Arr(understatements)),
                    ("steps", Json::Arr(steps)),
                    ("next_items", Json::Arr(next)),
                    ("decision_card", s(hex(&card))),
                    ("decision_card_digest", s(hex(&card_digest))),
                    ("decision_reason", s(result.decision_card.reason.code())),
                ]),
                summary,
            )
        }
    };
    let year_text = year_risk.map_or_else(
        || "an unknown share in its fiscal year (the draw names no as-of day and its engagement no period)".to_string(),
        |bps| format!("at most {} in its fiscal year", percent(bps)),
    );
    let head_text = if changed_since_draw {
        format!(
            "; the population at sequence {} is not the one drawn ({} items, {}): this evaluation speaks only of the population as drawn",
            head_known_at.0,
            at_head.population.items.len(),
            render_amount(at_head.population.total_book_value, &at_head.units)?,
        )
    } else {
        String::new()
    };
    let human = format!(
        "engagement {engagement}, draw {number} of {code} ({} method): {summary}; {} draws of {code} recorded as of sequence {}, their risks add up to {year_text} and at most {} in all{head_text}",
        d.method.name(),
        of_account.len(),
        head.0,
        percent(all_risk),
    );
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "recorded_sample_evaluated",
        vec![
            ("engagement", s(&engagement)),
            ("draw", draw_json(&drawn, &units)?),
            ("account", s(&code)),
            ("unit", s(&unit_code)),
            ("seed", Json::Int(i128::from(seed))),
            ("chain_commitment", s(hex(&chain))),
            ("effective_seed", Json::Int(i128::from(effective))),
            (
                "population_count",
                Json::Int(population.items.len() as i128),
            ),
            ("population_total", s(render(population.total_book_value)?)),
            (
                "population_at_head",
                obj(vec![
                    ("known_at", Json::Int(i128::from(head_known_at.0))),
                    ("count", Json::Int(at_head.population.items.len() as i128)),
                    (
                        "total",
                        s(render_amount(
                            at_head.population.total_book_value,
                            &at_head.units,
                        )?),
                    ),
                    ("digest", s(hex(&at_head.population.population_digest))),
                    ("changed_since_draw", Json::Bool(changed_since_draw)),
                ]),
            ),
            ("upper_misstatement_limit", s(render(limit)?)),
            ("stringer", stringer_json),
            ("sequential", sequential_json),
            ("counted_at", Json::Int(i128::from(head.0))),
            ("draws_of_account", Json::Arr(draws_json)),
            (
                "risk_bound_year",
                year_risk.map_or(Json::Null, |bps| s(percent(bps))),
            ),
            ("risk_bound_all", s(percent(all_risk))),
            ("assumptions", assumptions),
        ],
        &human,
    );
    Ok(())
}
