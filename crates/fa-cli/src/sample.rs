//! `fa sample uniform|mus` (plan §11.7; beads fa-kaf7, fa-vpk): a
//! reproducible audit sample over one account's open items at one recorded
//! coordinate. Nothing is written to the book.
//!
//! The population is the account's open items on its normal-balance side
//! with a positive open amount, in one unit. Each item is
//! `<entry vid hex>:<ordinal, five digits>` with its open amount as book
//! value; fa-lantern orders the items canonically and digests them. Open
//! items on the other side (credits in a debit-normal account, and the
//! reverse) cannot carry a positive book value, so they are listed as
//! excluded, to be tested separately, never silently dropped.
//!
//! Selection is fa-lantern's: a pure function of the population digest, the
//! declared seed and the parameters, over PCG64DXSM (NumPy's
//! `np.random.PCG64DXSM(seed)`, reproducible with the snippet documented on
//! `fa_lantern::sample::Pcg64Dxsm`). The seed is a declared input; nothing
//! draws entropy. The `sample_digest` binds the method, population digest,
//! seed, parameters and selected item ids; it is recomputed, not retained.
//!
//! `fa sample stratified` (bead fa-k1ts) stratifies the same population by
//! book-value bands the auditor declares (`--band`, ascending upper bounds):
//! the basis is a stated input, never inferred. Allocation is Neyman under
//! an active sampling policy epoch; this build activates none, so the
//! decision card takes its pinned fallback, proportional allocation, and
//! says so. The certificate binds the bands, the allocation used and every
//! stratum's counts.

use std::collections::{BTreeMap, BTreeSet};

use fa_lantern::LanternError;
use fa_lantern::sample::{self, MusSelectionBasis, PopulationItem, SamplePopulation};
use fa_model::account_vid;
use fa_money::{Amount, Side, UnitId};
use fa_registers::open_items::OpenItem;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::cli::{
    Ctx, Fail, Out, hex, known_at_read_flag, registered_unit_code, render_amount, usage,
};
use crate::json::{Json, obj, s};

const EXAMPLE: &str = "fa sample uniform --account <code> --seed <u64> --size <n> [--as-of YYYY-MM-DD] [--as-known-at HEAD|<seq>|<RFC3339>] --json, or fa sample mus --account <code> --seed <u64> (--interval \"<amount> <UNIT>\" | --tolerable \"<amount> <UNIT>\" --expected \"<amount> <UNIT>\" --confidence 90|95|99) [...]";

const EVALUATE_EXAMPLE: &str = "fa sample evaluate --account <code> --seed <u64> (--interval \"<amount> <UNIT>\" | --tolerable \"<amount> <UNIT>\" --expected \"<amount> <UNIT>\") --as-known-at <seq> [--as-of YYYY-MM-DD] --audited <audited.json|-> --confidence 90|95|99 --json";

const STRATIFIED_EXAMPLE: &str = "fa sample stratified --account <code> --seed <u64> --size <n> --band \"1000.00 USD\" --band \"10000.00 USD\" [--as-of YYYY-MM-DD] [--as-known-at HEAD|<seq>|<RFC3339>] --json (ascending upper bounds in the population's unit; the last stratum holds every item above the last band)";

/// At most this many declared bands, so stratum names `b01`..`b99` sort in
/// band order.
const MAX_BANDS: usize = 98;

mod recorded;
pub(crate) use recorded::{draw, draws_json};

/// The code of the one account holding `role` at `known_at` (the head when
/// `None`): none or several is a usage error naming the fix.
fn role_account(
    book: &fa::Book,
    capability: &fa::Capability,
    known_at: Option<fgdb_types::CommitSeq>,
    role: &str,
) -> Result<String, Fail> {
    let (at, roles) = book.account_roles(known_at, capability)??;
    let holders: Vec<fgdb_types::VId> = roles.accounts_with(role).into_iter().collect();
    let mut codes: Vec<String> = book
        .accounts_at(at, capability)??
        .into_iter()
        .filter(|a| holders.contains(&a.vid))
        .map(|a| a.code)
        .collect();
    codes.sort();
    match codes.as_slice() {
        [only] => Ok(only.clone()),
        [] => Err(usage(
            format!("no account holds the {role} role at sequence {}", at.0),
            format!(
                "fa chart role <account> {role} assigns it (fa chart roles lists the roles), or sample an account with --account <code>"
            ),
        )),
        many => Err(usage(
            format!(
                "{} accounts hold the {role} role ({})",
                many.len(),
                many.join(", ")
            ),
            "sample one of them with --account <code>",
        )),
    }
}

pub(crate) fn sample_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let method = match args.positional.get(1).map(String::as_str) {
        Some(method @ ("uniform" | "mus" | "stratified" | "evaluate"))
            if args.positional.len() == 2 =>
        {
            method
        }
        Some(other) if args.positional.len() == 2 => {
            return Err(usage(format!("unknown sampling method `{other}`"), EXAMPLE));
        }
        _ => {
            return Err(usage(
                "sample needs exactly one of uniform, mus, stratified or evaluate",
                EXAMPLE,
            ));
        }
    };
    // A recorded draw is evaluated from its record (bead fa-r8zg.54).
    if method == "evaluate" && args.flag("--draw").is_some() {
        return recorded::evaluate_draw(ctx, args);
    }
    if args.flag("--draw").is_some() || args.flag("--secret").is_some() {
        return Err(usage(
            "--draw and --secret evaluate a recorded draw: fa sample evaluate --engagement <id> --draw <n> --seed <u64> --secret <file> --audited <file>",
            EVALUATE_EXAMPLE,
        ));
    }
    if method != "stratified" && args.flag("--band").is_some() {
        return Err(usage(
            "--band declares a stratified sample's strata",
            STRATIFIED_EXAMPLE,
        ));
    }
    for flag in [
        "--account",
        "--population",
        "--seed",
        "--size",
        "--interval",
        "--tolerable",
        "--expected",
        "--as-of",
        "--as-known-at",
        "--known-at",
        "--audited",
        "--confidence",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("sample takes only one {flag}"), EXAMPLE));
        }
    }
    // Plan §15.6: `--population ar-open|ap-open` is the open items of the one
    // account holding the receivable or payable role (fa-kxc4 roles),
    // resolved at the sample's own sequence after admission.
    let population_role = match (args.flag("--account"), args.flag("--population")) {
        (Some(_), Some(_)) => {
            return Err(usage(
                "--account and --population both name the sampled account; give one",
                EXAMPLE,
            ));
        }
        (None, Some("ar-open")) => Some("receivable"),
        (None, Some("ap-open")) => Some("payable"),
        (None, Some(other)) => {
            return Err(usage(
                format!("--population `{other}` is not ar-open or ap-open"),
                "--population ar-open (the receivable role's open items), --population ap-open (the payable role's), or --account <code>",
            ));
        }
        (_, None) => None,
    };
    if population_role.is_none() {
        args.require("--account", "<account code>, for example 1200")?;
    }
    let seed = args
        .require("--seed", "<u64>, the declared seed")?
        .parse::<u64>()
        .map_err(|_| {
            usage(
                "--seed must be an unsigned 64-bit integer; the seed is declared, never drawn",
                "--seed 20260115",
            )
        })?;
    if method != "evaluate" && args.flag("--audited").is_some() {
        return Err(usage(
            "--audited belongs to `fa sample evaluate`, which evaluates a drawn MUS sample",
            EVALUATE_EXAMPLE,
        ));
    }
    let confidence_bps = args
        .flag("--confidence")
        .map(|text| match text {
            "90" => Ok(9_000),
            "95" => Ok(9_500),
            "99" => Ok(9_900),
            other => Err(usage(
                format!("--confidence `{other}` is not 90, 95 or 99 (percent)"),
                "--confidence 95",
            )),
        })
        .transpose()?;
    let (size, interval) = match method {
        "uniform" | "stratified" => {
            if let Some(flag) = ["--interval", "--tolerable", "--expected", "--confidence"]
                .into_iter()
                .find(|flag| args.flag(flag).is_some())
            {
                return Err(usage(
                    format!(
                        "{flag} plans or evaluates an MUS sample; a {method} sample takes --size"
                    ),
                    EXAMPLE,
                ));
            }
            if method == "stratified" && args.flag("--band").is_none() {
                return Err(usage(
                    "a stratified sample declares its strata: --band \"<amount> <UNIT>\", one or more ascending upper bounds",
                    STRATIFIED_EXAMPLE,
                ));
            }
            let size = args
                .require("--size", "<n>, the number of items to select")?
                .parse::<usize>()
                .ok()
                .filter(|size| *size > 0)
                .ok_or_else(|| usage("--size must be a positive integer", "--size 25"))?;
            (Some(size), None)
        }
        _ => {
            if args.flag("--size").is_some() {
                return Err(usage(
                    "--size is a uniform sample's size; an MUS sample takes --interval, or --tolerable and --expected",
                    EXAMPLE,
                ));
            }
            (None, Some(interval_spec(args, method, confidence_bps)?))
        }
    };
    // Evaluation re-draws the MUS sample it evaluates, so it is bound to the
    // sample's recorded sequence, never to a moving HEAD.
    let evaluation = if method == "evaluate" {
        let recorded = args.flag("--as-known-at");
        if !recorded.is_some_and(|seq| !seq.is_empty() && seq.bytes().all(|b| b.is_ascii_digit())) {
            return Err(usage(
                "evaluation re-draws the sample at its recorded sequence: pass --as-known-at <seq>",
                "the sample's replay_command names it; fa sample evaluate takes the same --account, --seed, interval (--interval, or --tolerable, --expected and --confidence), --as-of and --as-known-at",
            ));
        }
        let confidence_bps = confidence_bps.ok_or_else(|| {
            usage(
                "--confidence is required",
                "--confidence 90, 95 or 99 (percent)",
            )
        })?;
        Some((
            confidence_bps,
            args.require("--audited", "<audited.json|->")?,
        ))
    } else {
        None
    };
    let fiscal = crate::cli::FiscalSelection::parse(args, "--as-known-at")?;
    if fiscal.is_some() && (population_role != Some("receivable") || method == "evaluate") {
        return Err(usage(
            "fiscal draws require the registered open receivables population",
            "fa sample mus --population ar-open --period FY2025 --as-known-at <seq> --seed 20260115 --interval \"50000.00 USD\"",
        ));
    }
    let mut as_of = args
        .flag("--as-of")
        .map(|date| {
            DateDay::parse(date).map_err(|e| {
                usage(
                    format!("{e}; --as-of requires a civil date"),
                    "--as-of YYYY-MM-DD",
                )
            })
        })
        .transpose()?;
    // Authority precedes observation (doctrine 8, fa-0x0): the sample
    // discloses the account's open items, so the capability is admitted as
    // current read authority on open, and each read is judged by the scope
    // caveats before its query, exactly as `fa open-items` is.
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read"])?;
    let explicit_account = args.flag("--account");
    let mut requested = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        let (req, _) = known_at_read_flag(args, book, out, &capability)?;
        let scope = book.read_scope(who, &capability)??;
        let seq = if population_role.is_some() {
            // Role resolution reads the role map and chart at `req`: whole-book reach.
            let reach = fa_policy::Reach {
                observes: req.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                ..fa_policy::Reach::whole_book(true)
            };
            fa_policy::reach(&capability, &reach, None)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            scope.admit_whole_book(req)??
        } else {
            match as_of {
                Some(day) => scope.admit_as_of(day, req)??,
                None => {
                    let account =
                        account_vid(book.context().book_id, explicit_account.unwrap_or_default());
                    scope.admit_report(
                        &fa::ReportSelection::OpenItems {
                            account: Some(account),
                        },
                        req,
                    )??
                }
            }
        };
        if req.is_some()
            && let crate::cli::RecordedSeqCheck::BeyondHead(head) =
                crate::cli::check_recorded_seq_not_future(book, &capability, seq)?
        {
            let msg = match head {
                Some(head) => format!("known-at sequence {} is beyond book head {}", seq.0, head.0),
                None => format!("known-at sequence {} is beyond book head", seq.0),
            };
            return Err(Fail::Book(fa::BookError::Registers(
                fa_registers::RegisterError::InvalidSelection(msg),
            )));
        }
        requested = Some(req);
        Ok(())
    })?;
    let requested = requested.flatten();
    let (checkpoint, row, known_at, items) = if let Some(selection) = &fiscal {
        let ar = book.fiscal_receivables(&capability, &selection.request)??;
        as_of = Some(ar.scope.through);
        ctx.out.at_prefix(&book, ar.stock.known_at);
        (
            Some((selection, ar.scope)),
            ar.account,
            ar.stock.known_at,
            ar.stock.items,
        )
    } else {
        if let Some(seq) = requested {
            ctx.out.at_prefix(&book, seq);
        }
        let code: String = match population_role {
            None => explicit_account.unwrap_or_default().to_string(),
            Some(role) => role_account(&book, &capability, requested, role)?,
        };
        let code = code.as_str();
        let account = account_vid(book.context().book_id, code);
        let (known_at, items) = match as_of {
            Some(day) => {
                // The snapshot reaches every period that starts by its day.
                book.read_scope(who, &capability)??
                    .admit_as_of(day, requested)??;
                let snapshot =
                    book.open_items_as_of(&capability, Some(account), day, requested)??;
                ctx.out.at_prefix(&book, snapshot.known_at);
                ctx.out.effective(format!("as-of:{day}"));
                (snapshot.known_at, snapshot.items)
            }
            None => {
                // Open items reach the whole book.
                book.read_scope(who, &capability)??.admit_report(
                    &fa::ReportSelection::OpenItems {
                        account: Some(account),
                    },
                    requested,
                )??;
                let report = book.open_items_report(&capability, Some(account), requested)??;
                ctx.out.at_prefix(&book, report.known_at);
                (report.known_at, report.items)
            }
        };
        // An as-of sample reads the chart within the reach its snapshot was
        // admitted under; a whole-book sample's admission already covers it.
        let accounts = match as_of {
            Some(day) => book
                .read_scope(who, &capability)??
                .accounts_as_of(day, Some(known_at))??,
            None => book.accounts_at(known_at, &capability)??,
        };
        let row = accounts
            .into_iter()
            .find(|row| row.vid == account)
            .ok_or_else(|| fa_journal::Refusal::unknown_account(account, known_at))?;
        (None, row, known_at, items)
    };
    // Authority precedes input consumption: the audited values are read
    // only once the capability's scope has admitted the sample's read.
    let evaluation = match evaluation {
        Some((confidence_bps, source)) => Some((confidence_bps, ctx.files.read_text(source)?)),
        None => None,
    };
    let code = row.code.as_str();
    let account = row.vid;
    let normal = if row.normal_balance == 0 {
        Side::Debit
    } else {
        Side::Credit
    };
    let units = crate::cli::units_at_known_at(&book, known_at);
    let units = units.as_ref();
    let (population, excluded) = population(code, &items, account, normal, as_of, units)?;
    // A stratified sample's population carries each item's declared band,
    // so its digest binds the stratification.
    let (population, bounds) = if method == "stratified" {
        let bounds = band_bounds(args, &population, units)?;
        (stratify(&population, &bounds)?, bounds)
    } else {
        (population, Vec::new())
    };
    let unit_code = registered_unit_code(population.unit, units)?;
    let render = |amount: Amount| render_amount(amount, units);

    let mut fields: Vec<(&str, Json)> = Vec::new();
    // The MUS planning inputs, when the interval was planned from them.
    let mut planning: Option<Planning> = None;
    // A stratified sample's strata, allocation and decision card.
    let mut stratified: Vec<(&str, Json)> = Vec::new();
    let (parameters, digest, selected) = match (size, interval) {
        (Some(size), _) if method == "stratified" => {
            let basis = format!(
                "book_value_bands:{}",
                bounds
                    .iter()
                    .map(|bound| render(*bound))
                    .collect::<Result<Vec<_>, Fail>>()?
                    .join(",")
            );
            // No sampling policy is activated in this build, so the card
            // takes its pinned fallback (proportional allocation) and says
            // why; the enforced epoch is the book's own.
            let enforced = fa_model::domain_digest(
                b"fa:sampling-policy:v1",
                &[book.context().book_id.0.as_slice()],
            );
            let plan = sample::sample_stratified_neyman(
                &population,
                seed,
                size,
                &basis,
                None,
                enforced,
                account,
            )
            .map_err(sample_error)?;
            let rows = plan
                .selected
                .iter()
                .map(|item| selected_row(item, None, None, &render))
                .collect::<Result<Vec<_>, Fail>>()?;
            let card = plan
                .decision_card
                .canonical_bytes()
                .map_err(|e| Fail::Internal(format!("sampling decision card: {e}")))?;
            let card_digest = plan
                .decision_card
                .digest()
                .map_err(|e| Fail::Internal(format!("sampling decision card: {e}")))?;
            stratified.extend([
                ("allocation", s(plan.allocation)),
                ("strata", Json::Arr(stratum_rows(&bounds, &plan, &render)?)),
                ("decision_reason", s(plan.decision_card.reason.code())),
                ("decision_card", s(hex(&card))),
                ("decision_card_digest", s(hex(&card_digest))),
            ]);
            fields.extend([
                ("size", Json::Int(size as i128)),
                ("interval", Json::Null),
                ("start", Json::Null),
                ("top_stratum_count", Json::Null),
                ("systematic_count", Json::Null),
                ("tolerable", Json::Null),
                ("expected", Json::Null),
                ("confidence_percent", Json::Null),
            ]);
            (
                plan.certificate.parameters_summary,
                plan.certificate.certificate_oid,
                rows,
            )
        }
        (Some(size), _) => {
            let plan = sample::sample_uniform(&population, seed, size).map_err(sample_error)?;
            let rows = plan
                .selected
                .iter()
                .map(|item| selected_row(item, None, None, &render))
                .collect::<Result<Vec<_>, Fail>>()?;
            fields.extend([
                ("size", Json::Int(size as i128)),
                ("interval", Json::Null),
                ("start", Json::Null),
                ("top_stratum_count", Json::Null),
                ("systematic_count", Json::Null),
                ("tolerable", Json::Null),
                ("expected", Json::Null),
                ("confidence_percent", Json::Null),
            ]);
            (
                plan.certificate.parameters_summary,
                plan.certificate.certificate_oid,
                rows,
            )
        }
        (None, Some(spec)) => {
            let interval = match spec {
                IntervalSpec::Stated(text) => Amount::parse(text, units).map_err(|e| {
                    usage(
                        format!("--interval: {e}"),
                        format!("--interval \"500.00 {unit_code}\" (the population's unit)"),
                    )
                })?,
                IntervalSpec::Planned {
                    tolerable,
                    expected,
                    confidence_bps,
                } => {
                    let planned =
                        plan_interval(tolerable, expected, confidence_bps, &population, units)?;
                    planning = Some(planned);
                    planned.interval
                }
            };
            let plan = sample::sample_mus(&population, seed, interval).map_err(sample_error)?;
            if let Some((confidence_bps, audited)) = &evaluation {
                let summary = Evaluated {
                    code,
                    unit_code: &unit_code,
                    as_of,
                    known_at,
                    seed,
                    population: &population,
                    planning,
                };
                return evaluate(&ctx.out, units, &summary, &plan, *confidence_bps, audited);
            }
            let rows = plan
                .selected
                .iter()
                .map(|item| {
                    let (basis, hit) = match item.basis {
                        MusSelectionBasis::TopStratumHighValue => ("top_stratum", None),
                        MusSelectionBasis::SystematicHit {
                            hit_dollar_mantissa,
                        } => (
                            "systematic",
                            Some(Amount::new(population.unit, hit_dollar_mantissa)),
                        ),
                    };
                    let item = PopulationItem {
                        item_id: item.item_id.clone(),
                        reference_vid: item.reference_vid,
                        stratum: None,
                        book_value: item.book_value,
                    };
                    selected_row(&item, Some(basis), hit, &render)
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            fields.extend([
                ("size", Json::Null),
                ("interval", s(render(plan.interval)?)),
                (
                    "start",
                    s(render(Amount::new(
                        population.unit,
                        plan.start_dollar_mantissa,
                    ))?),
                ),
                (
                    "top_stratum_count",
                    Json::Int(plan.top_stratum_count as i128),
                ),
                (
                    "systematic_count",
                    Json::Int(plan.systematic_sample_count as i128),
                ),
            ]);
            fields.extend(planning_fields(planning, &render)?);
            (
                plan.certificate.parameters_summary,
                plan.certificate.certificate_oid,
                rows,
            )
        }
        (None, None) => return Err(Fail::Internal("sample method without parameters".into())),
    };

    let excluded_rows = excluded
        .iter()
        .map(|item| {
            Ok(obj(vec![
                ("item_id", s(item_id(item))),
                ("entry", s(format!("{:032x}", item.entry.0))),
                ("ordinal", Json::Int(i128::from(item.ordinal))),
                (
                    "side",
                    s(if item.side == Side::Debit {
                        "debit"
                    } else {
                        "credit"
                    }),
                ),
                (
                    "open",
                    s(render(Amount::new(UnitId(item.unit_id), item.open))?),
                ),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let (source, selectors) = if let Some((selection, scope)) = &checkpoint {
        let bound = scope.receivables(
            population.items.len(),
            &population.population_digest,
            &digest.0,
        );
        selection.emit(&ctx.out, scope, &bound)?;
        let mut selectors = format!(
            " --period FY{:04} --expect-chain {} --expect-population {}",
            scope.request.year,
            hex(&scope.substrate_chain_commitment),
            hex(&bound.population_digest)
        );
        if let Some(name) = &scope.request.engagement {
            selectors.push_str(&format!(" --engagement {name}"));
        }
        ("--population ar-open".to_owned(), selectors)
    } else {
        (
            format!("--account {code}"),
            as_of.map_or(String::new(), |day| format!(" --as-of {day}")),
        )
    };
    let replay = format!(
        "fa sample {method} {source} --seed {seed} {} --as-known-at {}{selectors}",
        match (size, interval, planning) {
            (Some(size), _, _) => {
                let mut flags = format!("--size {size}");
                for bound in &bounds {
                    flags.push_str(&format!(" --band \"{}\"", render(*bound)?));
                }
                flags
            }
            (_, _, Some(planned)) => format!(
                "--tolerable \"{}\" --expected \"{}\" --confidence {}",
                render(planned.tolerable)?,
                render(planned.expected)?,
                planned.confidence_bps / 100
            ),
            (_, Some(IntervalSpec::Stated(text)), None) => format!("--interval \"{text}\""),
            _ => return Err(Fail::Internal("sample replay without parameters".into())),
        },
        known_at.0,
    );
    let total = render(population.total_book_value)?;
    let human = format!(
        "{method} sample of {} from {} open items of {code} ({total}) at known-at {}, seed {seed}; {} excluded on the other side; not recorded, so nothing counts this draw (fa engagement draw records one)\n{}",
        selected.len(),
        population.items.len(),
        known_at.0,
        excluded.len(),
        replay
    );
    ctx.out.at_prefix(&book, known_at);
    let mut event = vec![
        ("method", s(method)),
        ("account", s(code)),
        ("unit", s(unit_code)),
        ("as_of", as_of.map_or(Json::Null, |day| s(day.render()))),
        ("known_at", Json::Int(i128::from(known_at.0))),
        ("seed", Json::Int(i128::from(seed))),
        (
            "population_count",
            Json::Int(population.items.len() as i128),
        ),
        ("population_total", s(total)),
        ("population_digest", s(hex(&population.population_digest))),
        ("parameters", s(parameters)),
        ("selected_count", Json::Int(selected.len() as i128)),
        ("selected", Json::Arr(selected)),
        ("excluded", Json::Arr(excluded_rows)),
        ("sample_digest", s(hex(&digest.0))),
        ("replay_command", s(replay)),
        ("recorded", Json::Bool(false)),
    ];
    event.extend(fields);
    if stratified.is_empty() {
        stratified.extend([
            ("allocation", Json::Null),
            ("strata", Json::Null),
            ("decision_reason", Json::Null),
            ("decision_card", Json::Null),
            ("decision_card_digest", Json::Null),
        ]);
    }
    event.extend(stratified);
    ctx.out.event("sample_drawn", event, &human);
    Ok(())
}

/// `<entry vid hex>:<ordinal>`, the ordinal zero-padded so the canonical
/// (lexicographic) population order is entry, then leg order.
fn item_id(item: &OpenItem) -> String {
    format!("{:032x}:{:05}", item.entry.0, item.ordinal)
}

const PLANNED_EXAMPLE: &str = "fa sample mus --account <code> --seed <u64> --tolerable \"50000.00 USD\" --expected \"5000.00 USD\" --confidence 95 [--as-of YYYY-MM-DD] --json, or --interval \"<amount> <UNIT>\"";

/// How an MUS sample's interval is given: stated, or planned from its
/// named inputs at the confidence level (plan §11.12).
#[derive(Clone, Copy)]
enum IntervalSpec<'a> {
    Stated(&'a str),
    Planned {
        tolerable: &'a str,
        expected: &'a str,
        confidence_bps: u32,
    },
}

/// The MUS interval flags: `--interval`, or `--tolerable` with an explicit
/// `--expected` (never a silent zero) and the `--confidence` the interval is
/// planned at. A draw with a stated interval takes no confidence; an
/// evaluation always takes one, and plans with it.
fn interval_spec<'a>(
    args: &'a Args,
    method: &str,
    confidence_bps: Option<u32>,
) -> Result<IntervalSpec<'a>, Fail> {
    match (
        args.flag("--interval"),
        args.flag("--tolerable"),
        args.flag("--expected"),
    ) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => Err(usage(
            "--interval states the interval and --tolerable with --expected plans it: give one or the other",
            PLANNED_EXAMPLE,
        )),
        (Some(text), None, None) => {
            if method == "mus" && confidence_bps.is_some() {
                return Err(usage(
                    "--confidence on a draw plans the interval from --tolerable and --expected; a stated --interval takes none",
                    PLANNED_EXAMPLE,
                ));
            }
            Ok(IntervalSpec::Stated(text))
        }
        (None, Some(tolerable), Some(expected)) => {
            let confidence_bps = confidence_bps.ok_or_else(|| {
                usage(
                    "planning an interval needs --confidence 90|95|99 (one minus the risk of incorrect acceptance)",
                    PLANNED_EXAMPLE,
                )
            })?;
            Ok(IntervalSpec::Planned {
                tolerable,
                expected,
                confidence_bps,
            })
        }
        (None, Some(_), None) => Err(usage(
            "--tolerable plans the interval with an explicit --expected misstatement (\"0.00 <UNIT>\" when none is expected)",
            PLANNED_EXAMPLE,
        )),
        (None, None, Some(_)) => Err(usage(
            "--expected plans the interval with --tolerable",
            PLANNED_EXAMPLE,
        )),
        (None, None, None) => Err(usage(
            "an MUS sample needs --interval \"<amount> <UNIT>\", or --tolerable and --expected with --confidence",
            PLANNED_EXAMPLE,
        )),
    }
}

/// An interval planned from tolerable and expected misstatement.
#[derive(Clone, Copy)]
struct Planning {
    tolerable: Amount,
    expected: Amount,
    confidence_bps: u32,
    interval: Amount,
}

fn plan_interval(
    tolerable: &str,
    expected: &str,
    confidence_bps: u32,
    population: &SamplePopulation,
    units: &fa_money::UnitRegistry,
) -> Result<Planning, Fail> {
    let unit_code = registered_unit_code(population.unit, units)?;
    let parse = |flag: &str, text: &str| {
        Amount::parse(text, units)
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
    let tolerable = parse("--tolerable", tolerable)?;
    let expected = parse("--expected", expected)?;
    let interval = sample::mus_interval(tolerable, expected, confidence_bps).map_err(|error| {
        match error {
            LanternError::Parameter { message, .. } => usage(
                format!("sample mus: {message}"),
                "state a tolerable misstatement above the expected misstatement times its expansion factor (1.5 at 90%, 1.6 at 95%, 1.9 at 99%)",
            ),
            other => sample_error(other),
        }
    })?;
    Ok(Planning {
        tolerable,
        expected,
        confidence_bps,
        interval,
    })
}

/// The planning inputs on an MUS event; null when the interval was stated.
fn planning_fields(
    planning: Option<Planning>,
    render: &dyn Fn(Amount) -> Result<String, Fail>,
) -> Result<[(&'static str, Json); 3], Fail> {
    Ok(match planning {
        Some(planned) => [
            ("tolerable", s(render(planned.tolerable)?)),
            ("expected", s(render(planned.expected)?)),
            (
                "confidence_percent",
                Json::Int(i128::from(planned.confidence_bps / 100)),
            ),
        ],
        None => [
            ("tolerable", Json::Null),
            ("expected", Json::Null),
            ("confidence_percent", Json::Null),
        ],
    })
}

/// The account's open items on its normal side with a positive open amount,
/// and those on the other side (excluded, to be tested separately). Fully
/// applied items (open zero) are not open and are in neither.
fn population<'a>(
    code: &str,
    items: &'a [OpenItem],
    account: VId,
    normal: Side,
    as_of: Option<DateDay>,
    units: &fa_money::UnitRegistry,
) -> Result<(SamplePopulation, Vec<&'a OpenItem>), Fail> {
    let mut members = Vec::new();
    let mut excluded = Vec::new();
    let mut unit_ids = BTreeSet::new();
    for item in items.iter().filter(|item| item.account == account) {
        if item.open == 0 {
            continue;
        }
        if item.side == normal && item.open > 0 {
            unit_ids.insert(item.unit_id);
            members.push(PopulationItem {
                item_id: item_id(item),
                reference_vid: item.entry,
                stratum: None,
                book_value: Amount::new(UnitId(item.unit_id), item.open),
            });
        } else {
            excluded.push(item);
        }
    }
    let side = if normal == Side::Debit {
        "debit"
    } else {
        "credit"
    };
    let unit = match unit_ids.len() {
        0 => {
            return Err(usage(
                format!(
                    "account {code} has no open item on its normal ({side}) side with a positive open amount to sample"
                ),
                format!("fa open-items --account {code} --json lists its open items"),
            ));
        }
        1 => UnitId(*unit_ids.first().unwrap_or(&0)),
        _ => {
            let codes = unit_ids
                .iter()
                .map(|unit| registered_unit_code(UnitId(*unit), units))
                .collect::<Result<Vec<_>, Fail>>()?;
            return Err(usage(
                format!(
                    "account {code}'s open items carry {} units ({}); a sample's book values share one unit",
                    codes.len(),
                    codes.join(", ")
                ),
                "sample an account whose open items are in one unit",
            ));
        }
    };
    let name = match as_of {
        Some(day) => format!("open-items {code} {side} as-of {day}"),
        None => format!("open-items {code} {side}"),
    };
    let population = SamplePopulation::new(name, unit, members).map_err(sample_error)?;
    Ok((population, excluded))
}

/// The declared book-value bands: one or more strictly ascending, positive
/// upper bounds in the population's unit. They are the auditor's stated
/// basis, never inferred from the data.
fn band_bounds(
    args: &Args,
    population: &SamplePopulation,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Amount>, Fail> {
    let unit_code = registered_unit_code(population.unit, units)?;
    let texts = args.flag_all("--band");
    if texts.len() > MAX_BANDS {
        return Err(usage(
            format!("at most {MAX_BANDS} --band bounds"),
            STRATIFIED_EXAMPLE,
        ));
    }
    let mut bounds: Vec<Amount> = Vec::with_capacity(texts.len());
    for text in texts {
        let bound = Amount::parse(text, units).map_err(|e| {
            usage(
                format!("--band `{text}`: {e}"),
                format!("--band \"1000.00 {unit_code}\", in the population's unit"),
            )
        })?;
        if bound.unit != population.unit {
            return Err(usage(
                format!("--band `{text}` is not in the population's unit {unit_code}"),
                format!("--band \"1000.00 {unit_code}\""),
            ));
        }
        if bound.mantissa <= 0
            || bounds
                .last()
                .is_some_and(|last| bound.mantissa <= last.mantissa)
        {
            return Err(usage(
                format!(
                    "--band `{text}`: bands are positive upper bounds in strictly ascending order"
                ),
                STRATIFIED_EXAMPLE,
            ));
        }
        bounds.push(bound);
    }
    Ok(bounds)
}

/// Stratum `bNN` (from `b01`): the items above the previous band's bound and
/// at most its own; the last stratum holds every item above the last bound.
fn stratum_name(index: usize) -> String {
    format!("b{:02}", index + 1)
}

fn stratum_index(value: i128, bounds: &[Amount]) -> usize {
    bounds
        .iter()
        .position(|bound| value <= bound.mantissa)
        .unwrap_or(bounds.len())
}

/// The population with each item in its declared band; its digest binds
/// every item's stratum.
fn stratify(population: &SamplePopulation, bounds: &[Amount]) -> Result<SamplePopulation, Fail> {
    let items = population
        .items
        .iter()
        .map(|item| PopulationItem {
            stratum: Some(stratum_name(stratum_index(
                item.book_value.mantissa,
                bounds,
            ))),
            ..item.clone()
        })
        .collect();
    SamplePopulation::new(population.name.clone(), population.unit, items).map_err(sample_error)
}

/// Every declared stratum, empty ones included: its bounds, population,
/// standard deviation and allocated size.
fn stratum_rows(
    bounds: &[Amount],
    plan: &sample::StratifiedSamplePlan,
    render: &dyn Fn(Amount) -> Result<String, Fail>,
) -> Result<Vec<Json>, Fail> {
    let unit = bounds
        .first()
        .map(|bound| bound.unit)
        .ok_or_else(|| Fail::Internal("a stratified sample without bands".into()))?;
    (0..=bounds.len())
        .map(|index| {
            let name = stratum_name(index);
            let drawn = plan.strata.iter().find(|row| row.stratum == name);
            let bound = |at: Option<usize>| {
                at.and_then(|at| bounds.get(at))
                    .map(|b| render(*b).map(s))
                    .transpose()
                    .map(|b| b.unwrap_or(Json::Null))
            };
            Ok(obj(vec![
                ("stratum", s(name.as_str())),
                ("above", bound(index.checked_sub(1))?),
                ("at_most", bound(Some(index))?),
                (
                    "population_count",
                    Json::Int(drawn.map_or(0, |row| row.population_count) as i128),
                ),
                (
                    "std_dev",
                    drawn
                        .map(|row| render(Amount::new(unit, row.std_dev_mantissa)).map(s))
                        .transpose()?
                        .unwrap_or(Json::Null),
                ),
                (
                    "allocated",
                    Json::Int(drawn.map_or(0, |row| row.allocated_sample_size) as i128),
                ),
            ]))
        })
        .collect()
}

fn selected_row(
    item: &PopulationItem,
    basis: Option<&str>,
    hit: Option<Amount>,
    render: &dyn Fn(Amount) -> Result<String, Fail>,
) -> Result<Json, Fail> {
    let (entry, ordinal) = item
        .item_id
        .split_once(':')
        .ok_or_else(|| Fail::Internal(format!("sample item id `{}`", item.item_id)))?;
    let ordinal = ordinal
        .parse::<u16>()
        .map_err(|_| Fail::Internal(format!("sample item id `{}`", item.item_id)))?;
    Ok(obj(vec![
        ("item_id", s(item.item_id.as_str())),
        ("entry", s(entry)),
        ("ordinal", Json::Int(i128::from(ordinal))),
        ("book_value", s(render(item.book_value)?)),
        ("basis", basis.map_or(Json::Null, s)),
        ("hit", hit.map(render).transpose()?.map_or(Json::Null, s)),
        ("stratum", item.stratum.as_deref().map_or(Json::Null, s)),
    ]))
}

const AUDITED_SHAPE: &str = "--audited takes {\"items\":[{\"item_id\":\"<selected item_id>\",\"audited\":\"<amount> <UNIT>\"}, ...]}, one row for every item the sample selected";

/// The drawn MUS sample an evaluation answers.
struct Evaluated<'a> {
    code: &'a str,
    unit_code: &'a str,
    as_of: Option<DateDay>,
    known_at: CommitSeq,
    seed: u64,
    population: &'a SamplePopulation,
    planning: Option<Planning>,
}

/// `fa sample evaluate`: the Stringer upper misstatement limit over the
/// auditor's values for exactly the items the re-drawn MUS sample selected.
/// Book values come from that sample, never from the caller; every selected
/// item needs exactly one audited value and no other item is accepted.
/// Overstatements are evaluated (understatements are counted, not bounded);
/// every component is exact and rounded up to the unit (fa-lantern).
fn evaluate(
    out: &Out,
    units: &fa_money::UnitRegistry,
    drawn: &Evaluated<'_>,
    plan: &sample::MusSamplePlan,
    confidence_bps: u32,
    audited: &str,
) -> Result<(), Fail> {
    let items = audited_items(units, drawn, plan, audited)?;
    let result = stringer(plan, confidence_bps, 1, &items)?;
    let (misstatements, understatements) =
        misstatement_rows(&items, &result, plan, drawn.population.unit, units)?;
    emit_evaluation(
        out,
        units,
        drawn,
        plan,
        confidence_bps,
        &items,
        &result,
        misstatements,
        understatements,
    )
}

/// The auditor's values for exactly the items `plan` selected, each with
/// the book value the sample holds for it.
fn audited_items(
    units: &fa_money::UnitRegistry,
    drawn: &Evaluated<'_>,
    plan: &sample::MusSamplePlan,
    audited: &str,
) -> Result<Vec<sample::AuditedSampleItem>, Fail> {
    let doc = crate::json::parse(audited)
        .map_err(|e| usage(format!("invalid --audited JSON: {e}"), AUDITED_SHAPE))?;
    let rows = match &doc {
        Json::Obj(fields) if matches!(fields.as_slice(), [(key, _)] if key == "items") => doc
            .get("items")
            .and_then(Json::as_arr)
            .ok_or_else(|| usage("--audited `items` is not an array", AUDITED_SHAPE))?,
        _ => {
            return Err(usage(
                "--audited is not an object with only `items`",
                AUDITED_SHAPE,
            ));
        }
    };
    let mut values: BTreeMap<&str, Amount> = BTreeMap::new();
    for row in rows {
        let Json::Obj(fields) = row else {
            return Err(usage("an --audited row is not an object", AUDITED_SHAPE));
        };
        if fields.len() != 2 || row.get("item_id").is_none() || row.get("audited").is_none() {
            return Err(usage(
                "an --audited row has exactly item_id and audited",
                AUDITED_SHAPE,
            ));
        }
        let (Some(id), Some(text)) = (
            row.get("item_id").and_then(Json::as_str),
            row.get("audited").and_then(Json::as_str),
        ) else {
            return Err(usage(
                "item_id and audited are strings; amounts are \"<amount> <UNIT>\"",
                AUDITED_SHAPE,
            ));
        };
        let value = Amount::parse(text, units)
            .map_err(|e| format!("audited value of {id}: {e}"))
            .and_then(|value| {
                if value.unit == drawn.population.unit {
                    Ok(value)
                } else {
                    Err(format!(
                        "audited value of {id} is not in the sample's unit {}",
                        drawn.unit_code
                    ))
                }
            })
            .map_err(|message| {
                usage(
                    message,
                    format!("\"95.00 {}\", in the sample's unit", drawn.unit_code),
                )
            })?;
        if values.insert(id, value).is_some() {
            return Err(usage(
                format!("{id} has more than one audited value"),
                AUDITED_SHAPE,
            ));
        }
    }
    // The audited set must be exactly the selection: an item the sample did
    // not select, or a selected item left out, answers another sample.
    let selected: BTreeSet<&str> = plan.selected.iter().map(|i| i.item_id.as_str()).collect();
    let missing: Vec<&str> = selected
        .iter()
        .copied()
        .filter(|id| !values.contains_key(id))
        .collect();
    let unexpected: Vec<&str> = values
        .keys()
        .copied()
        .filter(|id| !selected.contains(id))
        .collect();
    if !missing.is_empty() || !unexpected.is_empty() {
        return Err(Fail::Verification {
            message: format!(
                "the audited values do not answer this sample: {} selected item(s) without a value, {} value(s) for items it did not select",
                missing.len(),
                unexpected.len()
            ),
            detail: obj(vec![
                ("missing", Json::Arr(missing.iter().map(|id| s(*id)).collect())),
                (
                    "unexpected",
                    Json::Arr(unexpected.iter().map(|id| s(*id)).collect()),
                ),
                ("sample_digest", s(hex(&plan.certificate.certificate_oid.0))),
            ]),
            cite: None,
            fix: Some(
                "audit exactly the selected items of the sample drawn with the same --account, --seed, interval (--interval, or --tolerable, --expected and --confidence), --as-of and --as-known-at (fa sample mus); for a recorded draw, the items fa engagement draw showed, which the same command shows again".into(),
            ),
        });
    }
    plan.selected
        .iter()
        .map(|item| {
            let audited_value = values
                .get(item.item_id.as_str())
                .copied()
                .ok_or_else(|| Fail::Internal(format!("no audited value for {}", item.item_id)))?;
            Ok(sample::AuditedSampleItem {
                item_id: item.item_id.clone(),
                book_value: item.book_value,
                audited_value,
            })
        })
        .collect::<Result<Vec<_>, Fail>>()
}

/// The Stringer bound over `items` at the confidence, for a population
/// whose largest error per unit of book value is `max_tainting`.
fn stringer(
    plan: &sample::MusSamplePlan,
    confidence_bps: u32,
    max_tainting: u32,
    items: &[sample::AuditedSampleItem],
) -> Result<sample::StringerEvaluation, Fail> {
    sample::evaluate_stringer_bound_with_max_tainting(
        plan.interval,
        confidence_bps,
        max_tainting,
        items,
    )
    .map_err(
        |error| match error {
            LanternError::Parameter { name, message, .. } if name == "max_tainting" => {
                Fail::Verification {
                    message: format!("sample evaluate: {message}"),
                    detail: obj(vec![("max_tainting", Json::Int(i128::from(max_tainting)))]),
                    cite: None,
                    fix: Some(
                        "an item is wrong by more than the largest error per unit of book value this evaluation assumes, so its limit does not hold: record a draw that states a larger --max-tainting (fa engagement draw) and evaluate that one; a recorded draw's maximum is never raised once its items are known"
                            .into(),
                    ),
                }
            }
            LanternError::Parameter { name, message, .. } if name == "misstatements" => usage(
                format!("sample evaluate: {message}"),
                format!(
                    "the Stringer factors are registered for at most {} misstatements; a sample with more needs another evaluation method",
                    sample::MAX_TABLED_MISSTATEMENTS
                ),
            ),
            other => sample_error(other),
        },
    )
}

/// The overstated items with their tainting and rank, and the understated
/// ones with what each is understated by (listed, never bounded:
/// fa-lantern's `collect_understatements`).
fn misstatement_rows(
    items: &[sample::AuditedSampleItem],
    result: &sample::StringerEvaluation,
    plan: &sample::MusSamplePlan,
    unit: UnitId,
    units: &fa_money::UnitRegistry,
) -> Result<(Vec<Json>, Vec<Json>), Fail> {
    let render = |amount: Amount| render_amount(amount, units);
    let taintings: BTreeMap<&str, String> = result
        .ranked_taintings
        .iter()
        .map(|(id, rate)| (id.as_str(), rate.to_string()))
        .collect();
    let ranks: BTreeMap<&str, usize> = result
        .ranked_taintings
        .iter()
        .enumerate()
        .map(|(rank, (id, _))| (id.as_str(), rank + 1))
        .collect();
    let mut misstatements = Vec::new();
    for item in items {
        let difference = item
            .book_value
            .mantissa
            .checked_sub(item.audited_value.mantissa)
            .ok_or_else(|| Fail::Internal("sample overstatement overflows".into()))?;
        if difference <= 0 {
            continue;
        }
        let id = item.item_id.as_str();
        misstatements.push(obj(vec![
            ("item_id", s(id)),
            ("book_value", s(render(item.book_value)?)),
            ("audited_value", s(render(item.audited_value)?)),
            ("overstatement", s(render(Amount::new(unit, difference))?)),
            (
                "top_stratum",
                Json::Bool(item.book_value.mantissa >= plan.interval.mantissa),
            ),
            (
                "tainting",
                taintings.get(id).map_or(Json::Null, |t| s(t.as_str())),
            ),
            (
                "rank",
                ranks
                    .get(id)
                    .map_or(Json::Null, |rank| Json::Int(*rank as i128)),
            ),
        ]));
    }
    let understatements = sample::collect_understatements(items)
        .map_err(sample_error)?
        .into_iter()
        .map(|(id, amount)| {
            Ok(obj(vec![
                ("item_id", s(id)),
                ("understatement", s(render(amount)?)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    Ok((misstatements, understatements))
}

#[allow(clippy::too_many_arguments)]
fn emit_evaluation(
    out: &Out,
    units: &fa_money::UnitRegistry,
    drawn: &Evaluated<'_>,
    plan: &sample::MusSamplePlan,
    confidence_bps: u32,
    items: &[sample::AuditedSampleItem],
    result: &sample::StringerEvaluation,
    misstatements: Vec<Json>,
    understatements: Vec<Json>,
) -> Result<(), Fail> {
    let render = |amount: Amount| render_amount(amount, units);
    let limit = render(result.upper_misstatement_limit)?;
    let understated = understatements.len();
    let human = format!(
        "Stringer evaluation at {}% of the MUS sample of {} ({} items, interval {}): upper misstatement limit {limit}; basic precision {}, most likely error {}, incremental allowance {}; {} overstated, {understated} understated (listed, never bounded); this sample was not recorded, so other draws of the account cannot be counted (fa engagement draw records one)",
        confidence_bps / 100,
        drawn.code,
        items.len(),
        render(plan.interval)?,
        render(result.basic_precision)?,
        render(result.most_likely_error)?,
        render(result.incremental_allowance)?,
        misstatements.len(),
    );
    out.known_at(drawn.known_at);
    out.event(
        "sample_evaluated",
        vec![
            ("account", s(drawn.code)),
            ("unit", s(drawn.unit_code)),
            (
                "as_of",
                drawn.as_of.map_or(Json::Null, |day| s(day.render())),
            ),
            ("known_at", Json::Int(i128::from(drawn.known_at.0))),
            ("seed", Json::Int(i128::from(drawn.seed))),
            ("interval", s(render(plan.interval)?)),
            (
                "confidence_percent",
                Json::Int(i128::from(confidence_bps / 100)),
            ),
            (
                "tolerable",
                drawn
                    .planning
                    .map(|planned| render(planned.tolerable))
                    .transpose()?
                    .map_or(Json::Null, s),
            ),
            (
                "expected",
                drawn
                    .planning
                    .map(|planned| render(planned.expected))
                    .transpose()?
                    .map_or(Json::Null, s),
            ),
            (
                "population_digest",
                s(hex(&drawn.population.population_digest)),
            ),
            ("sample_digest", s(hex(&plan.certificate.certificate_oid.0))),
            ("sample_size", Json::Int(items.len() as i128)),
            (
                "misstatement_count",
                Json::Int(result.misstatement_count as i128),
            ),
            ("understatement_count", Json::Int(understated as i128)),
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
            ("upper_misstatement_limit", s(limit)),
            (
                "upper_misstatement_limit_exact",
                s(result.upper_misstatement_limit_exact.to_string()),
            ),
            ("misstatements", Json::Arr(misstatements)),
            ("understatements", Json::Arr(understatements)),
            ("recorded", Json::Bool(false)),
        ],
        &human,
    );
    Ok(())
}

/// A sampling parameter outside its domain (size beyond the population, an
/// interval in another unit or not positive) is a usage error; anything else
/// from the sampler is a defect of this build.
fn sample_error(error: LanternError) -> Fail {
    match error {
        LanternError::Parameter { name, message, .. } => usage(
            format!("sample {name}: {message}"),
            "fa open-items --account <code> --json shows the population; choose --size within it, or an --interval in its unit",
        ),
        other => Fail::Internal(format!("sample: {other}")),
    }
}
