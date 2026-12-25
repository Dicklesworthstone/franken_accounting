//! `fa procedure`, `fa trace`, `fa jet`, and `fa benford` (plan §11, Appendix D).

use fa::BookError;
use fa_model::account_vid;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::document;
use crate::filing_tieout;
use crate::json::{Json, obj, s};
use crate::notary;

use super::{
    Ctx, Fail, Rendering, admit_whole_book_read, emit_rendering, hex, known_at_read_flag,
    parse_json, parse_vid, reject_future_whole_book_prefix, render_request, unhandled, usage,
    write_rendering,
};

/// A procedure's registry or parameter refusal as a usage error naming the
/// registry; a version mismatch is a parity defect of this build.
fn lantern_usage(error: fa_lantern::LanternError) -> Fail {
    use fa_lantern::LanternError as E;
    match error {
        E::Unregistered { procedure } => usage(
            format!("`{procedure}` is not a registered procedure"),
            "fa procedure list --json names every registered procedure id",
        ),
        E::Parameter {
            procedure,
            name,
            message,
        } => usage(
            format!("{procedure}: {name}: {message}"),
            "fa procedure list --json shows each procedure's registered parameters and inputs",
        ),
        E::Version {
            procedure,
            code,
            registry,
        } => Fail::Internal(format!(
            "{procedure}: this build implements version {code} but procedures.toml registers {registry}"
        )),
        other => Fail::Internal(format!("procedure: {other}")),
    }
}

fn tie_break_name(t: &fa_registry::procedures::TieBreak) -> &'static str {
    use fa_registry::procedures::TieBreak as T;
    match t {
        T::EntryVid => "entry_vid",
        T::AccountVid => "account_vid",
        T::None => "none",
    }
}

fn calibration_name(c: &fa_registry::procedures::Calibration) -> &'static str {
    use fa_registry::procedures::Calibration as C;
    match c {
        C::Planted => "planted",
        C::Corpus => "corpus",
        C::Uncalibrated => "uncalibrated",
    }
}

/// Select the current algorithm or an explicitly retained durable version.
/// The version is part of the procedure id, not an unbound execution flag.
pub(crate) fn procedure_selector(selector: &str) -> Result<(&str, Option<u16>), Fail> {
    let Some((id, text)) = selector.split_once('@') else {
        fa_lantern::bind(selector).map_err(lantern_usage)?;
        return Ok((selector, None));
    };
    let version = text
        .parse::<u16>()
        .ok()
        .filter(|version| *version > 0 && version.to_string() == text)
        .ok_or_else(|| {
            usage(
                format!("invalid procedure version in `{selector}`"),
                "fa procedure run jet.round_amounts@1 --json",
            )
        })?;
    fa_lantern::bind_version(id, version).map_err(|error| match error {
        fa_lantern::LanternError::Version { registry, .. } => usage(
            format!("`{selector}` is not an available procedure version (current: {registry})"),
            "use the current id shown by fa procedure list --json, or an explicitly retained version",
        ),
        other => lantern_usage(other),
    })?;
    Ok((id, Some(version)))
}

/// Running and retaining a finding must bind the same question. Reject
/// duplicate names before an assignment can shadow a different value.
pub(crate) fn procedure_parameters(
    args: &Args,
    id: &str,
    version: Option<u16>,
) -> Result<fa_lantern::Params, Fail> {
    let mut params = fa_lantern::Params::for_version(id, version).map_err(lantern_usage)?;
    let mut names = std::collections::BTreeSet::new();
    for assignment in args.flag_all("--param") {
        let Some((name, value)) = assignment.split_once('=') else {
            return Err(usage(
                format!("--param `{assignment}` is not name=value"),
                "--param round_power=2",
            ));
        };
        let name = name.trim();
        if !names.insert(name) {
            return Err(usage(
                format!("duplicate procedure parameter `{name}`"),
                "supply each --param name once",
            ));
        }
        let value = value.trim().parse::<i128>().map_err(|_| {
            usage(
                format!("--param {name}: `{value}` is not an integer"),
                "--param name=<integer, in the parameter's registered unit>",
            )
        })?;
        params = params.set(name, value).map_err(lantern_usage)?;
    }
    Ok(params)
}

/// Refuse a date that the selected current or retained algorithm ignores.
pub(crate) fn refuse_untaken_date(
    selector: &str,
    effective_through: Option<DateDay>,
) -> Result<(), Fail> {
    if effective_through.is_none() {
        return Ok(());
    }
    let (id, version) = procedure_selector(selector)?;
    let row = match version {
        Some(version) => fa_lantern::bind_version(id, version),
        None => fa_lantern::bind(id),
    }
    .map_err(lantern_usage)?;
    match row.effective_through {
        fa_registry::procedures::EffectiveThrough::NotTaken => Err(usage(
            format!(
                "{selector} folds every posting regardless of effective date; it does not take --effective-through"
            ),
            "omit --effective-through, or narrow the snapshot with --known-at <seq>; `fa procedure list --json` shows each procedure's effective_through",
        )),
        _ => Ok(()),
    }
}

/// Basis points as a percentage with two decimals: 9210 -> "92.10%".
fn bps_percent(bps: u32) -> String {
    format!("{}.{:02}%", bps / 100, bps % 100)
}

/// A corpus-calibrated procedure's measurement (lantern_calibration.toml,
/// fa-4psc): the seeds and scale it rests on, its counts, and the 95% Wilson
/// intervals of precision, recall and the clean-corpus flag rate.
fn procedure_calibration_json(
    calibration: &fa_registry::lantern_calibration::LanternCalibration,
    m: &fa_registry::lantern_calibration::CalibrationRow,
) -> Json {
    let n = |v: u64| Json::Int(i128::from(v));
    let bps = |v: u32| Json::Int(i128::from(v));
    obj(vec![
        ("seeds", n(calibration.seeds)),
        ("scale", n(calibration.scale)),
        ("true_positives", n(m.true_positives)),
        ("false_positives", n(m.false_positives)),
        ("false_negatives", n(m.false_negatives)),
        ("precision_bps", bps(m.precision_bps)),
        ("precision_lower_bps", bps(m.precision_lower_bps)),
        ("precision_upper_bps", bps(m.precision_upper_bps)),
        ("recall_bps", bps(m.recall_bps)),
        ("recall_lower_bps", bps(m.recall_lower_bps)),
        ("recall_upper_bps", bps(m.recall_upper_bps)),
        ("clean_entries", n(m.clean_entries)),
        ("clean_flagged", n(m.clean_flagged)),
        ("clean_rate_bps", bps(m.clean_rate_bps)),
        ("clean_rate_upper_bps", bps(m.clean_rate_upper_bps)),
    ])
}

fn procedure_row_json(
    row: &fa_registry::procedures::Procedure,
    calibration: &fa_registry::lantern_calibration::LanternCalibration,
) -> Json {
    let measured = calibration
        .row(&row.id)
        .map_or(Json::Null, |m| procedure_calibration_json(calibration, m));
    obj(vec![
        ("id", s(&row.id)),
        ("version", Json::Int(i128::from(row.version))),
        ("claim", s(row.claim.name())),
        ("evidence", s(&row.evidence)),
        ("tie_break", s(tie_break_name(&row.tie_break))),
        ("complexity", s(&row.complexity)),
        ("calibration", s(calibration_name(&row.calibration))),
        ("measured", measured),
        ("summary", s(&row.summary)),
        ("effective_through", s(row.effective_through.name())),
        (
            "inputs",
            Json::Arr(
                row.inputs
                    .iter()
                    .map(|i| {
                        obj(vec![
                            ("name", s(&i.name)),
                            ("kind", s(&i.kind)),
                            ("meaning", s(&i.meaning)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "parameters",
            Json::Arr(
                row.parameters
                    .iter()
                    .map(|p| {
                        obj(vec![
                            ("name", s(&p.name)),
                            ("default", Json::Int(p.default)),
                            ("meaning", s(&p.meaning)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

/// A typed citation as one object: `kind` plus the handle fields, every
/// field present and null when it does not apply.
fn cite_json(c: &fa_lantern::Cite) -> Json {
    use fa_lantern::Cite as C;
    let vid = |v: &VId| s(format!("{:032x}", v.0));
    let mut fields: Vec<(&str, Json)> = vec![
        ("entry", Json::Null),
        ("ordinal", Json::Null),
        ("account", Json::Null),
        ("period", Json::Null),
        ("document", Json::Null),
        ("principal", Json::Null),
        ("approval", Json::Null),
        ("attestation", Json::Null),
    ];
    let (kind, set): (&str, Vec<(&str, Json)>) = match c {
        C::Entry(v) => ("entry", vec![("entry", vid(v))]),
        C::Leg { entry, ordinal } => (
            "leg",
            vec![
                ("entry", vid(entry)),
                ("ordinal", Json::Int(i128::from(*ordinal))),
            ],
        ),
        C::Account(v) => ("account", vec![("account", vid(v))]),
        C::Period(code) => ("period", vec![("period", s(code.as_str()))]),
        C::Document(oid) => ("document", vec![("document", s(hex(&oid.0)))]),
        C::Principal(v) => ("principal", vec![("principal", vid(v))]),
        C::Approval(v) => ("approval", vec![("approval", vid(v))]),
        C::Attestation(v) => ("attestation", vec![("attestation", vid(v))]),
    };
    for (key, value) in set {
        if let Some(slot) = fields.iter_mut().find(|(name, _)| *name == key) {
            slot.1 = value;
        }
    }
    fields.push(("kind", s(kind)));
    obj(fields)
}

pub(crate) fn finding_json(f: &fa_lantern::Finding) -> Json {
    obj(vec![
        ("severity", s(f.severity.name())),
        (
            "statistic",
            obj(vec![
                ("name", s(&f.statistic.name)),
                ("value", Json::Int(f.statistic.value)),
                ("scale", Json::Int(i128::from(f.statistic.scale))),
                ("population", Json::Int(i128::from(f.statistic.population))),
            ]),
        ),
        ("cites", Json::Arr(f.cites.iter().map(cite_json).collect())),
        ("narrative", s(&f.narrative)),
    ])
}

fn finding_text(procedure: &str, finding: &fa_lantern::Finding) -> String {
    let statistic = &finding.statistic;
    let value = fa_formats::format_exact_decimal(statistic.value, statistic.scale);
    format!(
        "{} {procedure} {}={value} {}",
        finding.severity.name(),
        statistic.name,
        finding.narrative,
    )
}

/// `fa trace <law> ...` (plan §15.3 Forensics, §11.5 tracing laws): `fa
/// procedure run trace.<law> ...` under the plan's spelling. The law is a
/// registered tracing procedure's suffix (`libr`, `pro-rata`,
/// `network-fifo`, `restitution-order`, ...); every flag is procedure run's.
pub(super) fn trace_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "fa trace libr --account 1000 --source <entry vid> --effective-through 2026-03-31 [--render md | --render svg --out <new-file>] --json";
    let render_req = render_request(args, FIX)?;
    if let Some(req) = render_req.as_ref() {
        if req.fmd_bin.is_some()
            || !matches!(
                req.format,
                fa::StatementRenderFormat::Markdown | fa::StatementRenderFormat::Svg
            )
        {
            return Err(usage(
                "`fa trace --render` renders Markdown (`md`) or SVG (`svg`) flow-of-funds exhibits without --fmd-bin",
                FIX,
            ));
        }
        if let Some(out_str) = req.out
            && ctx.files.resolve(out_str).exists()
        {
            return Err(usage(
                format!("cannot create rendering file {out_str}: file already exists"),
                "choose a new --out path; an existing file is never overwritten",
            ));
        }
    }
    let [_, law] = args.positional.as_slice() else {
        return Err(usage("fa trace takes one tracing law", FIX));
    };
    let id = format!("trace.{}", law.replace('-', "_"));
    let laws: Vec<String> = fa_lantern::catalog::registered()
        .map_err(lantern_usage)?
        .into_iter()
        .filter_map(|row| row.id.strip_prefix("trace.").map(|l| l.replace('_', "-")))
        .collect();
    if !laws
        .iter()
        .any(|l| l.replace('-', "_") == id["trace.".len()..])
    {
        return Err(usage(
            format!("`{law}` is not a registered tracing law"),
            format!(
                "fa trace <{}> ... (fa procedure list --json)",
                laws.join("|")
            ),
        ));
    }
    let mut run = args.clone();
    run.flags.remove("--render");
    run.flags.remove("--out");
    run.flags.remove("--fmd-bin");
    run.positional = vec!["procedure".into(), "run".into(), id];
    let rendering = render_req
        .as_ref()
        .map(|request| {
            let account_code = args
                .flag("--account")
                .ok_or_else(|| usage("`fa trace` requires --account <code>", FIX))?;
            let source_raw = args
                .flag("--source")
                .ok_or_else(|| usage("`fa trace` requires --source <entry vid>", FIX))?;
            let source_vid = parse_vid(
                source_raw.strip_prefix("E:").unwrap_or(source_raw),
                "--source",
            )?;
            let effective_through = args
                .flag("--effective-through")
                .map(DateDay::parse)
                .transpose()
                .map_err(|e| usage(format!("--effective-through: {e:?}"), FIX))?;
            let who = ctx.principal(args);
            let read_cap = ctx.capability(args, &["read"])?;
            let mut resolved_known_at = None;
            let book = ctx.books.open_admitted_unstamped(args, |book| {
                let scope = book.read_scope(who, &read_cap)??;
                let (known_at, requested_utc_ns) =
                    known_at_read_flag(args, book, &ctx.out, &read_cap)?;
                if requested_utc_ns.is_some() {
                    return Err(usage(
                        "procedures run at a recorded sequence, not at an instant",
                        "--known-at HEAD or --known-at <commit sequence>",
                    ));
                }
                scope.admit_whole_book(known_at)??;
                reject_future_whole_book_prefix(book, &read_cap, known_at)?;
                resolved_known_at = Some(known_at);
                Ok(())
            })?;
            let known_at = resolved_known_at.flatten();
            let account = account_vid(book.context().book_id, account_code);
            let exhibit: fa::FlowOfFundsExhibit = book.flow_of_funds_exhibit(
                &read_cap,
                account,
                source_vid,
                known_at,
                effective_through,
            )??;
            let (bytes, tick) = match request.format {
                fa::StatementRenderFormat::Markdown => (exhibit.markdown.as_bytes().to_vec(), None),
                fa::StatementRenderFormat::Svg => {
                    let tick =
                        book.corroborated_tick_at(&read_cap, CommitSeq(exhibit.known_at))??;
                    (exhibit.svg.as_bytes().to_vec(), tick)
                }
                _ => unreachable!(),
            };
            Ok::<_, Fail>(Rendering {
                bytes,
                tick,
                pdfa_valid: false,
                ir_digest: exhibit.digest.0,
                markdown: exhibit.markdown,
                already_written: false,
            })
        })
        .transpose()?;
    procedure_cmd(ctx, &run)?;
    if let (Some(request), Some(rendering)) = (render_req.as_ref(), rendering) {
        write_rendering(&ctx.files, request, &rendering)?;
        emit_rendering(&ctx.out, request, rendering);
    }
    Ok(())
}

/// `fa jet [--known-at HEAD|<seq>] [--effective-through YYYY-MM-DD]
/// [--budget <units>]` (plan §15.3 Forensics, §11.2 journal-entry tests):
/// every registered `jet.*` procedure at its registered defaults, at one
/// coordinate.
pub(super) fn jet_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if let Some(selection) = super::FiscalSelection::parse(args, "--known-at")? {
        return fiscal_family(ctx, args, selection, fa::fiscal_audit::FiscalFamily::Jet);
    }
    procedure_family(
        ctx,
        args,
        "jet",
        "fa jet [--known-at HEAD|<seq>] [--effective-through YYYY-MM-DD] --json",
    )
}

/// `fa benford [--scope <account type>] [--known-at HEAD|<seq>]
/// [--budget <units>]` (plan §15.3 Forensics, §11.3 digit tests, §15.6): the
/// registered first-digit, second-digit and first-two-digits tests at their
/// registered defaults, over every posting, or with `--scope` over the legs
/// of one registered account type (their `account_type` parameter).
pub(super) fn benford_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "fa benford [--scope assets|liabilities|equity|revenue|expenses] [--known-at HEAD|<seq>] --json";
    let fiscal = super::FiscalSelection::parse(args, "--known-at")?;
    let Some(scope) = args.flag("--scope") else {
        if let Some(selection) = fiscal {
            return fiscal_family(
                ctx,
                args,
                selection,
                fa::fiscal_audit::FiscalFamily::Benford(None),
            );
        }
        return procedure_family(ctx, args, "benford", FIX);
    };
    if args.flag_all("--scope").len() > 1 || args.flag("--param").is_some() {
        return Err(usage(
            "fa benford takes one --scope, and the scope is its only parameter",
            FIX,
        ));
    }
    // Plan §15.6 `fa benford --scope expenses`: every digit test over the
    // legs of one registered account type (the procedures' `account_type`).
    let tag = fa_model::AccountType::ALL
        .iter()
        .find(|(_, name, ..)| {
            let name = name.to_ascii_lowercase();
            let plural = match name.strip_suffix('y') {
                Some(stem) if name != "equity" => format!("{stem}ies"),
                _ => format!("{name}s"),
            };
            scope == name || scope == plural
        })
        .map(|(tag, ..)| *tag)
        .ok_or_else(|| {
            usage(
                format!("--scope {scope} names no registered account type"),
                FIX,
            )
        })?;
    if let Some(selection) = fiscal {
        return fiscal_family(
            ctx,
            args,
            selection,
            fa::fiscal_audit::FiscalFamily::Benford(Some(fa_model::AccountType(tag))),
        );
    }
    let mut scoped = args.clone();
    scoped.flags.remove("--scope");
    scoped
        .flags
        .insert("--param".into(), vec![format!("account_type={tag}")]);
    procedure_family(ctx, &scoped, "benford", FIX)
}

fn work_budget(args: &Args) -> Result<Option<u64>, Fail> {
    args.flag("--budget")
        .map(|text| {
            text.parse::<u64>().ok().filter(|b| *b > 0).ok_or_else(|| {
                usage(
                    format!("--budget `{text}` is not a positive count of work units"),
                    "--budget 1000000 (work units: entries, legs and comparisons)",
                )
            })
        })
        .transpose()
}

/// How many test schemes `--power` plants, and the seed they are drawn from.
/// A certificate has no place for the measurement, so the two do not combine.
fn power_request(
    args: &Args,
    sub: Option<&str>,
    certify: bool,
) -> Result<Option<fa_lantern::PowerRequest>, Fail> {
    const EXAMPLE: &str = "fa procedure run jet.round_amounts --power 40 --power-seed 7 --json";
    for flag in ["--power", "--power-seed"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("procedure run takes only one {flag}"),
                EXAMPLE,
            ));
        }
    }
    let seed = args.flag("--power-seed");
    let Some(power) = args.flag("--power") else {
        return match seed {
            None => Ok(None),
            Some(_) => Err(usage(
                "--power-seed chooses the schemes --power plants; give both",
                EXAMPLE,
            )),
        };
    };
    if sub != Some("run") {
        return Err(usage("--power applies to a run", EXAMPLE));
    }
    if certify {
        return Err(usage(
            "a procedure certificate does not record --power",
            "run once with --certify, and once with --power",
        ));
    }
    let max = fa_lantern::MAX_POWER_TRIALS;
    let trials = power
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=max).contains(n))
        .ok_or_else(|| {
            usage(
                format!("--power `{power}` is not a number of test schemes from 1 to {max}"),
                EXAMPLE,
            )
        })?;
    let seed = match seed {
        None => 0,
        Some(text) => text.parse::<u64>().map_err(|_| {
            usage(
                format!("--power-seed `{text}` is not a whole number from 0"),
                EXAMPLE,
            )
        })?,
    };
    Ok(Some(fa_lantern::PowerRequest { trials, seed }))
}

/// What planting test schemes showed: the sentence human mode prints, and the
/// event's `power`.
fn power_json(
    report: &fa_lantern::SeededPowerReport,
    units: &fa_money::UnitRegistry,
) -> Result<(String, Json), Fail> {
    let count = |n: u32| Json::Int(i128::from(n));
    let summary = report.human_summary();
    let mut schemes = Vec::with_capacity(report.trials.len());
    for trial in &report.trials {
        schemes.push(obj(vec![
            ("trial", count(trial.trial)),
            ("size", s(trial.bucket.label())),
            ("amount", s(super::render_amount(trial.amount, units)?)),
            (
                "entries",
                Json::Arr(
                    trial
                        .planted_digests
                        .iter()
                        .map(|digest| s(hex(digest)))
                        .collect(),
                ),
            ),
            ("found", Json::Bool(trial.detected)),
        ]));
    }
    let json = obj(vec![
        ("measured", Json::Bool(report.measured)),
        (
            "reason",
            report.unmeasured_reason.as_ref().map_or(Json::Null, s),
        ),
        ("claim", s(report.claim.name())),
        ("seed", s(report.seed.to_string())),
        ("summary", s(&summary)),
        (
            "sizes",
            Json::Arr(
                report
                    .buckets
                    .iter()
                    .map(|bucket| {
                        obj(vec![
                            ("size", s(bucket.bucket.label())),
                            ("unit", s(&bucket.unit_code)),
                            ("planted", count(bucket.planted)),
                            ("found", count(bucket.detected)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("schemes", Json::Arr(schemes)),
    ]);
    Ok((summary, json))
}

fn fiscal_family(
    ctx: &mut Ctx<'_>,
    args: &Args,
    selection: super::FiscalSelection,
    family: fa::fiscal_audit::FiscalFamily,
) -> Result<(), Fail> {
    if args.positional.len() != 1 {
        return Err(usage(
            "unexpected fiscal family argument",
            "use --period FY2025 --known-at <seq>",
        ));
    }
    let budget = work_budget(args)?;
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let at = selection.request.known_at;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        book.read_scope(who, &cap)??.admit_whole_book(Some(at))??;
        Ok(())
    })?;
    let batch = book.fiscal_procedures(&cap, &selection.request, family, budget)??;
    ctx.out.at_prefix(&book, at);
    selection.emit(&ctx.out, &batch.scope, &batch.population)?;
    let mut ran = Vec::new();
    let mut untested = Untested::default();
    for run in &batch.runs {
        emit_run(
            &ctx.out,
            run,
            &fa_lantern::ProcedureDetail::None,
            None,
            None,
        );
        ran.push(s(&run.procedure));
        untested.note(run.require_tested());
    }
    let refused = batch
        .refused
        .iter()
        .map(|(id, error)| refusal_row(id, error))
        .collect();
    emit_family(&ctx.out, &args.positional[0], ran, &untested, refused);
    untested.refuse_if_required(args)
}

fn refusal_row(id: &str, error: &fa_lantern::LanternError) -> Json {
    obj(vec![
        ("procedure", s(id)),
        ("message", s(error.to_string())),
        ("fix", error.fix_hint().map_or(Json::Null, s)),
    ])
}

/// Run every registered procedure of `family` in registry order, each
/// reported as `fa procedure run` reports it, then a `procedure_family`
/// summary. A procedure this book cannot run (an account role no account
/// holds, or a declared input) is listed as refused with its fix, and the
/// rest still run; any other failure stops the run. A date reaches only the
/// procedures that take one. A pure read: `fa finding record <id>` retains
/// one run.
fn procedure_family(ctx: &mut Ctx<'_>, args: &Args, family: &str, fix: &str) -> Result<(), Fail> {
    if args.positional.len() != 1 {
        return Err(usage(
            format!("fa {family} takes no positional argument"),
            fix,
        ));
    }
    let procedures = fa_registry::procedures::Procedures::embedded()
        .map_err(|e| usage(e.to_string(), "fa procedure list --json"))?;
    let prefix = format!("{family}.");
    let members: Vec<_> = procedures
        .rows
        .iter()
        .filter(|row| row.id.starts_with(&prefix))
        .collect();
    let mut ran = Vec::new();
    let mut untested = Untested::default();
    let mut refused = Vec::new();
    for row in members {
        let mut run = args.clone();
        run.positional = vec!["procedure".into(), "run".into(), row.id.clone()];
        if matches!(
            row.effective_through,
            fa_registry::procedures::EffectiveThrough::NotTaken
        ) {
            run.flags.remove("--effective-through");
        }
        match procedure_command(ctx, &run) {
            Ok(tested) => {
                ran.push(s(&row.id));
                untested.note(tested);
            }
            Err(Fail::Book(BookError::Lantern(
                error @ (fa_lantern::LanternError::RoleUnassigned { .. }
                | fa_lantern::LanternError::Parameter { .. }),
            ))) => refused.push(refusal_row(&row.id, &error)),
            Err(other) => return Err(other),
        }
    }
    emit_family(&ctx.out, family, ran, &untested, refused);
    untested.refuse_if_required(args)
}

fn emit_family(
    out: &super::Out,
    family: &str,
    ran: Vec<Json>,
    untested: &Untested,
    refused: Vec<Json>,
) {
    let human = format!(
        "fa {family}: {} procedure(s) ran, {} of them with nothing to test, {} refused",
        ran.len(),
        untested.procedures.len(),
        refused.len()
    );
    out.event(
        "procedure_family",
        vec![
            ("family", s(family)),
            ("ran", Json::Arr(ran)),
            (
                "not_tested",
                Json::Arr(untested.procedures.iter().map(s).collect()),
            ),
            ("refused", Json::Arr(refused)),
        ],
        &human,
    );
}

fn liquidity_summary(out: &super::Out, scope: &fa_lantern::solvency::UnitCashFlowSolvency) -> Json {
    use fa_lantern::solvency::SameDayOrder;
    let unit = scope.unit_id;
    let envelope = &scope.liquidity_envelope;
    let ordering = match envelope.ordering {
        SameDayOrder::ConservativeOutflowsFirst => "conservative_outflows_first",
        SameDayOrder::EndOfDayNet => "end_of_day_net",
    };
    let trigger = envelope.triggering_obligation_oid.map(|oid| hex(&oid.0));
    let entity = scope.entity.map(|vid| format!("{:032x}", vid.0));
    let installment = scope.triggering_installment;
    if !out.json {
        out.line(format!(
            "Unit {unit}, entity {}, {} through {}, {ordering}, first breach {}, peak deficit {}, minimum headroom {} (mantissas), triggering obligation {}",
            entity.as_deref().unwrap_or("unassigned"),
            envelope.as_of.render(), envelope.horizon_end.render(),
            envelope.first_breach_date.map_or_else(|| "none".into(), |d| d.render()),
            envelope.peak_deficit_mantissa, envelope.min_headroom_mantissa,
            trigger.as_deref().unwrap_or("none"),
        ));
        if let Some((entry, ordinal, due, remaining)) = installment {
            out.line(format!(
                "  Entry E:{:032x} leg {ordinal} due {} with {remaining} remaining (mantissa)",
                entry.0,
                due.render()
            ));
        }
    }
    let day = |d: DateDay| Json::Int(i128::from(d.0));
    obj(vec![
        ("unit", Json::Int(i128::from(unit))),
        ("entity", entity.map_or(Json::Null, s)),
        (
            "first_breach_date",
            envelope
                .first_breach_date
                .map_or(Json::Null, |d| s(d.render())),
        ),
        ("as_of_day", day(envelope.as_of)),
        ("horizon_end_day", day(envelope.horizon_end)),
        ("ordering", s(ordering)),
        (
            "initial_cash_mantissa",
            s(envelope.initial_cash.to_string()),
        ),
        (
            "first_breach_day",
            envelope.first_breach_date.map_or(Json::Null, day),
        ),
        (
            "min_headroom_mantissa",
            s(envelope.min_headroom_mantissa.to_string()),
        ),
        (
            "peak_deficit_mantissa",
            s(envelope.peak_deficit_mantissa.to_string()),
        ),
        ("triggering_obligation_oid", trigger.map_or(Json::Null, s)),
        (
            "triggering_entry",
            installment.map_or(Json::Null, |(id, ..)| s(format!("{:032x}", id.0))),
        ),
        (
            "triggering_ordinal",
            installment.map_or(Json::Null, |(_, i, ..)| Json::Int(i128::from(i))),
        ),
        (
            "triggering_due_date",
            installment.map_or(Json::Null, |(_, _, due, _)| s(due.render())),
        ),
        (
            "triggering_amount_mantissa",
            installment.map_or(Json::Null, |(_, _, _, amount)| s(amount.to_string())),
        ),
        ("point_count", Json::Int(envelope.points.len() as i128)),
        ("certificate_digest", s(hex(&envelope.certificate_digest))),
        ("legal_insolvency", s("not_judged")),
    ])
}

/// What a run tested: its outcome, the records it had by kind, and for a run
/// that tested nothing or only a part, why and what to add. Null for a run
/// from a certificate issued before runs stated it.
pub(crate) fn coverage_json(run: &fa_lantern::ProcedureRun) -> Json {
    use fa_lantern::coverage::CoverageOutcome;
    let Some(coverage) = &run.coverage else {
        return Json::Null;
    };
    let count = |n: u64| Json::Int(i128::from(n));
    let (missing, limits) = match &coverage.outcome {
        CoverageOutcome::Tested => (&[][..], &[][..]),
        CoverageOutcome::NotTested { missing } => (missing.as_slice(), &[][..]),
        CoverageOutcome::PartlyTested { missing, limits } => {
            (missing.as_slice(), limits.as_slice())
        }
    };
    obj(vec![
        ("outcome", s(coverage.label())),
        ("summary", coverage.human_summary().map_or(Json::Null, s)),
        (
            "examined",
            Json::Arr(
                coverage
                    .examined
                    .iter()
                    .map(|(kind, n)| obj(vec![("kind", s(kind.as_str())), ("count", count(*n))]))
                    .collect(),
            ),
        ),
        (
            "missing",
            Json::Arr(
                missing
                    .iter()
                    .map(|gap| {
                        obj(vec![
                            ("kind", s(gap.kind.as_str())),
                            ("required", count(gap.required)),
                            ("observed", count(gap.observed)),
                            ("message", s(&gap.message)),
                            ("add_command", s(&gap.add_command)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("limits", Json::Arr(limits.iter().map(s).collect())),
    ])
}

/// The members of a family that had nothing to test, with what they lack.
#[derive(Default)]
struct Untested {
    procedures: Vec<String>,
    missing: Vec<String>,
    add: Vec<String>,
}

impl Untested {
    /// Note `outcome`, a run's [`fa_lantern::ProcedureRun::require_tested`].
    fn note(&mut self, outcome: Result<(), fa_lantern::LanternError>) {
        if let Err(fa_lantern::LanternError::NotTested {
            procedures,
            missing,
            add,
        }) = outcome
        {
            self.procedures.extend(procedures);
            for (all, new) in [(&mut self.missing, missing), (&mut self.add, add)] {
                for one in new {
                    if !all.contains(&one) {
                        all.push(one);
                    }
                }
            }
        }
    }

    /// With `--require-tested`, refuse (exit 3) once every run is reported.
    fn refuse_if_required(self, args: &Args) -> Result<(), Fail> {
        if !args.switch(REQUIRE_TESTED) || self.procedures.is_empty() {
            return Ok(());
        }
        Err(BookError::Lantern(fa_lantern::LanternError::NotTested {
            procedures: self.procedures,
            missing: self.missing,
            add: self.add,
        })
        .into())
    }
}

pub(crate) fn emit_run(
    out: &super::Out,
    run: &fa_lantern::ProcedureRun,
    detail: &fa_lantern::ProcedureDetail,
    digest: Option<&str>,
    power: Option<(String, Json)>,
) {
    // Human mode prints one finding per line; robot mode carries
    // them in the event alone (stdout is one JSON object a line).
    for f in run.findings.iter().filter(|_| !out.json) {
        out.line(finding_text(&run.procedure, f));
    }
    let human = match &run.coverage {
        Some(cov) if cov.is_not_tested() => {
            let summary = cov
                .human_summary()
                .unwrap_or_else(|| "Nothing was tested.".to_string());
            format!("{}: {summary}", run.procedure)
        }
        Some(cov) if cov.is_partly_tested() => {
            if !out.json
                && let Some(summary) = cov.human_summary()
            {
                out.line(summary);
            }
            format!(
                "{}: {} finding(s) over {} entries (partly tested)",
                run.procedure,
                run.findings.len(),
                run.population
            )
        }
        None => {
            if !out.json {
                out.line("coverage not recorded");
            }
            format!(
                "{}: {} finding(s) over {} entries",
                run.procedure,
                run.findings.len(),
                run.population
            )
        }
        Some(_) => format!(
            "{}: {} finding(s) over {} entries",
            run.procedure,
            run.findings.len(),
            run.population
        ),
    };
    if !out.json {
        out.line(run.calibration.human_line());
        if let Some((summary, _)) = &power {
            out.line(summary);
        }
        if run.decision_card.version == fa_policy::DECISION_CARD_VERSION_V1
            && run.decision_card.chosen.action == fa_policy::CALIBRATED_ACTION_NAME
        {
            out.line(
                "note: retained v1 decision-card label `split_conformal_calibrated` did not reflect split-conformal calibration",
            );
        }
    }
    let mut fields = vec![
        ("procedure", s(&run.procedure)),
        ("version", Json::Int(i128::from(run.version))),
        ("claim", s(run.claim.name())),
        ("evidence", s(&run.evidence)),
        ("known_at", Json::Int(i128::from(run.coordinate.known_at.0))),
        (
            "effective_through",
            run.coordinate
                .effective_through
                .map_or(Json::Null, |d| s(d.render())),
        ),
        (
            "parameters",
            Json::Arr(
                run.parameters
                    .iter()
                    .map(|(k, v)| obj(vec![("name", s(k.as_str())), ("value", Json::Int(*v))]))
                    .collect(),
            ),
        ),
        (
            "inputs",
            Json::Arr(
                run.inputs
                    .iter()
                    .map(|(k, v)| obj(vec![("name", s(k.as_str())), ("value", s(v.as_str()))]))
                    .collect(),
            ),
        ),
        ("parameters_digest", s(hex(&run.parameters_digest))),
        ("inputs_digest", s(hex(&run.inputs_digest))),
        ("population", Json::Int(i128::from(run.population))),
        ("coverage", coverage_json(run)),
        ("calibration", s(run.calibration.human_line())),
        ("power", power.map_or(Json::Null, |(_, json)| json)),
        (
            "work",
            obj(vec![
                ("entries", Json::Int(i128::from(run.work.entries))),
                ("legs", Json::Int(i128::from(run.work.legs))),
                ("comparisons", Json::Int(i128::from(run.work.comparisons))),
            ]),
        ),
        (
            "findings",
            Json::Arr(run.findings.iter().map(finding_json).collect()),
        ),
        ("finding_count", Json::Int(run.findings.len() as i128)),
        ("findings_digest", s(hex(&run.findings_digest))),
    ];
    let rows = match detail {
        fa_lantern::ProcedureDetail::ScheduledCashFlow(scopes) => Json::Arr(
            scopes
                .values()
                .map(|scope| liquidity_summary(out, scope))
                .collect(),
        ),
        fa_lantern::ProcedureDetail::PayrollGhost(ghost) => {
            if !out.json && run.coverage.is_none() {
                for (signal, reason) in &ghost.untested_signals {
                    out.line(format!("not tested ({signal}): {reason}"));
                }
            }
            Json::Null
        }
        fa_lantern::ProcedureDetail::None => {
            if !out.json && run.procedure == fa_lantern::cutoff::SolvencyCashFlowTest::ID {
                out.line("Unscheduled book screen. No contractual breach date is available.");
            }
            Json::Null
        }
    };
    fields.push(("liquidity_envelopes", rows));
    out.event_with_certificate("procedure_run", fields, &human, digest);
}

/// `fa procedure list`, `fa procedure run <id>`, and `fa procedure calibrate`:
/// Lantern's registered procedures over the book's trunk, a pure read
/// (plan §11; FA-INV-04: a finding is derived, never authoritative).
pub(crate) fn procedure_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let mut untested = Untested::default();
    untested.note(procedure_command(ctx, args)?);
    untested.refuse_if_required(args)
}

/// Turns a run that had nothing to test into exit 3, for scripts.
const REQUIRE_TESTED: &str = "--require-tested";

/// The command, and whether the procedure it ran had anything to test.
fn procedure_command(
    ctx: &mut Ctx<'_>,
    args: &Args,
) -> Result<Result<(), fa_lantern::LanternError>, Fail> {
    let out = &ctx.out;
    let sub = args.positional.get(1).map(String::as_str);
    if args.switch(REQUIRE_TESTED) && sub != Some("run") {
        return Err(usage(
            "--require-tested applies to a run",
            "fa procedure run jet.round_amounts --require-tested --json",
        ));
    }
    let example = "fa procedure run jet.round_amounts --book <dir> --json";
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    if certify && sub != Some("run") {
        return Err(usage(
            "procedure certificates require a run",
            "fa procedure run jet.round_amounts --certify --json",
        ));
    }
    if args.flag_all("--certificate-out").len() > 1
        || args
            .flag("--certificate-out")
            .is_some_and(|path| path.is_empty() || path == "-")
    {
        return Err(usage(
            "--certificate-out requires exactly one new file path",
            "fa procedure run jet.round_amounts --certificate-out run.cert --json",
        ));
    }
    if sub == Some("run")
        && args
            .positional
            .get(2)
            .is_some_and(|id| id == filing_tieout::PROCEDURE)
    {
        if let Some(extra) = args.positional.get(3) {
            return Err(usage(format!("unexpected argument `{extra}`"), example));
        }
        return filing_tieout::run(ctx, args).map(Ok);
    }
    for flag in filing_tieout::FLAGS {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!(
                    "{flag} applies to `procedure run {}`",
                    filing_tieout::PROCEDURE
                ),
                filing_tieout::EXAMPLE,
            ));
        }
    }
    if args.flag("--output").is_some() && sub != Some("calibrate") {
        return Err(usage(
            "--output applies to `procedure calibrate`",
            "fa procedure calibrate jet.round_amounts --parameter round_power --file cal.json --output card.bin --json",
        ));
    }
    if args.flag_all("--output").len() > 1
        || args
            .flag("--output")
            .is_some_and(|path| path.is_empty() || path == "-")
    {
        return Err(usage(
            "--output requires exactly one new file path",
            "fa procedure calibrate jet.round_amounts --parameter round_power --file cal.json --output card.bin --json",
        ));
    }
    if args.flag("--threshold-card").is_some() && sub != Some("run") {
        return Err(usage(
            "--threshold-card applies to `procedure run`",
            "fa procedure run jet.round_amounts --threshold-card <64-hex oid> --json",
        ));
    }
    if args.flag_all("--threshold-card").len() > 1
        || args.flag("--threshold-card").is_some_and(str::is_empty)
    {
        return Err(usage(
            "--threshold-card requires one retained document oid",
            "fa procedure run jet.round_amounts --threshold-card <64-hex oid> --json",
        ));
    }
    let power = power_request(args, sub, certify)?;
    if args.flag("--threshold-card").is_some() && power.is_some() {
        return Err(usage(
            "--power does not combine with --threshold-card",
            "run once with --threshold-card, and once with --power",
        ));
    }
    match sub {
        Some("list") => {
            if let Some(extra) = args.positional.get(2) {
                return Err(usage(
                    format!("unexpected argument `{extra}`"),
                    "fa procedure list --json",
                ));
            }
            let rows = fa_lantern::catalog::registered().map_err(lantern_usage)?;
            let calibration = fa_lantern::catalog::calibration().map_err(lantern_usage)?;
            // Human mode lists one procedure per line; robot mode carries the
            // same rows in the event alone (stdout is one JSON object a line).
            for row in rows.iter().filter(|_| !out.json) {
                let measured = calibration.row(&row.id).map_or(String::new(), |m| {
                    format!(
                        " [on fa-gen synthetic corpora, {} seeds: recall {} ({}-{}), precision {} ({}-{}), 95% Wilson; not a field estimate]",
                        calibration.seeds,
                        bps_percent(m.recall_bps),
                        bps_percent(m.recall_lower_bps),
                        bps_percent(m.recall_upper_bps),
                        bps_percent(m.precision_bps),
                        bps_percent(m.precision_lower_bps),
                        bps_percent(m.precision_upper_bps),
                    )
                });
                out.line(format!(
                    "{} v{} {} {}{measured}",
                    row.id,
                    row.version,
                    row.claim.name(),
                    row.summary
                ));
            }
            out.event(
                "procedure_list",
                vec![
                    (
                        "procedures",
                        Json::Arr(
                            rows.iter()
                                .map(|row| procedure_row_json(row, &calibration))
                                .collect(),
                        ),
                    ),
                    ("count", Json::Int(rows.len() as i128)),
                ],
                &format!("{} registered procedure(s)", rows.len()),
            );
            Ok(Ok(()))
        }
        Some("run") => {
            let selector = args
                .positional
                .get(2)
                .ok_or_else(|| usage("procedure run needs a procedure id", example))?;
            let (id, version) = procedure_selector(selector)?;
            if let Some(extra) = args.positional.get(3) {
                return Err(usage(format!("unexpected argument `{extra}`"), example));
            }
            for flag in ["--effective-through", "--account", "--source", "--budget"] {
                if args.flag_all(flag).len() > 1 {
                    return Err(usage(
                        format!("procedure run takes only one {flag}"),
                        example,
                    ));
                }
            }
            let mut params = procedure_parameters(args, id, version)?;
            let threshold_card_oid = args
                .flag("--threshold-card")
                .map(|raw| document::hex32(raw, "--threshold-card").map(fa_model::Oid))
                .transpose()?;
            let explicit_param_names: std::collections::BTreeSet<&str> = args
                .flag_all("--param")
                .iter()
                .filter_map(|assignment| assignment.split_once('=').map(|(name, _)| name.trim()))
                .collect();
            let effective_through = match args.flag("--effective-through") {
                None => None,
                Some(d) => Some(DateDay::parse(d).map_err(|e| {
                    usage(
                        format!("--effective-through `{d}`: {e:?}"),
                        "--effective-through YYYY-MM-DD",
                    )
                })?),
            };
            refuse_untaken_date(selector, effective_through)?;
            // The run's work budget (fa-1tvm): the procedure stops at the
            // first charge past it, and the run is refused with exit 3 and
            // no finding.
            let budget = work_budget(args)?;
            let who = ctx.principal(args);
            let bank = matches!(id, "recon.bank_statement_drift" | "graph.kiting");
            // Declaration reconciliation validates retained pair and reversal
            // history even for an uncertified historical read. Use the same
            // admitted history preparation as its certified counterpart.
            let protected_cap = if certify || bank || id == "recon.intercompany" {
                let cap = ctx.capability(
                    args,
                    if certify {
                        &["read", "produce"]
                    } else {
                        &["read"]
                    },
                )?;
                let mut ops = vec![fa_policy::Op::Read];
                if certify {
                    ops.push(fa_policy::Op::Produce);
                }
                if bank {
                    ops.push(fa_policy::Op::Reconcile);
                }
                if id == "graph.kiting" {
                    ops.push(fa_policy::Op::Privileged);
                }
                for op in ops {
                    fa_policy::require(&cap, op, "reading or certifying a procedure")
                        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                }
                if certify {
                    fa_policy::admit_direct_write(&cap)
                        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                }
                fa_policy::reach(&cap, &fa_policy::Reach::whole_book(true), None)
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                Some(cap)
            } else {
                None
            };
            let read_cap = match &protected_cap {
                Some(cap) => cap.clone(),
                None => ctx.capability(args, &["read"])?,
            };
            let mut resolved_known_at = None;
            let mut book = ctx.books.open_admitted_unstamped(args, |book| {
                let scope = book.read_scope(who, &read_cap)??;
                let (at, requested_utc_ns) = known_at_read_flag(args, book, out, &read_cap)?;
                if requested_utc_ns.is_some() {
                    return Err(usage(
                        "procedures run at a recorded sequence, not at an instant",
                        "--known-at HEAD or --known-at <commit sequence>",
                    ));
                }
                let _ = scope.admit_whole_book(at)??;
                if let Some(seq) = at
                    && let super::RecordedSeqCheck::BeyondHead(head) =
                        super::check_recorded_seq_not_future(book, &read_cap, seq)?
                {
                    let (msg, fix) = match head {
                        Some(head) => (
                            format!(
                                "report prefix {} exceeds the current head {}",
                                seq.0, head.0
                            ),
                            format!("select a recorded sequence at or before {}", head.0),
                        ),
                        None => (
                            format!("report prefix {} exceeds the current head", seq.0),
                            "select a recorded sequence at or before the current head".to_string(),
                        ),
                    };
                    return Err(Fail::Refusal(fa_journal::Refusal::new(
                        fa_journal::refusal::code::STRUCTURE,
                        fa_journal::exit::USAGE,
                        msg,
                        "plan §7.1 / §13.6 (reports select one retained prefix)",
                        fix,
                    )));
                }
                resolved_known_at = Some(at);
                Ok(())
            })?;
            let known_at = resolved_known_at.flatten();
            if let Some(seq) = known_at {
                out.at_prefix(&book, seq);
            } else {
                out.at_book(&book)?;
            }
            let inputs = fa_lantern::catalog::Inputs {
                account: args
                    .flag("--account")
                    .map(|code| account_vid(book.context().book_id, code)),
                source: args
                    .flag("--source")
                    .map(|text| parse_vid(text.strip_prefix("E:").unwrap_or(text), "--source"))
                    .transpose()?,
            };
            let threshold_card = match threshold_card_oid {
                Some(oid) => {
                    let row = match version {
                        Some(v) => fa_lantern::bind_version(id, v),
                        None => fa_lantern::bind(id),
                    }
                    .map_err(lantern_usage)?;
                    let (card_kind, card) =
                        book.read_threshold_card_document(&read_cap, &oid, known_at)??;
                    if card.procedure_id != row.id {
                        return Err(usage(
                            format!(
                                "threshold card is for `{}` but this run is for `{}`",
                                card.procedure_id, row.id
                            ),
                            "cite a threshold card calibrated for this exact procedure id and version",
                        ));
                    }
                    if card.procedure_version != row.version {
                        return Err(usage(
                            format!(
                                "threshold card is for `{}@{}` but this run is `{}@{}`",
                                row.id, card.procedure_version, row.id, row.version
                            ),
                            "calibrate a threshold card for the exact procedure version being run",
                        ));
                    }
                    if explicit_param_names.contains(card.parameter_name.as_str()) {
                        let given = params.get(&card.parameter_name).map_err(lantern_usage)?;
                        if given != card.selected_threshold {
                            return Err(usage(
                                format!(
                                    "--param {}={given} conflicts with threshold card's calibrated threshold {}",
                                    card.parameter_name, card.selected_threshold
                                ),
                                "omit --param for the calibrated parameter or pass the threshold card's selected threshold",
                            ));
                        }
                    } else {
                        params = params
                            .set(&card.parameter_name, card.selected_threshold)
                            .map_err(lantern_usage)?;
                    }
                    Some((card_kind, card))
                }
                None => None,
            };
            let mut measured = None;
            let (run, detail, artifact) = if let Some(cap) = &protected_cap {
                let request = fa::ProcedureRequest {
                    procedure: id.to_string(),
                    version,
                    parameters: params,
                    inputs,
                    known_at,
                    effective_through,
                    budget,
                };
                if certify {
                    let certified = book.certify_procedure_with_history_and_threshold_card(
                        who,
                        cap,
                        &request,
                        threshold_card.as_ref().map(|(kind, card)| (*kind, card)),
                    )??;
                    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
                    (certified.report, certified.detail, Some(artifact))
                } else {
                    (
                        book.run_procedure_with_history_and_threshold_card(
                            who,
                            cap,
                            &request,
                            threshold_card.as_ref().map(|(_, card)| card),
                        )??,
                        fa_lantern::ProcedureDetail::None,
                        None,
                    )
                }
            } else {
                let built = match version {
                    Some(version) => {
                        fa_lantern::catalog::build_version(id, version, params, inputs)
                    }
                    None => fa_lantern::catalog::build(id, params, inputs),
                }
                .map_err(lantern_usage)?;
                if let Some((_, card)) = &threshold_card {
                    let (run, detail) = book.run_procedure_with_threshold_card(
                        &read_cap,
                        built.as_ref(),
                        known_at,
                        effective_through,
                        budget,
                        card,
                    )??;
                    (run, detail, None)
                } else if id == fa_lantern::cutoff::SolvencyCashFlowTest::ID {
                    let (run, detail) = book.run_procedure_detailed(
                        &read_cap,
                        built.as_ref(),
                        known_at,
                        effective_through,
                        budget,
                    )??;
                    (run, detail, None)
                } else if let Some(power) = power.filter(|_| fa_lantern::has_planter(id)) {
                    let (run, report) = book.run_procedure_with_power(
                        &read_cap,
                        built.as_ref(),
                        known_at,
                        effective_through,
                        budget,
                        power,
                    )??;
                    measured = Some(report);
                    (run, fa_lantern::ProcedureDetail::None, None)
                } else {
                    (
                        book.run_procedure(
                            &read_cap,
                            built.as_ref(),
                            known_at,
                            effective_through,
                            budget,
                        )??,
                        fa_lantern::ProcedureDetail::None,
                        None,
                    )
                }
            };
            let retained = artifact
                .as_ref()
                .zip(protected_cap.as_ref())
                .map(|(artifact, cap)| {
                    notary::retain_report_artifact(&mut book, &ctx.files, args, artifact, cap)
                })
                .transpose()?;
            let digest = artifact.as_ref().map(|artifact| hex(artifact.digest()));
            out.known_at(run.coordinate.known_at);
            out.effective(
                run.coordinate
                    .effective_through
                    .map_or_else(|| "all".into(), |day| format!("through:{}", day.render())),
            );
            let power = measured
                .or_else(|| {
                    let power = power?;
                    Some(fa_lantern::SeededPowerReport::without_planter(
                        &run, power.seed,
                    ))
                })
                .map(|report| power_json(&report, &book.context().units))
                .transpose()?;
            emit_run(out, &run, &detail, digest.as_deref(), power);
            if let (Some(artifact), Some((bytes, retained))) = (artifact.as_ref(), retained) {
                notary::emit_report_artifact(
                    out,
                    args,
                    artifact,
                    "fa:procedure-output:v2",
                    &bytes,
                    &retained,
                );
            }
            Ok(run.require_tested())
        }
        Some("calibrate") => {
            const CAL_EXAMPLE: &str = "fa procedure calibrate <procedure_id[@version]> --parameter <name> --file <calibration.json|-> [--alpha-bps 500] [--delta-bps 500] [--policy-epoch <64-hex>] [--output <new-card-file>] --book <dir> --json";
            let selector = args
                .positional
                .get(2)
                .ok_or_else(|| usage("procedure calibrate needs a procedure id", CAL_EXAMPLE))?;
            let (id, version) = procedure_selector(selector)?;
            if let Some(extra) = args.positional.get(3) {
                return Err(usage(format!("unexpected argument `{extra}`"), CAL_EXAMPLE));
            }
            let card_out = args.flag("--output");
            if let Some(path) = card_out
                && ctx.files.resolve(path).exists()
            {
                return Err(usage(
                    format!("cannot create threshold card file {path}: file already exists"),
                    "choose a new --output path; an existing file is never overwritten",
                ));
            }
            let param_name = args.require("--parameter", "<parameter_name>")?;
            let file_path = args.require("--file", "<calibration.json|->")?;
            let alpha_bps: u32 = match args.flag("--alpha-bps") {
                Some(raw) => raw.parse::<u32>().map_err(|_| {
                    usage(
                        format!("--alpha-bps `{raw}` is not an integer in 1..=9999"),
                        CAL_EXAMPLE,
                    )
                })?,
                None => 500,
            };
            let delta_bps: u32 = match args.flag("--delta-bps") {
                Some(raw) => raw.parse::<u32>().map_err(|_| {
                    usage(
                        format!("--delta-bps `{raw}` is not an integer in 1..=9999"),
                        CAL_EXAMPLE,
                    )
                })?,
                None => 500,
            };
            let requested_epoch = match args.flag("--policy-epoch") {
                Some(raw) => Some(document::hex32(raw, "--policy-epoch")?),
                None => None,
            };
            let capability = ctx.capability(args, &["read"])?;
            let files = &ctx.files;
            let mut parsed_doc = None;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(book, &capability, &[], "calibrating a procedure threshold")?;
                parsed_doc = Some(parse_json(file_path, &files.read_text(file_path)?)?);
                Ok(())
            })?;
            let json_doc = parsed_doc.ok_or_else(|| {
                Fail::Internal("calibration input JSON missing after admission".into())
            })?;
            let Json::Obj(fields) = &json_doc else {
                return Err(usage(
                    format!(
                        "{file_path} must be a JSON object with `clean_scores` and `labeled_items`"
                    ),
                    CAL_EXAMPLE,
                ));
            };
            for (k, _) in fields {
                if !matches!(
                    k.as_str(),
                    "clean_scores"
                        | "labeled_items"
                        | "candidate_thresholds"
                        | "calibration_entries"
                        | "ebh_hypotheses"
                        | "fdr_alpha_bps"
                ) {
                    return Err(usage(
                        format!("unknown field `{k}` in calibration input"),
                        "allowed fields: clean_scores, labeled_items, candidate_thresholds, calibration_entries, ebh_hypotheses, fdr_alpha_bps",
                    ));
                }
            }
            let clean_arr = fields
                .iter()
                .find(|(k, _)| k == "clean_scores")
                .and_then(|(_, v)| match v {
                    Json::Arr(items) => Some(items),
                    _ => None,
                })
                .ok_or_else(|| {
                    usage(
                        "`clean_scores` must be a non-empty array of integers",
                        CAL_EXAMPLE,
                    )
                })?;
            let mut clean_scores = Vec::with_capacity(clean_arr.len());
            for item in clean_arr {
                let Json::Int(v) = item else {
                    return Err(usage(
                        "`clean_scores` elements must be exact integers",
                        CAL_EXAMPLE,
                    ));
                };
                clean_scores.push(*v);
            }
            let labeled_arr = fields
                .iter()
                .find(|(k, _)| k == "labeled_items")
                .and_then(|(_, v)| match v {
                    Json::Arr(items) => Some(items),
                    _ => None,
                })
                .ok_or_else(|| {
                    usage(
                        "`labeled_items` must be an array of `{\"score\": <int>, \"anomaly\": <bool>}` objects",
                        CAL_EXAMPLE,
                    )
                })?;
            let mut labeled_items = Vec::with_capacity(labeled_arr.len());
            for item in labeled_arr {
                let Json::Obj(item_fields) = item else {
                    return Err(usage(
                        "each `labeled_items` entry must be `{\"score\": <int>, \"anomaly\": <bool>}`",
                        CAL_EXAMPLE,
                    ));
                };
                let score = item_fields
                    .iter()
                    .find(|(k, _)| k == "score")
                    .and_then(|(_, v)| match v {
                        Json::Int(n) => Some(*n),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        usage(
                            "each `labeled_items` entry needs an integer `score`",
                            CAL_EXAMPLE,
                        )
                    })?;
                let anomaly = item_fields
                    .iter()
                    .find(|(k, _)| k == "anomaly")
                    .and_then(|(_, v)| match v {
                        Json::Bool(b) => Some(*b),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        usage(
                            "each `labeled_items` entry needs a boolean `anomaly`",
                            CAL_EXAMPLE,
                        )
                    })?;
                labeled_items.push((score, anomaly));
            }
            let mut candidate_thresholds = Vec::new();
            if let Some((_, val)) = fields.iter().find(|(k, _)| k == "candidate_thresholds") {
                let Json::Arr(items) = val else {
                    return Err(usage(
                        "`candidate_thresholds` must be an array of integers",
                        CAL_EXAMPLE,
                    ));
                };
                for item in items {
                    let Json::Int(n) = item else {
                        return Err(usage(
                            "`candidate_thresholds` elements must be exact integers",
                            CAL_EXAMPLE,
                        ));
                    };
                    candidate_thresholds.push(*n);
                }
            }
            let mut calibration_entries: Option<Vec<[u8; 32]>> = None;
            if let Some((_, val)) = fields.iter().find(|(k, _)| k == "calibration_entries") {
                let Json::Arr(items) = val else {
                    return Err(usage(
                        "`calibration_entries` must be an array of 64-hex entry digests",
                        CAL_EXAMPLE,
                    ));
                };
                let mut digests = Vec::with_capacity(items.len());
                for item in items {
                    let Json::Str(hex_str) = item else {
                        return Err(usage(
                            "`calibration_entries` elements must be 64-hex entry digest strings",
                            CAL_EXAMPLE,
                        ));
                    };
                    digests.push(document::hex32(hex_str, "calibration_entries")?);
                }
                calibration_entries = Some(digests);
            }
            let fdr_alpha_bps: u32 = match fields.iter().find(|(k, _)| k == "fdr_alpha_bps") {
                Some((_, Json::Int(n))) => u32::try_from(*n).map_err(|_| {
                    usage(
                        format!("`fdr_alpha_bps` `{n}` is not an integer in 1..=9999"),
                        CAL_EXAMPLE,
                    )
                })?,
                Some(_) => {
                    return Err(usage(
                        "`fdr_alpha_bps` must be an integer in 1..=9999",
                        CAL_EXAMPLE,
                    ));
                }
                None => alpha_bps,
            };
            let mut ebh_hypotheses: Option<Vec<fa_lantern::EbhFindingInput>> = None;
            if let Some((_, val)) = fields.iter().find(|(k, _)| k == "ebh_hypotheses") {
                let Json::Arr(items) = val else {
                    return Err(usage(
                        "`ebh_hypotheses` must be an array of hypothesis objects",
                        CAL_EXAMPLE,
                    ));
                };
                let mut parsed = Vec::with_capacity(items.len());
                for item in items {
                    let Json::Obj(h_fields) = item else {
                        return Err(usage(
                            "each `ebh_hypotheses` entry must be a JSON object",
                            CAL_EXAMPLE,
                        ));
                    };
                    for (hk, _) in h_fields {
                        if !matches!(
                            hk.as_str(),
                            "procedure" | "key" | "e_value_scaled" | "score" | "calibrator"
                        ) {
                            return Err(usage(
                                format!("unknown field `{hk}` in `ebh_hypotheses` entry"),
                                "allowed fields: procedure, key, e_value_scaled, score, calibrator",
                            ));
                        }
                    }
                    let proc_id = h_fields
                        .iter()
                        .find(|(k, _)| k == "procedure")
                        .and_then(|(_, v)| match v {
                            Json::Str(s) => Some(s.clone()),
                            _ => None,
                        })
                        .ok_or_else(|| {
                            usage(
                                "each `ebh_hypotheses` entry needs a string `procedure`",
                                CAL_EXAMPLE,
                            )
                        })?;
                    let finding_key = h_fields
                        .iter()
                        .find(|(k, _)| k == "key")
                        .and_then(|(_, v)| match v {
                            Json::Str(s) => Some(s.clone()),
                            _ => None,
                        })
                        .ok_or_else(|| {
                            usage(
                                "each `ebh_hypotheses` entry needs a string `key`",
                                CAL_EXAMPLE,
                            )
                        })?;
                    let explicit_e = h_fields.iter().find(|(k, _)| k == "e_value_scaled");
                    let raw_score = h_fields.iter().find(|(k, _)| k == "score");
                    let e_value_scaled = match (explicit_e, raw_score) {
                        (Some((_, Json::Int(v))), None) => u128::try_from(*v).map_err(|_| {
                            usage(
                                "`e_value_scaled` must be a non-negative integer",
                                CAL_EXAMPLE,
                            )
                        })?,
                        (None, Some((_, Json::Int(score)))) => {
                            let calibrator = match h_fields
                                .iter()
                                .find(|(k, _)| k == "calibrator")
                                .and_then(|(_, v)| match v {
                                    Json::Str(s) => Some(s.as_str()),
                                    _ => None,
                                }) {
                                None | Some("vovk_wang_half") => {
                                    fa_lantern::EValueCalibrator::VovkWangHalf
                                }
                                Some("threshold") => fa_lantern::EValueCalibrator::Threshold {
                                    alpha_bps: fdr_alpha_bps,
                                },
                                Some(other) => {
                                    return Err(usage(
                                        format!("unknown e-value calibrator `{other}`"),
                                        "use `vovk_wang_half` or `threshold`",
                                    ));
                                }
                            };
                            fa_lantern::conformal_e_value_scaled(&clean_scores, *score, calibrator)
                                .map_err(lantern_usage)?
                        }
                        _ => {
                            return Err(usage(
                                "each `ebh_hypotheses` entry needs exactly one of integer `e_value_scaled` or integer `score`",
                                CAL_EXAMPLE,
                            ));
                        }
                    };
                    parsed.push(fa_lantern::EbhFindingInput {
                        procedure_id: proc_id,
                        finding_key,
                        e_value_scaled,
                    });
                }
                ebh_hypotheses = Some(parsed);
            }
            let card = book.calibrate_procedure_threshold(
                &capability,
                id,
                param_name,
                &clean_scores,
                &labeled_items,
                &candidate_thresholds,
                alpha_bps,
                delta_bps,
                requested_epoch,
            )??;
            if let Some(path) = card_out {
                let entries = calibration_entries.ok_or_else(|| {
                    usage(
                        "--output requires `calibration_entries` (one unique 64-hex entry digest per clean score) so procedure runs can verify disjointness",
                        CAL_EXAMPLE,
                    )
                })?;
                let row = match version {
                    Some(v) => fa_lantern::bind_version(id, v),
                    None => fa_lantern::bind(id),
                }
                .map_err(lantern_usage)?;
                let retained = fa_lantern::RetainedThresholdCard::from_card(
                    &card,
                    row.version,
                    clean_scores.clone(),
                    entries,
                );
                retained.validate_conformal_integrity().map_err(|error| {
                    usage(
                        format!("cannot write threshold card: {error}"),
                        "provide one unique 64-hex digest in `calibration_entries` for each element of `clean_scores`",
                    )
                })?;
                let bytes = retained
                    .canonical_bytes()
                    .map_err(|e| Fail::Internal(format!("encoding threshold card: {e}")))?;
                crate::proof::write_new(
                    &ctx.files.resolve(path),
                    path,
                    &bytes,
                    "threshold card",
                    "--output",
                )?;
            }
            let ebh_card = match ebh_hypotheses.as_deref() {
                Some(hypotheses) => Some(book.calibrate_findings_ebh(
                    &capability,
                    hypotheses,
                    fdr_alpha_bps,
                    requested_epoch,
                )??),
                None => None,
            };
            out.at_book(&book)?;
            if !out.json {
                out.line(fa_lantern::EXCHANGEABILITY_STATEMENT);
                if let Some(path) = card_out {
                    out.line(format!(
                        "Retained threshold card written to {path} (retain with `fa document add {path} --kind Workpaper`)"
                    ));
                }
            }
            let wilson_json = |w: &fa_lantern::WilsonIntervalBps| {
                obj(vec![
                    ("successes", Json::Int(i128::from(w.successes))),
                    ("trials", Json::Int(i128::from(w.trials))),
                    ("point_bps", Json::Int(i128::from(w.point_estimate_bps))),
                    ("lower_bps", Json::Int(i128::from(w.lower_bps))),
                    ("upper_bps", Json::Int(i128::from(w.upper_bps))),
                ])
            };
            let metrics_json = |m: &fa_lantern::LabeledDetectorMetrics| {
                obj(vec![
                    ("true_positives", Json::Int(i128::from(m.true_positives))),
                    ("false_positives", Json::Int(i128::from(m.false_positives))),
                    ("true_negatives", Json::Int(i128::from(m.true_negatives))),
                    ("false_negatives", Json::Int(i128::from(m.false_negatives))),
                    ("precision", wilson_json(&m.precision)),
                    ("recall", wilson_json(&m.recall)),
                    ("clean_fpr", wilson_json(&m.clean_fpr)),
                ])
            };
            let candidates_json: Vec<Json> = card
                .candidates
                .iter()
                .map(|c| {
                    obj(vec![
                        ("threshold", Json::Int(c.threshold)),
                        (
                            "satisfies_conformal_bound",
                            Json::Bool(c.satisfies_conformal_bound),
                        ),
                        ("metrics", metrics_json(&c.metrics)),
                    ])
                })
                .collect();
            let card_digest_hex = hex(&card.decision_card_digest);
            out.event(
                "procedure_calibrated",
                vec![
                    ("procedure", s(&card.procedure_id)),
                    ("parameter", s(&card.parameter_name)),
                    ("claim_class", s(card.claim_class.name())),
                    (
                        "pinned_fallback_threshold",
                        Json::Int(card.pinned_fallback_threshold),
                    ),
                    ("selected_threshold", Json::Int(card.selected_threshold)),
                    ("used_fallback", Json::Bool(card.decision_card.used_fallback())),
                    ("decision_card_digest", s(&card_digest_hex)),
                    (
                        "conformal_bound",
                        obj(vec![
                            (
                                "calibration_n",
                                Json::Int(card.conformal_bound.calibration_n as i128),
                            ),
                            (
                                "target_alpha_bps",
                                Json::Int(i128::from(card.conformal_bound.target_alpha_bps)),
                            ),
                            (
                                "delta_bps",
                                Json::Int(i128::from(card.conformal_bound.delta_bps)),
                            ),
                            (
                                "quantile_rank_1based",
                                Json::Int(card.conformal_bound.quantile_rank_1based as i128),
                            ),
                            (
                                "calibrated_threshold",
                                Json::Int(card.conformal_bound.calibrated_threshold),
                            ),
                            (
                                "marginal_fpr_bound_bps",
                                Json::Int(i128::from(
                                    card.conformal_bound.marginal_fpr_bound_bps,
                                )),
                            ),
                            (
                                "empirical_clean_fpr_bps",
                                Json::Int(i128::from(
                                    card.conformal_bound.empirical_clean_fpr_bps,
                                )),
                            ),
                        ]),
                    ),
                    ("selected_metrics", metrics_json(&card.selected_metrics)),
                    ("candidates", Json::Arr(candidates_json)),
                ],
                &format!(
                    "{} ({}): selected threshold {} (fallback {}, used_fallback={}, marginal FPR bound {} bps, card {})",
                    card.procedure_id,
                    card.parameter_name,
                    card.selected_threshold,
                    card.pinned_fallback_threshold,
                    card.decision_card.used_fallback(),
                    card.conformal_bound.marginal_fpr_bound_bps,
                    card_digest_hex
                ),
            );
            if let Some(ebh) = ebh_card {
                let ebh_digest_hex = hex(&ebh.decision_card_digest);
                let outcomes_json: Vec<Json> = ebh
                    .outcomes
                    .iter()
                    .map(|o| {
                        obj(vec![
                            ("procedure", s(&o.procedure_id)),
                            ("key", s(&o.finding_key)),
                            (
                                "e_value_scaled",
                                Json::Int(i128::try_from(o.e_value_scaled).unwrap_or(i128::MAX)),
                            ),
                            ("rank_1based", Json::Int(o.rank_1based as i128)),
                            (
                                "threshold_e_scaled",
                                Json::Int(
                                    i128::try_from(o.threshold_e_scaled).unwrap_or(i128::MAX),
                                ),
                            ),
                            ("rejected", Json::Bool(o.rejected)),
                        ])
                    })
                    .collect();
                out.event(
                    "findings_ebh_calibrated",
                    vec![
                        ("claim_class", s(ebh.claim_class.name())),
                        ("target_fdr_bps", Json::Int(i128::from(ebh.target_fdr_bps))),
                        (
                            "e_value_scale",
                            Json::Int(fa_lantern::E_VALUE_SCALE as i128),
                        ),
                        ("hypothesis_count", Json::Int(ebh.hypothesis_count as i128)),
                        (
                            "ebh_rejection_count",
                            Json::Int(ebh.ebh_rejection_count as i128),
                        ),
                        (
                            "bonferroni_fallback_rejection_count",
                            Json::Int(ebh.bonferroni_fallback_rejection_count as i128),
                        ),
                        (
                            "selected_rejection_count",
                            Json::Int(ebh.selected_rejection_count as i128),
                        ),
                        ("used_fallback", Json::Bool(ebh.decision_card.used_fallback())),
                        ("decision_card_digest", s(&ebh_digest_hex)),
                        ("outcomes", Json::Arr(outcomes_json)),
                    ],
                    &format!(
                        "e-BH FDR ({} bps): selected {}/{} discoveries (e-BH {}, Bonferroni fallback {}, used_fallback={}, card {})",
                        ebh.target_fdr_bps,
                        ebh.selected_rejection_count,
                        ebh.hypothesis_count,
                        ebh.ebh_rejection_count,
                        ebh.bonferroni_fallback_rejection_count,
                        ebh.decision_card.used_fallback(),
                        ebh_digest_hex
                    ),
                );
            }
            Ok(Ok(()))
        }
        _ => Err(unhandled("procedure", sub)),
    }
}
