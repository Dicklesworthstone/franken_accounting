//! Immutable asset-cost schedules and source-derived period charges.

mod consumption;

use std::collections::BTreeSet;

use fa::{AssetChargeRequest, Book, PostIntent, SchemaControlReview, StoredAssetSchedule};
use fa_journal::asset_cost::{
    AssetDisposalRequest, AssetImpairmentRequest, named_legs, unnamed_credits,
};
use fa_model::{
    AccountType, ApprovalRef, AssetCostKind, AssetDisposalKind, AssetFraction, AssetScheduleSpec,
    ControlPayload, EntryClass, EntryOrigin, EntryPayload, EntryRef, EvidenceRef,
    FinalPeriodConvention, Id128, Oid, PeriodRef, ReportingFramework, account_vid, domain_digest,
};
use fa_money::{RoundingLaw, Side};
use fa_policy::{Capability, Op};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::args::Args;
use crate::cli::{
    ApprovalNeed, Completion, Ctx, Fail, Files, RetainedReview, check_post_planning_options,
    command_again, emit_post_plan, emit_posted, hex, known_at_read_flag, parse_digest, parse_vid,
    plan_intent_into_draft, quoted_argument, read_review_bytes, render_amount, usage,
};
use crate::disposal::emit_review;
use crate::json::{Json, obj, s};

const SCHEDULE_USAGE: &str = "fa schedule asset create NAME --kind depreciation|amortization --acquisition VID --leg N --first-period FY2026-P01 --periods 36 --salvage '0 USD' --expense 6700 --accumulated 1590 [--accumulated-leg N|none] --rounding-law HalfEven --date YYYY-MM-DD --key KEY [--review-only]; or schedule asset show NAME | list | register [--as-known-at SEQ]";
const REGISTER_BASIS: &str =
    "all schedule effects recorded through known_at; no effective-date cutoff";
const CHARGE_USAGE: &str = "fa depreciate|amortize --schedule NAME --period FY2026-P01 --key KEY --evidence D:<oid> [--review-only | --dry-run [--plan-out FILE]]; resume with --review <file|hex|-> --digest <review_digest> [--approval VID] [--draft NAME]";
const SCHEDULE_INPUTS: &[&str] = &[
    "--kind",
    "--acquisition",
    "--leg",
    "--first-period",
    "--periods",
    "--salvage",
    "--expense",
    "--accumulated",
    "--accumulated-leg",
    "--rounding-law",
    "--date",
    "--key",
    "--description",
];
const CHARGE_INPUTS: &[&str] = &[
    "--schedule",
    "--period",
    "--key",
    "--description",
    "--evidence",
];

fn required<'a>(args: &'a Args, name: &str) -> Result<&'a str, Fail> {
    args.flag(name)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| usage(format!("{name} is required"), SCHEDULE_USAGE))
}

fn options(args: &Args, flags: &[&str], switches: &[&str]) -> Result<(), Fail> {
    const GLOBAL: &[&str] = &[
        "--book", "--keys", "--as", "--via", "--format", "--token", "--grant",
    ];
    for (name, values) in &args.flags {
        if !flags.contains(&name.as_str()) && !GLOBAL.contains(&name.as_str()) {
            return Err(usage(
                format!("{name} is not used by this asset operation"),
                SCHEDULE_USAGE,
            ));
        }
        if values.len() > 1 && !matches!(name.as_str(), "--evidence" | "--approval" | "--grant") {
            return Err(usage(
                format!("{name} must be supplied only once"),
                SCHEDULE_USAGE,
            ));
        }
    }
    let mut seen = BTreeSet::new();
    for name in &args.switches {
        if (!switches.contains(&name.as_str())
            && !matches!(
                name.as_str(),
                "--json" | "--help" | "--version" | "--no-color" | "--yes"
            ))
            || !seen.insert(name)
        {
            return Err(usage(
                format!("unexpected or repeated switch {name}"),
                SCHEDULE_USAGE,
            ));
        }
    }
    Ok(())
}

pub(crate) fn admit(book: &Book, capability: &Capability, op: Op) -> Result<(), Fail> {
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .and_then(|()| fa_policy::require(capability, op, "asset schedules and charges"))
        .and_then(|()| {
            if op == Op::SchemaChange {
                fa_policy::reach_class(
                    capability,
                    &fa_policy::Reach::whole_book(true),
                    None,
                    fa_model::EntryClass::SCHEMA_CONTROL,
                )
            } else {
                fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
            }
        })
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    let scope = book.read_scope(capability.holder(), capability)??;
    if op != Op::SchemaChange {
        scope.admit_whole_book(None)??;
    }
    Ok(())
}

fn review_mode(args: &Args) -> Result<bool, Fail> {
    check_post_planning_options(args)?;
    let review = args.switch("--review-only") || args.flag("--review-out").is_some();
    if review && args.switch("--dry-run") {
        return Err(usage(
            "choose proposal review or native --dry-run",
            CHARGE_USAGE,
        ));
    }
    Ok(review)
}

fn restore<R: RetainedReview>(
    files: &Files,
    bound: bool,
    args: &Args,
    book: &Book,
    principal: VId,
    inputs: &[&str],
) -> Result<R, Fail> {
    if args.switch("--review-only")
        || args.flag("--review-out").is_some()
        || inputs.iter().any(|name| args.flag(name).is_some())
    {
        return Err(usage(
            "a restored review supplies the complete unchanged proposal",
            CHARGE_USAGE,
        ));
    }
    let bytes = read_review_bytes(files, required(args, "--review")?, bound)?;
    let intent = R::decode_review(&bytes)
        .map_err(|error| usage(format!("invalid asset review: {error}"), CHARGE_USAGE))?;
    let expected = parse_digest(required(args, "--digest")?, "review digest")?;
    if intent
        .review_bytes()
        .map_err(|error| Fail::Internal(error.to_string()))?
        != bytes
        || intent
            .review_digest()
            .map_err(|error| Fail::Internal(error.to_string()))?
            != expected
        || intent.reviewed().book_id != book.context().book_id
        || intent.reviewed().branch_id != Id128::TRUNK
        || intent.reviewed().principal_ref != principal
        || !intent.approval_free()
    {
        return Err(usage(
            "asset review bytes, digest, book or acting principal do not match",
            "restore the exact review and its independently retained digest under the original principal",
        ));
    }
    Ok(intent)
}

fn approvals(args: &Args, proposal: &EntryPayload) -> Result<Vec<ApprovalRef>, Fail> {
    let digest = proposal
        .proposal_digest()
        .map_err(|error| Fail::Internal(error.to_string()))?;
    let mut seen = BTreeSet::new();
    args.flag_all("--approval")
        .into_iter()
        .map(|raw| {
            let approval_vid = parse_vid(raw, "--approval")?;
            if !seen.insert(approval_vid) {
                return Err(usage(
                    "the same approval is supplied more than once",
                    CHARGE_USAGE,
                ));
            }
            Ok(ApprovalRef {
                approval_vid,
                approved_digest: digest,
            })
        })
        .collect()
}

fn spec_json(spec: &AssetScheduleSpec, units: &fa_money::UnitRegistry) -> Result<Json, Fail> {
    Ok(obj(vec![
        ("name", s(&spec.name)),
        ("kind", s(spec.kind.name())),
        ("acquisition", s(format!("{:032x}", spec.acquisition.vid.0))),
        ("acquisition_digest", s(hex(&spec.acquisition.entry_digest))),
        ("leg", Json::Int(i128::from(spec.acquisition_ordinal))),
        (
            "accumulated_leg",
            spec.accumulated_ordinal
                .map_or(Json::Null, |leg| Json::Int(i128::from(leg))),
        ),
        ("calendar", s(&spec.first_period.calendar)),
        ("first_period", s(&spec.first_period.code)),
        ("periods", Json::Int(i128::from(spec.useful_life_periods))),
        ("salvage", s(render_amount(spec.salvage, units)?)),
        (
            "expense_account",
            s(format!("{:032x}", spec.expense_account.0)),
        ),
        (
            "accumulated_account",
            s(format!("{:032x}", spec.accumulated_account.0)),
        ),
        ("rounding_law", s(spec.rounding_law.name())),
    ]))
}

fn stored_json(
    schedule: &StoredAssetSchedule,
    units: &fa_money::UnitRegistry,
) -> Result<Json, Fail> {
    Ok(obj(vec![
        ("entry", s(format!("{:032x}", schedule.entry.vid.0))),
        ("entry_digest", s(hex(&schedule.entry.entry_digest))),
        ("recorded_at", Json::Int(i128::from(schedule.recorded_at.0))),
        ("terms", spec_json(&schedule.spec, units)?),
    ]))
}

pub(crate) fn schedule_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(2).map(String::as_str) {
        Some("create") => create(ctx, args),
        Some("show" | "list") => show(ctx, args),
        Some("register") => register(ctx, args),
        Some("consumption") => consumption::forecast(ctx, args),
        _ => Err(usage(
            "asset schedules need create, show, list, register or consumption",
            SCHEDULE_USAGE,
        )),
    }
}

fn show(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let selected = if args.positional[2] == "show" && args.positional.len() == 4 {
        Some(args.positional[3].as_str())
    } else if args.positional[2] == "list" && args.positional.len() == 3 {
        None
    } else {
        return Err(usage(
            "show requires a name; list takes no operands",
            SCHEDULE_USAGE,
        ));
    };
    options(args, &["--as-known-at"], &[])?;
    let capability = ctx.capability(args, &["read"])?;
    let mut requested_at = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        fa_policy::admit_read(&capability, capability.holder(), book.context().book_id)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        let scope = book.read_scope(capability.holder(), &capability)??;
        let (requested, _) = known_at_read_flag(args, book, out, &capability)?;
        fa_policy::reach(
            &capability,
            &fa_policy::Reach {
                observes: requested.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                ..fa_policy::Reach::whole_book(true)
            },
            None,
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        let seq = scope.admit_whole_book(requested)??;
        crate::cli::reject_future_whole_book_prefix(book, &capability, requested.map(|_| seq))?;
        requested_at = requested;
        Ok(())
    })?;
    let at = match requested_at {
        Some(seq) => {
            ctx.out.at_prefix(&book, seq);
            seq
        }
        None => book
            .read_scope(capability.holder(), &capability)??
            .admit_whole_book(None)??,
    };
    let schedules = book.asset_schedules(Some(at), &capability)??;
    let units = crate::cli::units_at_known_at(&book, at);
    let units = units.as_ref();
    let mut rows = Vec::new();
    let mut human = Vec::new();
    for schedule in &schedules {
        if selected.is_none_or(|name| name == schedule.spec.name) {
            rows.push(stored_json(schedule, units)?);
            let mut line = format!(
                "{}: {}, {} periods from {}, salvage {}",
                schedule.spec.name,
                schedule.spec.kind.name(),
                schedule.spec.useful_life_periods,
                schedule.spec.first_period.code,
                render_amount(schedule.spec.salvage, units)?
            );
            if let Some(leg) = schedule.spec.accumulated_ordinal {
                line.push_str(&format!(
                    ", with leg {leg} of its entry as earlier recognition"
                ));
            }
            human.push(line);
        }
    }
    if human.is_empty() {
        human.push("No matching asset schedules at this recorded prefix.".into());
    }
    ctx.out.at_prefix(&book, at);
    ctx.out.event(
        "asset_schedules",
        vec![
            ("known_at", Json::Int(i128::from(at.0))),
            ("schedules", Json::Arr(rows)),
        ],
        &human.join("\n"),
    );
    Ok(())
}

fn register(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 3 {
        return Err(usage("asset register takes no operands", SCHEDULE_USAGE));
    }
    options(args, &["--as-known-at"], &[])?;
    let capability = ctx.capability(args, &["read"])?;
    let mut requested_at = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        fa_policy::admit_read(&capability, capability.holder(), book.context().book_id)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        let scope = book.read_scope(capability.holder(), &capability)??;
        let (requested, _) = known_at_read_flag(args, book, out, &capability)?;
        fa_policy::reach(
            &capability,
            &fa_policy::Reach {
                observes: requested.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                ..fa_policy::Reach::whole_book(true)
            },
            None,
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        let seq = scope.admit_whole_book(requested)??;
        crate::cli::reject_future_whole_book_prefix(book, &capability, requested.map(|_| seq))?;
        requested_at = requested;
        Ok(())
    })?;
    let at = match requested_at {
        Some(seq) => {
            ctx.out.at_prefix(&book, seq);
            seq
        }
        None => book
            .read_scope(capability.holder(), &capability)??
            .admit_whole_book(None)??,
    };
    let register = book.asset_register(Some(at), &capability)??;
    let units = crate::cli::units_at_known_at(&book, register.known_at);
    let units = units.as_ref();
    let mut rows = Vec::with_capacity(register.rows.len());
    let mut human = vec![format!(
        "Asset register at recorded prefix {} ({REGISTER_BASIS}).",
        register.known_at.0
    )];
    for row in &register.rows {
        let original_cost = render_amount(row.original_cost, units)?;
        let recognized = render_amount(row.recognized, units)?;
        let carrying = render_amount(row.carrying_amount, units)?;
        let remaining = render_amount(row.remaining_depreciable, units)?;
        human.push(format!(
            "{}: source {}, original cost {original_cost}, recognized {recognized}, carrying {carrying}, remaining depreciable {remaining}, covered through {}",
            row.schedule.spec.name,
            if row.source_live { "live" } else { "reversed" },
            row.covered_through
                .as_ref()
                .map_or("none", |period| period.code.as_str()),
        ));
        rows.push(obj(vec![
            ("schedule", stored_json(&row.schedule, units)?),
            ("original_cost", s(original_cost)),
            ("source_live", Json::Bool(row.source_live)),
            ("recognized", s(recognized)),
            ("carrying_amount", s(carrying)),
            ("remaining_depreciable", s(remaining)),
            (
                "covered_through",
                row.covered_through
                    .as_ref()
                    .map_or(Json::Null, |period| s(&period.code)),
            ),
        ]));
    }
    if register.rows.is_empty() {
        human.push("No asset schedules at this recorded prefix.".into());
    }
    ctx.out.at_prefix(&book, register.known_at);
    ctx.out.event(
        "asset_register",
        vec![
            ("known_at", Json::Int(i128::from(register.known_at.0))),
            ("basis", s(REGISTER_BASIS)),
            ("rows", Json::Arr(rows)),
        ],
        &human.join("\n"),
    );
    Ok(())
}

/// An entry that brings an asset from other books may also credit what those
/// books had recognized of it. Terms are immutable, so a schedule that says
/// nothing about such a credit would keep it out of the register for good:
/// the caller says whose it is. Whether a name is used again is the book's to
/// answer, so that a repeated command still finds its schedule (fa-yh4t).
/// An account that cannot hold accumulated cost, such as the cash that paid
/// for the asset, is refused with its reason later and not asked about here.
fn no_credit_is_left_out(
    book: &mut Book,
    capability: &Capability,
    args: &Args,
    entry: &EntryPayload,
    source: VId,
    accumulated: VId,
) -> Result<(), Fail> {
    if unnamed_credits(entry, source, accumulated, &BTreeSet::new()).is_empty()
        || !book.accounts(capability)??.iter().any(|row| {
            row.vid == accumulated
                && row.account_type == AccountType::ASSET.0
                && row.normal_balance == 1
        })
    {
        return Ok(());
    }
    let schedules = book.asset_schedules(None, capability)??;
    if schedules
        .iter()
        .any(|schedule| args.positional.get(3) == Some(&schedule.spec.name))
    {
        return Ok(());
    }
    let legs = unnamed_credits(entry, source, accumulated, &named_legs(&schedules));
    let Some(first) = legs.first() else {
        return Ok(());
    };
    let units = &book.context().units;
    let listed = legs
        .iter()
        .take(5)
        .map(|leg| {
            let amount = render_amount(entry.legs[usize::from(*leg)].amount, units)?;
            Ok(format!("leg {leg} ({amount})"))
        })
        .collect::<Result<Vec<_>, Fail>>()?
        .join(", ");
    let (more, ordinal) = match legs.len() {
        1 => (String::new(), first.to_string()),
        2..=5 => (String::new(), "<leg>".to_string()),
        count => (format!(" and {} more", count - 5), "<leg>".to_string()),
    };
    let again = |ordinal: &str| command_again(args, 4, &["--accumulated-leg", ordinal]);
    Err(usage(
        format!(
            "the entry that brings this asset also credits account `{}`: {listed}{more}. If that is what other books had already recognized of the asset, the schedule must name the leg, and only the rest is recognized from here on",
            args.flag("--accumulated").unwrap_or_default(),
        ),
        format!(
            "`fa entry show {:032x}` lists the legs. If the credit belongs to this asset: `{}`. If it belongs to another one: `{}`",
            source.0,
            again(&ordinal),
            again("none"),
        ),
    ))
}

fn create(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 4 {
        return Err(usage(
            "asset schedule create requires exactly one name",
            SCHEDULE_USAGE,
        ));
    }
    let name = &args.positional[3];
    let mut flags = SCHEDULE_INPUTS.to_vec();
    flags.extend(["--review", "--digest", "--review-out", "--approval"]);
    options(args, &flags, &["--review-only"])?;
    let review_only = review_mode(args)?;
    let capability = ctx.capability(args, &["read", "schema_change"])?;
    let principal = ctx.principal(args);
    let bound = ctx.authority().is_some();
    let mut parsed_new_schedule = None;
    let mut restored_schedule = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        if !review_only {
            fa_policy::admit_direct_write(&capability)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            if capability.profile() == fa_policy::Profile::Agent {
                return Err(Fail::Refusal(fa_journal::policy::refusal(
                    &fa_policy::Denial::AgentOnTrunk,
                )));
            }
        }
        admit(book, &capability, Op::SchemaChange)?;
        if args.flag("--review").is_some() {
            let intent = restore::<SchemaControlReview>(
                &ctx.files,
                bound,
                args,
                book,
                principal,
                SCHEDULE_INPUTS,
            )?;
            let spec = match &intent.proposal().control {
                Some(ControlPayload::SchemaChange {
                    kind,
                    canonical_bytes,
                }) if *kind == fa_model::asset_cost::SCHEMA_CHANGE_ASSET_SCHEDULE
                    && intent.proposal().class == EntryClass::SCHEMA_CONTROL =>
                {
                    AssetScheduleSpec::decode(canonical_bytes).map_err(|error| {
                        usage(format!("asset schedule: {error}"), SCHEDULE_USAGE)
                    })?
                }
                _ => {
                    return Err(usage(
                        "review is not an asset-schedule schema control",
                        SCHEDULE_USAGE,
                    ));
                }
            };
            if spec.name != *name {
                return Err(usage(
                    "the review names a different schedule",
                    SCHEDULE_USAGE,
                ));
            }
            let approval_refs = approvals(args, intent.proposal())?;
            restored_schedule = Some((intent, spec, approval_refs));
        } else {
            if args.flag("--digest").is_some() || args.flag("--approval").is_some() {
                return Err(usage(
                    "approvals and a digest require an unchanged --review",
                    SCHEDULE_USAGE,
                ));
            }
            let vid = parse_vid(required(args, "--acquisition")?, "--acquisition")?;
            let kind = AssetCostKind::from_name(required(args, "--kind")?).ok_or_else(|| {
                usage(
                    "--kind must be depreciation or amortization",
                    SCHEDULE_USAGE,
                )
            })?;
            let acquisition_ordinal: u16 = required(args, "--leg")?.parse().map_err(|_| {
                usage(
                    "--leg must be an unsigned acquisition-leg ordinal",
                    SCHEDULE_USAGE,
                )
            })?;
            let first_period = PeriodRef {
                calendar: book.context().calendar.id.clone(),
                code: required(args, "--first-period")?.into(),
            };
            let useful_life_periods: u32 = required(args, "--periods")?.parse().map_err(|_| {
                usage(
                    "--periods must be a positive integer at most 1200",
                    SCHEDULE_USAGE,
                )
            })?;
            let date = DateDay::parse(required(args, "--date")?)
                .map_err(|error| usage(format!("--date: {error}"), SCHEDULE_USAGE))?;
            let salvage = fa_journal::parse_amount_on(
                &book.context().units,
                book.unit_cutovers(),
                required(args, "--salvage")?,
                date,
            )
            .map_err(|error| usage(format!("--salvage: {error}"), SCHEDULE_USAGE))?;
            let book_id = book.context().book_id;
            let expense_account = account_vid(book_id, required(args, "--expense")?);
            let accumulated_account = account_vid(book_id, required(args, "--accumulated")?);
            let accumulated_ordinal: Option<u16> = match args.flag("--accumulated-leg") {
                None | Some("none") => None,
                Some(leg) => Some(leg.parse().map_err(|_| {
                    usage(
                        "--accumulated-leg must be an unsigned acquisition-leg ordinal or `none`",
                        SCHEDULE_USAGE,
                    )
                })?),
            };
            let rounding_law = RoundingLaw::from_name(required(args, "--rounding-law")?)
                .ok_or_else(|| usage("unknown rounding law", SCHEDULE_USAGE))?;
            let key = required(args, "--key")?.to_string();
            parsed_new_schedule = Some((
                vid,
                kind,
                acquisition_ordinal,
                first_period,
                useful_life_periods,
                salvage,
                expense_account,
                accumulated_account,
                accumulated_ordinal,
                rounding_law,
                date,
                key,
            ));
        }
        Ok(())
    })?;
    let (intent, spec, approval_refs) = if let Some(restored) = restored_schedule {
        restored
    } else {
        let (
            vid,
            kind,
            acquisition_ordinal,
            first_period,
            useful_life_periods,
            salvage,
            expense_account,
            accumulated_account,
            accumulated_ordinal,
            rounding_law,
            date,
            key,
        ) = parsed_new_schedule.ok_or_else(|| {
            Fail::Internal("asset schedule arguments missing after admission".into())
        })?;
        let (entry, _) = book
            .read_scope(principal, &capability)??
            .read_entry(vid, None)??
            .ok_or_else(|| usage("the acquisition entry does not exist", SCHEDULE_USAGE))?;
        if args.flag("--accumulated-leg").is_none() {
            no_credit_is_left_out(
                &mut book,
                &capability,
                args,
                &entry.proposal,
                vid,
                accumulated_account,
            )?;
        }
        let spec = AssetScheduleSpec {
            name: name.clone(),
            kind,
            acquisition: EntryRef {
                vid,
                entry_digest: entry.entry_digest,
            },
            acquisition_ordinal,
            first_period,
            useful_life_periods,
            salvage,
            expense_account,
            accumulated_account,
            rounding_law,
            accumulated_ordinal,
        };
        let description = book.seal_text(
            args.flag("--description")
                .unwrap_or("Finite straight-line asset-cost schedule"),
        )?;
        let proposal = fa_journal::asset_cost::asset_schedule_proposal(
            book.context(),
            principal,
            &spec,
            date,
            key.as_bytes(),
            description,
        )
        .map_err(|error| usage(format!("asset schedule: {error}"), SCHEDULE_USAGE))?;
        let intent = SchemaControlReview::new(proposal)
            .map_err(|error| usage(format!("asset schedule: {error}"), SCHEDULE_USAGE))?;
        let approval_refs = if review_only {
            Vec::new()
        } else {
            approvals(args, intent.proposal())?
        };
        (intent, spec, approval_refs)
    };
    if review_only {
        return emit_review(
            &ctx.out,
            &ctx.files,
            args,
            &book,
            &intent,
            (
                "asset_schedule_review",
                "Asset schedule, not recorded yet",
                &Completion {
                    record: &format!("fa schedule asset create {}", quoted_argument(name)),
                    options: "",
                    approval: ApprovalNeed::IfAsked,
                },
            ),
            vec![("terms", spec_json(&spec, &book.context().units)?)],
        );
    }
    let recorded = book.create_asset_schedule_proposal(
        intent.proposal().clone(),
        approval_refs,
        &capability,
    )??;
    let stored = StoredAssetSchedule {
        entry: recorded.entry,
        spec,
        recorded_at: recorded.recorded_at,
    };
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "asset_schedule_recorded",
        vec![
            ("schedule", stored_json(&stored, &book.context().units)?),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!(
            "Asset schedule {} recorded at {}",
            stored.spec.name, stored.recorded_at.0
        ),
    );
    Ok(())
}

fn template(
    book: &mut Book,
    args: &Args,
    principal: VId,
    period: &str,
    capability: &Capability,
) -> Result<EntryPayload, Fail> {
    let key = required(args, "--key")?.as_bytes().to_vec();
    let definition = book
        .read_scope(principal, capability)??
        .period_at(period, None)??
        .ok_or_else(|| {
            usage(
                "the selected period has not been materialized",
                "fa period create --fiscal-year YYYY",
            )
        })?;
    let effective_date = definition
        .end
        .add_days(-1)
        .map_err(|error| usage(format!("--period: {error}"), CHARGE_USAGE))?;
    let evidence = crate::document::parse_evidence(&obj(Vec::new()), args, book)?;
    charge_template(
        book,
        principal,
        period,
        effective_date,
        key,
        args.flag("--description")
            .unwrap_or("Finite straight-line asset-cost charge"),
        evidence,
    )
}

pub(crate) fn charge_template(
    book: &Book,
    principal: VId,
    period: &str,
    effective_date: DateDay,
    key: Vec<u8>,
    description: &str,
    evidence: Vec<EvidenceRef>,
) -> Result<EntryPayload, Fail> {
    let book_id = book.context().book_id;
    Ok(EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ADJUSTING,
        effective_date,
        document_date: None,
        description: book.seal_text(description)?,
        effective_period: Some(PeriodRef {
            calendar: book.context().calendar.id.clone(),
            code: period.into(),
        }),
        legs: Vec::new(),
        control: None,
        unit_totals: Vec::new(),
        base_totals: None,
        origin: EntryOrigin::Intent {
            intent_oid: Oid(domain_digest(
                b"fa:intent:v1",
                &[&book_id.0, &principal.0.to_le_bytes(), &key],
            )),
            intent_kind: 1,
        },
        idempotency_key: key,
        principal_ref: principal,
        session_ref: None,
        evidence,
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    })
}

pub(crate) fn depreciate(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    charge(ctx, args, AssetCostKind::Depreciation)
}

pub(crate) fn amortize(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    charge(ctx, args, AssetCostKind::Amortization)
}

fn charge(ctx: &mut Ctx<'_>, args: &Args, kind: AssetCostKind) -> Result<(), Fail> {
    if args.positional.len() != 1 {
        return Err(usage(
            "asset charges take no positional operands",
            CHARGE_USAGE,
        ));
    }
    let mut flags = CHARGE_INPUTS.to_vec();
    flags.extend([
        "--review",
        "--digest",
        "--review-out",
        "--approval",
        "--plan-out",
        "--draft",
    ]);
    options(args, &flags, &["--review-only", "--dry-run"])?;
    let review_only = review_mode(args)?;
    let draft = args.flag("--draft");
    if draft.is_some()
        && (args.flag("--review").is_none()
            || review_only
            || args.switch("--dry-run")
            || args.flag("--plan-out").is_some())
    {
        return Err(usage(
            "--draft retains an unchanged reviewed asset charge, without a native plan or publication",
            "fa depreciate|amortize --review <file|hex|-> --digest <review_digest> --draft <owned-draft>",
        ));
    }
    if draft.is_some() {
        let _ = required(args, "--draft")?;
    }
    let capability = ctx.capability(args, &["read", "post"])?;
    let principal = ctx.principal(args);
    let bound = ctx.authority().is_some();
    let mut restored_charge = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        if !review_only && !args.switch("--dry-run") {
            fa_policy::admit_direct_write(&capability)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            if draft.is_none() && capability.profile() == fa_policy::Profile::Agent {
                return Err(Fail::Refusal(fa_journal::policy::refusal(
                    &fa_policy::Denial::AgentOnTrunk,
                )));
            }
        }
        admit(book, &capability, Op::Post)?;
        if args.flag("--review").is_some() {
            let intent =
                restore::<PostIntent>(&ctx.files, bound, args, book, principal, CHARGE_INPUTS)?;
            let _ = intent
                .proposal()
                .asset_charge_basis()
                .map_err(|error| usage(format!("asset charge: {error}"), CHARGE_USAGE))?
                .ok_or_else(|| usage("review has no native asset-charge basis", CHARGE_USAGE))?;
            if intent.proposal().class != EntryClass::ADJUSTING
                || intent.proposal().extensions.len() != 1
            {
                return Err(usage(
                    "review must be an Adjusting entry with one asset-charge basis",
                    CHARGE_USAGE,
                ));
            }
            let approval_refs = approvals(args, intent.proposal())?;
            let intent = PostIntent::new(intent.proposal().clone(), approval_refs)
                .map_err(|error| usage(format!("asset approvals: {error}"), CHARGE_USAGE))?;
            restored_charge = Some(intent);
        } else if args.flag("--digest").is_some() || args.flag("--approval").is_some() {
            return Err(usage(
                "approvals and a digest require an unchanged --review",
                CHARGE_USAGE,
            ));
        }
        Ok(())
    })?;
    let mut preview_amounts = None;
    let intent = if let Some(intent) = restored_charge {
        intent
    } else {
        let name = required(args, "--schedule")?;
        let schedule = book
            .asset_schedules(None, &capability)??
            .into_iter()
            .find(|schedule| schedule.spec.name == name)
            .ok_or_else(|| {
                usage(
                    "the named asset schedule does not exist",
                    "fa schedule asset list",
                )
            })?;
        let period = required(args, "--period")?;
        let template = template(&mut book, args, principal, period, &capability)?;
        let request = AssetChargeRequest {
            schedule: schedule.entry,
            kind,
            through_period: PeriodRef {
                calendar: book.context().calendar.id.clone(),
                code: period.into(),
            },
        };
        let prepared = book.prepare_asset_charge(&capability, &request, &template)??;
        preview_amounts = Some((
            prepared.cost(),
            prepared.target(),
            prepared.recognized(),
            prepared.delta(),
        ));
        if prepared.is_noop() {
            let render = |amount| render_amount(amount, &book.context().units).map(s);
            ctx.out.at_book(&book)?;
            ctx.out.known_at(prepared.basis().known_at);
            ctx.out.effective(format!("period:{period}"));
            ctx.out.event("asset_charge_noop", vec![
                ("kind", s(kind.name())), ("schedule_entry", s(format!("{:032x}", schedule.entry.vid.0))),
                ("schedule_digest", s(hex(&schedule.entry.entry_digest))), ("period", s(period)),
                ("known_at", Json::Int(i128::from(prepared.basis().known_at.0))),
                ("cost", render(prepared.cost())?), ("target", render(prepared.target())?),
                ("recognized", render(prepared.recognized())?), ("delta", render(prepared.delta())?),
                ("reason", s("net recognized charges already equal the cumulative target; no entry was published")),
            ], "Net recognized charges already equal the cumulative target; no entry was published.");
            return Ok(());
        }
        PostIntent::new(prepared.proposal(template)?, Vec::new())
            .map_err(|error| usage(format!("asset charge: {error}"), CHARGE_USAGE))?
    };
    let basis = intent
        .proposal()
        .asset_charge_basis()
        .map_err(|error| usage(format!("asset charge: {error}"), CHARGE_USAGE))?
        .ok_or_else(|| usage("review has no native asset-charge basis", CHARGE_USAGE))?;
    if intent.proposal().class != EntryClass::ADJUSTING || intent.proposal().extensions.len() != 1 {
        return Err(usage(
            "review must be an Adjusting entry with one asset-charge basis",
            CHARGE_USAGE,
        ));
    }
    let schedule = book
        .asset_schedules(None, &capability)??
        .into_iter()
        .find(|schedule| schedule.entry == basis.schedule)
        .ok_or_else(|| {
            usage(
                "review's exact immutable asset schedule is missing",
                CHARGE_USAGE,
            )
        })?;
    if schedule.spec.kind != kind {
        return Err(usage(
            "the command does not match the schedule's depreciation/amortization kind",
            CHARGE_USAGE,
        ));
    }
    if review_only {
        let (cost, target, recognized, delta) = preview_amounts
            .ok_or_else(|| Fail::Internal("asset review is missing its derived amounts".into()))?;
        let render = |amount| render_amount(amount, &book.context().units).map(s);
        let legs = intent
            .proposal()
            .legs
            .iter()
            .enumerate()
            .map(|(ordinal, leg)| {
                Ok(obj(vec![
                    ("ordinal", Json::Int(ordinal as i128)),
                    ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
                    (
                        "side",
                        s(if leg.side == Side::Debit {
                            "debit"
                        } else {
                            "credit"
                        }),
                    ),
                    (
                        "amount",
                        s(render_amount(leg.amount, &book.context().units)?),
                    ),
                    (
                        "dimensions",
                        Json::Arr(
                            leg.dimension_set
                                .iter()
                                .map(|(dimension, value)| {
                                    obj(vec![
                                        ("dimension", Json::Int(i128::from(*dimension))),
                                        ("value", s(format!("{:032x}", value.0))),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]))
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        return emit_review(
            &ctx.out,
            &ctx.files,
            args,
            &book,
            &intent,
            (
                "asset_charge_review",
                "Asset charge, not posted yet",
                &Completion {
                    record: match kind {
                        AssetCostKind::Depreciation => "fa depreciate",
                        AssetCostKind::Amortization => "fa amortize",
                    },
                    options: "",
                    approval: ApprovalNeed::IfAsked,
                },
            ),
            vec![
                ("kind", s(kind.name())),
                (
                    "schedule_entry",
                    s(format!("{:032x}", basis.schedule.vid.0)),
                ),
                ("schedule_digest", s(hex(&basis.schedule.entry_digest))),
                ("period", s(&basis.through_period.code)),
                ("known_at", Json::Int(i128::from(basis.known_at.0))),
                ("cost", render(cost)?),
                ("target", render(target)?),
                ("recognized", render(recognized)?),
                ("delta", render(delta)?),
                ("legs", Json::Arr(legs)),
            ],
        );
    }
    if let Some(name) = draft {
        return plan_intent_into_draft(&ctx.out, &mut book, capability, name, intent);
    }
    if args.switch("--dry-run") {
        let plan = book.plan(intent, &capability)??;
        return emit_post_plan(&ctx.out, &book, &ctx.files, args, &plan, &capability);
    }
    let posted = book.post(fa_journal::PostRequest {
        proposal: intent.proposal().clone(),
        approvals: intent.approvals().to_vec(),
        capability,
        plan_certificate: None,
    })??;
    ctx.out.at_book(&book)?;
    emit_posted(&ctx.out, posted, "Adjusting", false, None, None)
}

const ASSET_DISPOSE_USAGE: &str = "fa asset dispose --schedule NAME --date YYYY-MM-DD --proceeds AMOUNT --gain-loss ACCOUNT --final-period none|half|full [--proceeds-account ACCOUNT] [--fraction N/D] [--kind sale|scrap|trade-in] [--new-asset ACCOUNT] [--rounding-law HalfEven] --key KEY --evidence D:<oid> [--dry-run [--plan-out FILE]]";
const ASSET_IMPAIR_USAGE: &str = "fa asset impair --schedule NAME --date YYYY-MM-DD --carrying AMOUNT --loss ACCOUNT --framework us-gaap|ifrs [--reversal] --key KEY --evidence D:<oid> [--dry-run [--plan-out FILE]]";

fn parse_fraction(raw: &str) -> Result<AssetFraction, Fail> {
    let (num, den) = raw.split_once('/').ok_or_else(|| {
        usage(
            "--fraction must have the form N/D (e.g. 1/2)",
            ASSET_DISPOSE_USAGE,
        )
    })?;
    let numerator: u64 = num.trim().parse().map_err(|_| {
        usage(
            "--fraction numerator must be a positive integer",
            ASSET_DISPOSE_USAGE,
        )
    })?;
    let denominator: u64 = den.trim().parse().map_err(|_| {
        usage(
            "--fraction denominator must be a positive integer",
            ASSET_DISPOSE_USAGE,
        )
    })?;
    AssetFraction::new(numerator, denominator).ok_or_else(|| {
        usage(
            "--fraction must satisfy 0 < numerator <= denominator",
            ASSET_DISPOSE_USAGE,
        )
    })
}

fn period_code_for_date(
    book: &Book,
    capability: &Capability,
    date: DateDay,
) -> Result<String, Fail> {
    let periods = book.periods(capability)??;
    periods
        .into_iter()
        .find(|p| p.kind == fa_time::PeriodKind::Normal && p.start <= date && date < p.end)
        .map(|p| p.code)
        .ok_or_else(|| {
            usage(
                format!("no installed normal period contains date {date}"),
                "create and open the fiscal year containing --date first",
            )
        })
}

/// `fa asset dispose|impair ...` (`fa-r8zg.40`).
pub(crate) fn asset_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("dispose") => asset_dispose(ctx, args),
        Some("impair") => asset_impair(ctx, args),
        _ => Err(usage(
            "asset requires a subcommand: dispose or impair",
            ASSET_DISPOSE_USAGE,
        )),
    }
}

fn asset_dispose(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "asset dispose takes named flags only",
            ASSET_DISPOSE_USAGE,
        ));
    }
    options(
        args,
        &[
            "--schedule",
            "--date",
            "--proceeds",
            "--proceeds-account",
            "--gain-loss",
            "--final-period",
            "--fraction",
            "--kind",
            "--new-asset",
            "--rounding-law",
            "--key",
            "--description",
            "--evidence",
            "--plan-out",
        ],
        &["--dry-run"],
    )?;
    check_post_planning_options(args)?;

    let schedule_name = required(args, "--schedule")?.to_string();
    let disposal_date = DateDay::parse(required(args, "--date")?)
        .map_err(|e| usage(format!("--date: {e}"), ASSET_DISPOSE_USAGE))?;
    let final_period_raw = required(args, "--final-period").map_err(|_| {
        usage(
            "--final-period none|half|full is required (no default convention)",
            ASSET_DISPOSE_USAGE,
        )
    })?;
    let final_period = FinalPeriodConvention::from_name(final_period_raw).ok_or_else(|| {
        usage(
            format!("--final-period must be none, half or full, not `{final_period_raw}`"),
            ASSET_DISPOSE_USAGE,
        )
    })?;
    let fraction = match args.flag("--fraction") {
        Some(raw) => parse_fraction(raw)?,
        None => AssetFraction::FULL,
    };
    let rounding_law = match args.flag("--rounding-law") {
        Some(raw) => RoundingLaw::from_name(raw).ok_or_else(|| {
            usage(
                format!("unknown --rounding-law `{raw}`"),
                ASSET_DISPOSE_USAGE,
            )
        })?,
        None => RoundingLaw::HalfEven,
    };
    let gain_loss_code = required(args, "--gain-loss")?.to_string();
    let proceeds_raw = required(args, "--proceeds")?.to_string();
    let key = required(args, "--key")?.as_bytes().to_vec();

    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let dry_run = args.switch("--dry-run");
    if !dry_run {
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit(book, &capability, Op::Post))?;

    let schedule = book
        .asset_schedules(None, &capability)??
        .into_iter()
        .find(|s| s.spec.name == schedule_name)
        .ok_or_else(|| {
            usage(
                format!("asset schedule `{schedule_name}` does not exist"),
                "fa schedule asset list",
            )
        })?;
    let proceeds = fa_journal::parse_amount_on(
        &book.context().units,
        book.unit_cutovers(),
        &proceeds_raw,
        disposal_date,
    )
    .map_err(|e| usage(format!("--proceeds: {e}"), ASSET_DISPOSE_USAGE))?;
    let kind = match args.flag("--kind") {
        Some(raw) => AssetDisposalKind::from_name(raw).ok_or_else(|| {
            usage(
                format!("--kind must be sale, scrap or trade-in, not `{raw}`"),
                ASSET_DISPOSE_USAGE,
            )
        })?,
        None if args.flag("--new-asset").is_some() => AssetDisposalKind::TradeIn,
        None if proceeds.mantissa == 0 && args.flag("--proceeds-account").is_none() => {
            AssetDisposalKind::Scrap
        }
        None => AssetDisposalKind::Sale,
    };
    let book_id = book.context().book_id;
    let proceeds_account = args
        .flag("--proceeds-account")
        .map(|code| account_vid(book_id, code));
    let replacement_asset_account = args
        .flag("--new-asset")
        .map(|code| account_vid(book_id, code));
    let gain_loss_account = account_vid(book_id, &gain_loss_code);
    let period_code = period_code_for_date(&book, &capability, disposal_date)?;
    let evidence = crate::document::parse_evidence(&obj(Vec::new()), args, &mut book)?;
    let description = args.flag("--description").unwrap_or("Fixed-asset disposal");
    let template = charge_template(
        &book,
        principal,
        &period_code,
        disposal_date,
        key,
        description,
        evidence,
    )?;
    let request = AssetDisposalRequest {
        schedule: schedule.entry,
        kind,
        disposal_date,
        final_period,
        fraction,
        proceeds,
        proceeds_account,
        gain_loss_account,
        rounding_law,
        replacement_asset_account,
    };
    let prepared = book.prepare_asset_disposal(&capability, &request, &template)??;
    let intent = PostIntent::new(prepared.proposal(template)?, Vec::new())
        .map_err(|e| usage(format!("asset disposal: {e}"), ASSET_DISPOSE_USAGE))?;
    if dry_run {
        let plan = book.plan(intent, &capability)??;
        return emit_post_plan(&ctx.out, &book, &ctx.files, args, &plan, &capability);
    }
    let posted = book.post(fa_journal::PostRequest {
        proposal: intent.proposal().clone(),
        approvals: intent.approvals().to_vec(),
        capability,
        plan_certificate: None,
    })??;
    ctx.out.at_book(&book)?;
    emit_posted(&ctx.out, posted, "Adjusting", false, None, None)
}

fn asset_impair(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "asset impair takes named flags only",
            ASSET_IMPAIR_USAGE,
        ));
    }
    options(
        args,
        &[
            "--schedule",
            "--date",
            "--carrying",
            "--loss",
            "--framework",
            "--key",
            "--description",
            "--evidence",
            "--plan-out",
        ],
        &["--reversal", "--dry-run"],
    )?;
    check_post_planning_options(args)?;

    let schedule_name = required(args, "--schedule")?.to_string();
    let impairment_date = DateDay::parse(required(args, "--date")?)
        .map_err(|e| usage(format!("--date: {e}"), ASSET_IMPAIR_USAGE))?;
    let framework_raw = required(args, "--framework")?;
    let framework = ReportingFramework::from_name(framework_raw).ok_or_else(|| {
        usage(
            format!("--framework must be us-gaap or ifrs, not `{framework_raw}`"),
            ASSET_IMPAIR_USAGE,
        )
    })?;
    let carrying_raw = required(args, "--carrying")?.to_string();
    let loss_code = required(args, "--loss")?.to_string();
    let key = required(args, "--key")?.as_bytes().to_vec();
    let is_reversal = args.switch("--reversal");

    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let dry_run = args.switch("--dry-run");
    if !dry_run {
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit(book, &capability, Op::Post))?;

    let schedule = book
        .asset_schedules(None, &capability)??
        .into_iter()
        .find(|s| s.spec.name == schedule_name)
        .ok_or_else(|| {
            usage(
                format!("asset schedule `{schedule_name}` does not exist"),
                "fa schedule asset list",
            )
        })?;
    let recoverable_amount = fa_journal::parse_amount_on(
        &book.context().units,
        book.unit_cutovers(),
        &carrying_raw,
        impairment_date,
    )
    .map_err(|e| usage(format!("--carrying: {e}"), ASSET_IMPAIR_USAGE))?;
    let evidence = crate::document::parse_evidence(&obj(Vec::new()), args, &mut book)?;
    let memo_document = evidence.first().map(|ev| ev.document_oid).ok_or_else(|| {
        usage(
            "asset impair requires a memo --evidence D:<oid> document",
            ASSET_IMPAIR_USAGE,
        )
    })?;
    let period_code = period_code_for_date(&book, &capability, impairment_date)?;
    let description = args.flag("--description").unwrap_or(if is_reversal {
        "Fixed-asset impairment reversal"
    } else {
        "Fixed-asset impairment"
    });
    let template = charge_template(
        &book,
        principal,
        &period_code,
        impairment_date,
        key,
        description,
        evidence,
    )?;
    let request = AssetImpairmentRequest {
        schedule: schedule.entry,
        impairment_date,
        framework,
        recoverable_amount,
        impairment_loss_account: account_vid(book.context().book_id, &loss_code),
        is_reversal,
        memo_document,
    };
    let prepared = book.prepare_asset_impairment(&capability, &request, &template)??;
    let intent = PostIntent::new(prepared.proposal(template)?, Vec::new())
        .map_err(|e| usage(format!("asset impairment: {e}"), ASSET_IMPAIR_USAGE))?;
    if dry_run {
        let plan = book.plan(intent, &capability)??;
        return emit_post_plan(&ctx.out, &book, &ctx.files, args, &plan, &capability);
    }
    let posted = book.post(fa_journal::PostRequest {
        proposal: intent.proposal().clone(),
        approvals: intent.approvals().to_vec(),
        capability,
        plan_certificate: None,
    })??;
    ctx.out.at_book(&book)?;
    emit_posted(&ctx.out, posted, "Adjusting", false, None, None)
}

/// `fa verify assets [--as-known-at HEAD|<seq>]` (`fa-r8zg.40`).
/// Ties scheduled cost and accumulated depreciation to ledger accounts and
/// lists non-scheduled fixed-asset accounts (e.g. Land) as `"not scheduled"`.
pub(crate) fn verify_assets(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2
        || args.flag("--period").is_some()
        || args.flag("--fiscal-year").is_some()
    {
        return Err(usage(
            "verify assets checks the fixed-asset register against the ledger at one recorded prefix and takes no period filter",
            "fa verify assets [--as-known-at HEAD|<seq>] --book <dir> --json",
        ));
    }
    let capability = ctx.capability(args, &["read", "verify"])?;
    let out = &ctx.out;
    let mut resolved_known_at = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        admit(book, &capability, Op::Verify)?;
        let (known_at, _) = known_at_read_flag(args, book, out, &capability)?;
        resolved_known_at = Some(known_at);
        Ok(())
    })?;
    let known_at = resolved_known_at.flatten();
    let rec = book.reconcile_asset_register(known_at, &capability)??;
    out.at_prefix(&book, rec.known_at);
    let render = |amt| render_amount(amt, &book.context().units).map(s);

    let schedules = rec
        .schedules
        .iter()
        .map(|row| {
            Ok(obj(vec![
                ("name", s(&row.schedule.spec.name)),
                ("kind", s(row.schedule.spec.kind.name())),
                ("original_cost", render(row.original_cost)?),
                ("active_cost", render(row.active_cost)?),
                ("accumulated", render(row.accumulated)?),
                ("carrying_amount", render(row.carrying_amount)?),
                ("net_impairment", render(row.net_impairment)?),
                (
                    "retired_by",
                    row.retired_by
                        .map_or(Json::Null, |r| s(format!("{:032x}", r.vid.0))),
                ),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let account_ties = rec
        .account_ties
        .iter()
        .map(|row| {
            Ok(obj(vec![
                ("account", s(&row.account_code)),
                ("name", s(&row.account_name)),
                (
                    "is_accumulated_contra",
                    Json::Bool(row.is_accumulated_contra),
                ),
                ("register_balance", render(row.register_balance)?),
                ("ledger_balance", render(row.ledger_balance)?),
                ("difference", render(row.difference)?),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let unscheduled = rec
        .unscheduled_assets
        .iter()
        .map(|row| {
            Ok(obj(vec![
                ("account", s(&row.account_code)),
                ("name", s(&row.account_name)),
                ("status", s(row.status)),
                ("ledger_balance", render(row.ledger_balance)?),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let differences = rec
        .differences
        .iter()
        .map(|row| {
            Ok(obj(vec![
                ("account", s(&row.account_code)),
                (
                    "is_accumulated_contra",
                    Json::Bool(row.is_accumulated_contra),
                ),
                ("register_balance", render(row.register_balance)?),
                ("ledger_balance", render(row.ledger_balance)?),
                ("difference", render(row.difference)?),
                ("detail", s(&row.detail)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;

    let fields = vec![
        ("known_at", Json::Int(i128::from(rec.known_at.0))),
        ("tied", Json::Bool(rec.tied())),
        ("schedules", Json::Arr(schedules)),
        ("account_ties", Json::Arr(account_ties)),
        ("unscheduled_assets", Json::Arr(unscheduled)),
        ("differences", Json::Arr(differences)),
        ("total_scheduled_cost", render(rec.total_scheduled_cost)?),
        (
            "total_scheduled_accumulated",
            render(rec.total_scheduled_accumulated)?,
        ),
        (
            "total_unscheduled_cost",
            render(rec.total_unscheduled_cost)?,
        ),
        (
            "total_ledger_scheduled_cost",
            render(rec.total_ledger_scheduled_cost)?,
        ),
        (
            "total_ledger_scheduled_accumulated",
            render(rec.total_ledger_scheduled_accumulated)?,
        ),
    ];

    if rec.tied() {
        let mut lines = vec![format!(
            "asset register tied to ledger at sequence {}: {} scheduled asset(s), {} unscheduled asset account(s)",
            rec.known_at.0,
            rec.schedules.len(),
            rec.unscheduled_assets.len()
        )];
        for u in &rec.unscheduled_assets {
            lines.push(format!(
                "  {} {}: {} ({})",
                u.account_code,
                u.account_name,
                render_amount(u.ledger_balance, &book.context().units)?,
                u.status
            ));
        }
        out.event("assets_verified", fields, &lines.join("\n"));
        Ok(())
    } else {
        let summary = rec
            .differences
            .iter()
            .map(|d| d.detail.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let unnamed = rec
            .differences
            .iter()
            .flat_map(|d| &d.unnamed_credits)
            .next();
        let fix = match unnamed {
            Some((source, leg)) => format!(
                "`fa entry show {:032x}` lists the legs. If leg {leg} belongs to an asset that has no schedule yet, create that schedule with --accumulated-leg {leg}. If its schedule was created without the leg, its terms cannot change: reverse its charges and then the entry with `fa reverse <vid> --reason DataEntryError`, post the entry again and schedule the asset under a new name with --accumulated-leg",
                source.0
            ),
            None => "reverse any hand-posted sale/retirement and post it through `fa asset dispose --schedule <name> ... --final-period none|half|full`"
                .to_string(),
        };
        Err(Fail::Verification {
            message: format!("asset register does not tie to ledger: {summary}"),
            detail: obj(fields),
            cite: Some("plan §7.6 / fa-r8zg.40 (fixed-asset register-to-ledger tie-out)".into()),
            fix: Some(fix),
        })
    }
}
