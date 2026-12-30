//! Mechanical fiscal-year closing through the real posting kernel.
//!
//! A portable review is the existing canonical PostIntent: its sealed proposal
//! survives approval commits. The intrinsic basis is independently recomputed
//! during native planning; a PostPlan then guards the publication frontier.
//! Agents can retain that unchanged review in an otherwise empty owned draft;
//! rehearsal uses scratch state and independent promotion requires Close.

mod draft_review;
mod rehearsal;
mod run;
pub(crate) use draft_review::render_draft_diff;
pub(crate) use rehearsal::render as render_close_run_rehearsal;

use std::collections::BTreeMap;

use fa::{Book, ClosingResidual, PostIntent, PreparedYearEndClose, YearEndCloseRequest};
use fa_model::{
    ApprovalRef, EntryClass, EntryOrigin, EntryPayload, Id128, Oid, PeriodRef, account_vid,
    domain_digest,
};
use fa_money::{Amount, Side};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::cli::{
    ApprovalNeed, Completion, Ctx, EXCLUDED_QUANTITY_UNITS, Fail, Out, check_post_planning_options,
    emit_post_plan, emit_posted, excluded_quantities_json, hex, parse_digest, parse_vid,
    quoted_argument, read_review_bytes, registered_unit_code, render_amount, review_author,
    steps_text, usage, write_review_file,
};
use crate::json::{Json, obj, s};

const EXAMPLE: &str =
    "fa close year-end --fiscal-year 2026 --period FY2026-CLOSE --key close-2026 --review-only";
const FLAGS: &[&str] = &[
    "--fiscal-year",
    "--period",
    "--account",
    "--rate",
    "--rate-binding",
    "--entity",
    "--key",
    "--description",
    "--evidence",
    "--approval",
    "--review",
    "--review-out",
    "--digest",
    "--plan-out",
    "--route",
    "--effective-from",
    "--as-of",
    "--as-known-at",
    "--draft",
    "--staged-draft",
    "--scenario",
    "--certificate-out",
    "--run",
    "--tasks",
    "--task",
    "--plan",
    "--reason",
    "--rehearsal",
    "--package-audience",
    "--statement",
    "--comparative",
    "--schedule-entry",
    "--accept-waiting",
];
const SWITCHES: &[&str] = &[
    "--dry-run",
    "--review-only",
    "--case-review",
    "--certify",
    "--functional",
    "--allocate-open-items",
    "--include-recurring",
];

pub(crate) fn inline_task_input(value: &str) -> bool {
    value.trim_start().starts_with(['[', '{'])
}

fn close_subcommand(args: &Args) -> Result<&str, Fail> {
    let [_, subcommand] = args.positional.as_slice() else {
        return Err(usage(
            "close needs one subcommand and named options",
            EXAMPLE,
        ));
    };
    if subcommand != "dry-run"
        && (args.switch("--include-recurring") || args.flag("--staged-draft").is_some())
    {
        return Err(usage(
            "--include-recurring and --staged-draft apply only to a close dry-run",
            draft_review::RECURRING_EXAMPLE,
        ));
    }
    Ok(subcommand)
}

pub(crate) fn validate_timed_close_arguments(args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("step") => run::close_step_arguments(args).map(drop),
        Some("run") => run::close_run_arguments(args).map(drop),
        _ => Ok(()),
    }
}

pub(crate) fn close_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match close_subcommand(args)? {
        "map" => set_routes(ctx, args),
        "routes" => show_routes(ctx, args),
        "year-end" => year_end(ctx, args),
        "dry-run" if args.switch("--include-recurring") => draft_review::run_recurring(ctx, args),
        "dry-run" if args.flag("--run").is_some() => rehearsal::run(ctx, args),
        "dry-run" if args.flag("--draft").is_some() => draft_review::run(ctx, args),
        "dry-run" => draft_review::discover_assets(ctx, args),
        "stage-assets" => draft_review::stage_assets(ctx, args),
        "stage-fx" => crate::fx_revaluation::stage(ctx, args),
        "fx-rates" => crate::fx_revaluation::closing_rates(ctx, args),
        "bank-coverage" => bank_coverage(ctx, args),
        "start" => run::start(ctx, args),
        "status" => run::status(ctx, args),
        "step" => run::step(ctx, args),
        "run" => run::execute(ctx, args),
        _ => Err(usage(
            "close has map, routes, year-end, dry-run, stage-assets, stage-fx, fx-rates, bank-coverage, start, status, step and run subcommands",
            EXAMPLE,
        )),
    }
}

fn bank_coverage(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(args, &["--period", "--as-known-at"], &[])?;
    let period = required(args, "--period")?;
    let requested = known_at(args)?;
    let capability = ctx.capability(args, &["read", "reconcile"])?;
    let mut admitted = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        let at = book.admit_bank_match_history(&capability, requested)??;
        if at.0 == 0 {
            return Err(usage(
                "bank coverage needs a recorded sequence greater than zero",
                "fa close bank-coverage --period FY2026-P03 --as-known-at <seq> --json",
            ));
        }
        admitted = Some(at);
        Ok(())
    })?;
    let at = admitted.ok_or_else(|| Fail::Internal("admitted bank prefix is absent".into()))?;
    let coverage = book.discover_bank_instrument_coverage(period, Some(at), &capability)??;
    ctx.out.at_prefix(&book, at);
    ctx.out.effective(format!("period:{period}"));
    let manifest_oids: Vec<_> = coverage
        .manifest_oids()
        .iter()
        .map(|oid| s(hex(&oid.0)))
        .collect();
    let mut human = format!(
        "{} bank instruments covered for {period} at sequence {}",
        coverage.instruments().len(),
        at.0
    );
    for item in coverage.instruments() {
        use std::fmt::Write;
        let _ = write!(human, "\n{}  D:{}", item.code, hex(&item.manifest_oid.0));
    }
    ctx.out.event(
        "close_bank_coverage",
        vec![
            ("period", s(coverage.period())),
            ("manifest_oids", Json::Arr(manifest_oids)),
            (
                "coverage",
                rehearsal::bank_coverage_json(
                    coverage.known_at(),
                    coverage.inventory_digest(),
                    coverage.source_digest(),
                    coverage.instruments(),
                ),
            ),
        ],
        &human,
    );
    Ok(())
}

fn options(args: &Args, flags: &[&str], switches: &[&str]) -> Result<(), Fail> {
    for flag in FLAGS {
        let values = args.flag_all(flag);
        if !values.is_empty() && !flags.contains(flag) {
            return Err(usage(
                format!("{flag} is not used by this close operation"),
                EXAMPLE,
            ));
        }
        if values.len() > 1
            && !matches!(
                *flag,
                "--route"
                    | "--evidence"
                    | "--approval"
                    | "--statement"
                    | "--comparative"
                    | "--staged-draft"
            )
        {
            return Err(usage(format!("{flag} must be supplied only once"), EXAMPLE));
        }
    }
    for switch in SWITCHES {
        if args.switch(switch) && !switches.contains(switch) {
            return Err(usage(
                format!("{switch} is not used by this close operation"),
                EXAMPLE,
            ));
        }
    }
    Ok(())
}

fn required<'a>(args: &'a Args, flag: &str) -> Result<&'a str, Fail> {
    args.flag(flag)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| usage(format!("{flag} is required"), EXAMPLE))
}

fn day(args: &Args, flag: &str) -> Result<DateDay, Fail> {
    let value = required(args, flag)?;
    DateDay::parse(value).map_err(|error| {
        usage(
            format!("{flag} {value}: {error:?}"),
            format!("{flag} YYYY-MM-DD"),
        )
    })
}

fn fiscal_year(value: &str) -> Result<i32, Fail> {
    value
        .strip_prefix("FY")
        .unwrap_or(value)
        .parse()
        .map_err(|_| {
            usage(
                "fiscal year must be an integer or FY followed by an integer",
                EXAMPLE,
            )
        })
}

fn known_at(args: &Args) -> Result<Option<CommitSeq>, Fail> {
    args.flag("--as-known-at")
        .map(|value| {
            value.parse::<u64>().map(CommitSeq).map_err(|_| {
                usage(
                    "--as-known-at requires a recorded sequence",
                    "--as-known-at <sequence>",
                )
            })
        })
        .transpose()
}

fn require_ops(capability: &fa::Capability, ops: &[fa::Op]) -> Result<(), Fail> {
    for op in ops {
        fa_policy::require(capability, *op, "year-end closing")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    Ok(())
}

/// Admit current whole-book reads and their scope before the CLI stamps a
/// book coordinate or reads a caller-specified review file.
fn admit_history(book: &Book, capability: &fa::Capability) -> Result<(), Fail> {
    let _ = book.closing_routes_at(DateDay(0), None, capability)??;
    Ok(())
}

fn set_routes(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &["--route", "--effective-from", "--key", "--description"],
        &[],
    )?;
    let effective_from = day(args, "--effective-from")?;
    let key = required(args, "--key")?;
    let pairs = args.flag_all("--route");
    if pairs.is_empty() {
        return Err(usage(
            "a complete closing map needs at least one --route <nominal>:<equity>",
            "fa close map --route 4000:3000 --route 6000:3000 --effective-from 2026-01-01 --key close-map-2026",
        ));
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "schema_change"])?;
    require_ops(&capability, &[fa::Op::Read, fa::Op::SchemaChange])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        if capability.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        admit_history(book, &capability)
    })?;
    let mut routes = BTreeMap::new();
    for pair in pairs {
        let Some((source, equity)) = pair.split_once(':').filter(|(source, equity)| {
            !source.is_empty() && !equity.is_empty() && !equity.contains(':')
        }) else {
            return Err(usage(
                "--route requires <nominal-account-code>:<equity-account-code>",
                EXAMPLE,
            ));
        };
        let source = account_vid(book.context().book_id, source);
        let equity = account_vid(book.context().book_id, equity);
        if routes.insert(source, equity).is_some() {
            return Err(usage(
                "a closing map repeats a nominal account",
                "include each nominal account once",
            ));
        }
    }
    let count = routes.len();
    let description = book.seal_text(
        args.flag("--description")
            .unwrap_or("Year-end closing routes"),
    )?;
    let recorded = book.set_closing_routes(
        fa::ClosingRoutesRequest {
            principal,
            effective_from,
            routes,
            idempotency_key: key.as_bytes().to_vec(),
            description,
        },
        &capability,
    )??;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "closing_routes_recorded",
        vec![
            ("effective_from", s(effective_from.to_string())),
            ("routes", Json::Int(count as i128)),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("digest", s(hex(&recorded.digest))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!("closing routes: {count} nominal accounts, effective {effective_from}"),
    );
    Ok(())
}

fn show_routes(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(args, &["--as-of", "--as-known-at"], &[])?;
    let effective = day(args, "--as-of")?;
    let requested_at = known_at(args)?;
    let capability = ctx.capability(args, &["read"])?;
    let mut admitted_at = None;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let at = book
            .read_scope(capability.holder(), &capability)??
            .admit_whole_book(requested_at)??;
        if requested_at.is_some() && book.is_future_recorded_seq(&capability, at)?? {
            return Err(Fail::Refusal(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                "closing routing history cannot select a future recorded sequence",
                "plan §7.5 (journaled closing routes)",
                "select HEAD or an existing recorded sequence",
            )));
        }
        admitted_at = Some(at);
        Ok(())
    })?;
    let at =
        admitted_at.ok_or_else(|| Fail::Internal("closing routing history is missing".into()))?;
    let routes = book.closing_routes_at(effective, Some(at), &capability)??;
    let accounts = book.accounts_at(at, &capability)??;
    let accounts: BTreeMap<_, _> = accounts
        .into_iter()
        .map(|row| (row.vid, row.code))
        .collect();
    let rows = routes
        .as_ref()
        .map(|map| {
            map.routes
                .iter()
                .map(|(source, equity)| {
                    obj(vec![
                        (
                            "account",
                            s(accounts.get(source).map(String::as_str).unwrap_or("")),
                        ),
                        ("account_vid", s(format!("{:032x}", source.0))),
                        (
                            "closes_to",
                            s(accounts.get(equity).map(String::as_str).unwrap_or("")),
                        ),
                        ("equity_vid", s(format!("{:032x}", equity.0))),
                    ])
                })
                .collect()
        })
        .unwrap_or_default();
    ctx.out.at_prefix(&book, at);
    ctx.out.effective(format!("as-of:{effective}"));
    ctx.out.event(
        "closing_routes",
        vec![
            ("as_of", s(effective.to_string())),
            ("known_at", Json::Int(i128::from(at.0))),
            ("found", Json::Bool(routes.is_some())),
            (
                "effective_from",
                routes
                    .as_ref()
                    .map_or(Json::Null, |map| s(map.effective_from.to_string())),
            ),
            (
                "control_entry",
                routes
                    .as_ref()
                    .map_or(Json::Null, |map| s(format!("{:032x}", map.control_entry.0))),
            ),
            (
                "recorded_at",
                routes
                    .as_ref()
                    .map_or(Json::Null, |map| Json::Int(i128::from(map.recorded_at.0))),
            ),
            (
                "digest",
                routes
                    .as_ref()
                    .map_or(Json::Null, |map| s(hex(&map.digest))),
            ),
            ("routes", Json::Arr(rows)),
        ],
        &format!(
            "closing routes as of {effective}, recorded through {}",
            at.0
        ),
    );
    Ok(())
}

/// The shares, hours and other quantities on the year's income and expense
/// accounts, which are no money to close: the event field and the end of the
/// sentence about the close.
fn quantities_left(units: &BTreeMap<String, u64>) -> (Json, String) {
    let quantities: Vec<_> = units
        .iter()
        .map(|(unit, legs)| (None, unit.as_str(), *legs))
        .collect();
    let codes: Vec<_> = units.keys().map(String::as_str).collect();
    let note = if codes.is_empty() {
        String::new()
    } else {
        format!(
            "; what is held in {} is no money and stays on its accounts",
            codes.join(", ")
        )
    };
    (excluded_quantities_json(&quantities), note)
}

fn residuals(rows: &[ClosingResidual], book: &Book) -> Result<Json, Fail> {
    Ok(Json::Arr(
        rows.iter()
            .map(|row| {
                Ok(obj(vec![
                    ("account", s(&row.account_code)),
                    ("account_vid", s(format!("{:032x}", row.account.0))),
                    ("closes_to", s(format!("{:032x}", row.closes_to.0))),
                    (
                        "entity",
                        row.entity
                            .map_or(Json::Null, |entity| s(format!("{:032x}", entity.0))),
                    ),
                    (
                        "fund",
                        row.fund
                            .map_or(Json::Null, |fund| s(format!("{:032x}", fund.0))),
                    ),
                    ("unit_id", Json::Int(i128::from(row.unit.0))),
                    (
                        "net",
                        s(render_amount(
                            Amount::new(row.unit, row.net),
                            &book.context().units,
                        )?),
                    ),
                    (
                        "base_net",
                        s(render_amount(
                            Amount::new(row.base_unit, row.base_net),
                            &book.context().units,
                        )?),
                    ),
                ]))
            })
            .collect::<Result<Vec<_>, Fail>>()?,
    ))
}

fn leg_preview(
    proposal: &EntryPayload,
    book: &Book,
    capability: &fa_policy::Capability,
) -> Result<Json, Fail> {
    let accounts: BTreeMap<_, _> = book
        .accounts(capability)??
        .into_iter()
        .map(|row| (row.vid, row.code))
        .collect();
    Ok(Json::Arr(
        proposal
            .legs
            .iter()
            .enumerate()
            .map(|(ordinal, leg)| {
                let code = accounts.get(&leg.account_ref).ok_or_else(|| {
                    Fail::Internal("prepared closing leg names a missing account".into())
                })?;
                let dimension = |id| {
                    leg.dimension_set
                        .iter()
                        .find(|(dimension, _)| *dimension == id)
                        .map_or(Json::Null, |(_, value)| s(format!("{:032x}", value.0)))
                };
                Ok(obj(vec![
                    ("ordinal", Json::Int(ordinal as i128)),
                    ("account", s(code)),
                    ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
                    ("entity", dimension(1)),
                    ("fund", dimension(7)),
                    (
                        "side",
                        s(match leg.side {
                            Side::Debit => "debit",
                            Side::Credit => "credit",
                        }),
                    ),
                    (
                        "amount",
                        s(render_amount(leg.amount, &book.context().units)?),
                    ),
                    (
                        "base_amount",
                        leg.base_amount
                            .map(|amount| render_amount(amount, &book.context().units).map(s))
                            .transpose()?
                            .unwrap_or(Json::Null),
                    ),
                ]))
            })
            .collect::<Result<Vec<_>, Fail>>()?,
    ))
}

fn proposal(
    book: &mut Book,
    args: &Args,
    prepared: &PreparedYearEndClose,
    principal: VId,
) -> Result<EntryPayload, Fail> {
    let key = required(args, "--key")?;
    let evidence = crate::document::parse_evidence(&obj(Vec::new()), args, book)?;
    let book_id = book.context().book_id;
    let description = args.flag("--description").map_or_else(
        || format!("Year-end close FY{}", prepared.request().fiscal_year),
        str::to_string,
    );
    Ok(prepared.proposal(EntryPayload {
        schema_minor: 1,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::CLOSING,
        effective_date: prepared.closing_date(),
        document_date: None,
        description: book.seal_text(&description)?,
        effective_period: Some(PeriodRef {
            calendar: book.context().calendar.id.clone(),
            code: prepared.request().closing_period.clone(),
        }),
        legs: Vec::new(),
        control: None,
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: key.as_bytes().to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid(domain_digest(
                b"fa:intent:v1",
                &[&book_id.0, &principal.0.to_le_bytes(), key.as_bytes()],
            )),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: None,
        evidence,
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    })?)
}

fn year_end(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &[
            "--fiscal-year",
            "--period",
            "--key",
            "--description",
            "--evidence",
            "--approval",
            "--review",
            "--review-out",
            "--digest",
            "--plan-out",
            "--draft",
            "--scenario",
        ],
        &["--dry-run", "--review-only", "--case-review"],
    )?;
    check_post_planning_options(args)?;
    let review_only = args.switch("--review-only") || args.flag("--review-out").is_some();
    if review_only && args.switch("--dry-run") {
        return Err(usage(
            "choose a proposal review or a native --dry-run plan",
            EXAMPLE,
        ));
    }
    let draft = args.flag("--draft");
    let scenario = args.flag("--scenario");
    let case_review = args.switch("--case-review");
    if case_review && (!review_only || draft.is_some() || scenario.is_some()) {
        return Err(usage(
            "--case-review prepares a Locked-period proposal with --review-only or --review-out; it never posts or appends it",
            "fa close year-end --fiscal-year 2026 --period FY2026-CLOSE --key reclose --case-review --review-out reclose.review",
        ));
    }
    if scenario.is_some()
        && (draft.is_some()
            || review_only
            || args.switch("--dry-run")
            || args.flag("--plan-out").is_some()
            || args.flag("--approval").is_some())
    {
        return Err(usage(
            "--scenario rehearses either an unchanged --review in a case scenario or a derived --fiscal-year/--period reclose in an open-for-scenario branch",
            "fa close year-end --fiscal-year 2025 --period FY2025-CLOSE --key reclose --scenario <open-for-scenario-branch>",
        ));
    }
    if scenario.is_some() {
        let _ = required(args, "--scenario")?;
    }
    if draft.is_some()
        && (args.flag("--review").is_none()
            || review_only
            || args.switch("--dry-run")
            || args.flag("--plan-out").is_some())
    {
        return Err(usage(
            "--draft retains an unchanged reviewed proposal, without a native plan or publication",
            "fa close year-end --review <file|hex|-> --digest <review_digest> --draft <owned-empty-draft>",
        ));
    }
    if draft.is_some() {
        let _ = required(args, "--draft")?;
    }
    let principal = ctx.principal(args);
    let capability = if case_review || (scenario.is_some() && args.flag("--review").is_some()) {
        let capability = ctx.capability(args, &["read", "post", "restate"])?;
        require_ops(&capability, &[fa::Op::Read, fa::Op::Post, fa::Op::Restate])?;
        capability
    } else if review_only || draft.is_some() || scenario.is_some() {
        let capability = ctx.capability(args, &["read", "post"])?;
        require_ops(&capability, &[fa::Op::Read, fa::Op::Post])?;
        capability
    } else {
        let capability = ctx.capability(args, &["read", "post", "close"])?;
        require_ops(&capability, &[fa::Op::Read, fa::Op::Post, fa::Op::Close])?;
        capability
    };
    let bound = ctx.authority().is_some();
    if let Some(path) = args.flag("--review") {
        if review_only
            || [
                "--fiscal-year",
                "--period",
                "--key",
                "--description",
                "--evidence",
            ]
            .iter()
            .any(|flag| args.flag(flag).is_some())
        {
            return Err(usage(
                "a restored closing review supplies the complete unchanged proposal",
                "fa close year-end --review <file|hex|-> --digest <review_digest> [--approval <vid>] --dry-run",
            ));
        }
        let expected = parse_digest(required(args, "--digest")?, "review digest")?;
        if draft.is_none() && scenario.is_none() && !args.switch("--dry-run") {
            if capability.profile() == fa_policy::Profile::Agent {
                return Err(Fail::Refusal(fa_journal::policy::refusal(
                    &fa_policy::Denial::AgentOnTrunk,
                )));
            }
            fa_policy::admit_direct_write(&capability)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        let files = &ctx.files;
        let mut restored = None;
        let mut book = ctx.books.open_admitted(args, |book| {
            admit_history(book, &capability)?;
            let bytes = read_review_bytes(files, path, bound)?;
            let review = PostIntent::decode(&bytes).map_err(|error| {
                usage(
                    format!("invalid closing review: {error}"),
                    "use the unchanged close review bytes",
                )
            })?;
            if review
                .digest()
                .map_err(|error| Fail::Internal(error.to_string()))?
                != expected
                || review.proposal().class != EntryClass::CLOSING
                || !review.approvals().is_empty()
            {
                return Err(usage(
                    "closing review digest or type does not match",
                    "use its independently retained review_digest",
                ));
            }
            restored = Some(with_approvals(review, args)?);
            Ok(())
        })?;
        let intent =
            restored.ok_or_else(|| Fail::Internal("closing review proposal is missing".into()))?;
        if let Some(name) = draft {
            return plan_review_into_draft(&ctx.out, &mut book, capability, name, intent);
        }
        if let Some(name) = scenario {
            return plan_review_into_scenario(&ctx.out, &mut book, capability, name, intent);
        }
        let plan = book.plan(intent, &capability)??;
        if args.switch("--dry-run") {
            return emit_post_plan(&ctx.out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        ctx.out.at_book(&book)?;
        return emit_posted(&ctx.out, posted, "Closing", false, None, None);
    }
    if args.flag("--digest").is_some() || args.flag("--approval").is_some() {
        return Err(usage(
            "approvals and a digest require an unchanged --review",
            EXAMPLE,
        ));
    }
    let request = YearEndCloseRequest {
        fiscal_year: fiscal_year(required(args, "--fiscal-year")?)?,
        closing_period: required(args, "--period")?.to_string(),
    };
    let _ = required(args, "--key")?;
    if !review_only && !args.switch("--dry-run") && scenario.is_none() {
        if capability.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let mut preparation = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        if let Some(name) = scenario {
            preparation = Some(book.prepare_year_end_close_for_open_scenario(
                name,
                &request,
                &capability,
            )??);
        } else {
            preparation = Some(if case_review {
                book.prepare_year_end_close_for_case(&request, &capability)??
            } else if review_only {
                book.prepare_year_end_close_for_draft(&request, &capability)??
            } else {
                book.prepare_year_end_close(&request, &capability)??
            });
        }
        Ok(())
    })?;
    let prepared =
        preparation.ok_or_else(|| Fail::Internal("closing preparation is missing".into()))?;
    ctx.out
        .effective(format!("fiscal-year:{}", request.fiscal_year));
    let (quantities, quantities_note) = quantities_left(prepared.excluded_quantity_units());
    if prepared.is_noop() {
        ctx.out.event(
            "closing_noop",
            vec![
                ("fiscal_year", Json::Int(i128::from(request.fiscal_year))),
                ("period", s(&request.closing_period)),
                ("known_at", Json::Int(i128::from(prepared.known_at().0))),
                (
                    "latest_close",
                    prepared.latest_close().map_or(Json::Null, |close| {
                        s(format!("{:032x}", close.entry_ref.vid.0))
                    }),
                ),
                (EXCLUDED_QUANTITY_UNITS, quantities),
                (
                    "reason",
                    s("all selected nominal balances are zero; no entry was published"),
                ),
            ],
            &format!(
                "year-end close has no residual to transfer; no entry was published{quantities_note}"
            ),
        );
        return Ok(());
    }
    let proposal = proposal(&mut book, args, &prepared, principal)?;
    let intent = PostIntent::new(proposal, Vec::new())
        .map_err(|error| usage(format!("closing proposal: {error}"), EXAMPLE))?;
    if let Some(name) = scenario {
        return plan_review_into_scenario(&ctx.out, &mut book, capability, name, intent);
    }
    if review_only {
        let bytes = intent
            .canonical_bytes()
            .map_err(|error| Fail::Internal(error.to_string()))?;
        let review_digest = intent
            .digest()
            .map_err(|error| Fail::Internal(error.to_string()))?;
        let proposal_digest = intent
            .proposal()
            .proposal_digest()
            .map_err(|error| Fail::Internal(error.to_string()))?;
        let legs = leg_preview(intent.proposal(), &book, &capability)?;
        let balances = residuals(prepared.residuals(), &book)?;
        if let Some(path) = args.flag("--review-out") {
            write_review_file(&ctx.files, path, &bytes)?;
        }
        let steps = if intent.proposal().evidence.is_empty() {
            // The review binds its evidence, and no closing entry posts
            // without any: this one can be read, but not completed.
            evidence_first(args, &request, case_review)?
        } else if case_review {
            // A case's close enters the book with its restatement, so its
            // review goes into the scenario that case will rehearse, never on
            // trunk.
            let mut steps = vec![(
                format!("fa scenario fork <scenario>{} --json", review_author(args)),
                "open the scenario a restatement case can rehearse; skip this where the case has one"
                    .to_string(),
            )];
            steps.extend(
                Completion {
                    record: "fa close year-end",
                    options: "--scenario <scenario>",
                    approval: ApprovalNeed::Never,
                }
                .steps(args, &hex(&review_digest)),
            );
            steps
        } else {
            Completion {
                record: "fa close year-end",
                options: "--yes",
                approval: ApprovalNeed::IfAsked,
            }
            .steps(args, &hex(&review_digest))
        };
        ctx.out.event_with_actions(
            "closing_reviewed",
            vec![
                ("fiscal_year", Json::Int(i128::from(request.fiscal_year))),
                ("period", s(&request.closing_period)),
                ("closing_date", s(prepared.closing_date().to_string())),
                ("known_at", Json::Int(i128::from(prepared.known_at().0))),
                (
                    "routes_entry",
                    s(format!("{:032x}", prepared.routes_entry().0)),
                ),
                ("routes_digest", s(hex(&prepared.routes_digest()))),
                ("source_digest", s(hex(&prepared.source_digest()))),
                (
                    "base_unit",
                    s(registered_unit_code(prepared.unit(), &book.context().units)?),
                ),
                ("valuation_basis", s("retained-carrying-amounts")),
                (
                    "latest_close",
                    prepared.latest_close().map_or(Json::Null, |close| {
                        s(format!("{:032x}", close.entry_ref.vid.0))
                    }),
                ),
                ("residuals", balances),
                (EXCLUDED_QUANTITY_UNITS, quantities),
                ("legs", legs),
                ("review_digest", s(hex(&review_digest))),
                ("proposal_digest", s(hex(&proposal_digest))),
                ("bytes", s(hex(&bytes))),
                ("file", args.flag("--review-out").map_or(Json::Null, s)),
                ("scope", s("year-end-close-proposal")),
            ],
            &format!(
                "review FY{} closing proposal {}; native and retained functional amounts; nothing was published{quantities_note}{}",
                request.fiscal_year,
                hex(&proposal_digest),
                steps_text(&steps)
            ),
            &steps,
        );
        return Ok(());
    }
    let plan = book.plan(intent, &capability)??;
    if args.switch("--dry-run") {
        return emit_post_plan(&ctx.out, &book, &ctx.files, args, &plan, &capability);
    }
    let posted = book.commit_plan(plan, &capability)??;
    ctx.out.at_book(&book)?;
    emit_posted(&ctx.out, posted, "Closing", false, None, None)
}

/// The steps from a closing review that cites nothing to one that can post.
fn evidence_first(
    args: &Args,
    request: &YearEndCloseRequest,
    case_review: bool,
) -> Result<Vec<(String, String)>, Fail> {
    let mut again = format!(
        "fa close year-end --fiscal-year {} --period {} --key {}",
        request.fiscal_year,
        request.closing_period,
        quoted_argument(required(args, "--key")?),
    );
    if let Some(text) = args.flag("--description") {
        again.push_str(&format!(" --description {}", quoted_argument(text)));
    }
    if case_review {
        again.push_str(" --case-review");
    }
    Ok(vec![
        (
            "fa document add <file> --kind Workpaper --json".to_string(),
            "a closing entry cites the workpaper or memo that it rests on, and this one cites none"
                .to_string(),
        ),
        (
            format!(
                "{again} --evidence <oid> --review-only{} --json",
                review_author(args)
            ),
            "review it again with that evidence; without any it is refused when it posts"
                .to_string(),
        ),
    ])
}

/// Rehearse the retained close in a dedicated scenario. The resulting Plan
/// is only a candidate for an approved case; no monetary entry reaches trunk.
fn plan_review_into_scenario(
    out: &Out,
    book: &mut Book,
    capability: fa::Capability,
    name: &str,
    intent: PostIntent,
) -> Result<(), Fail> {
    let proposal = intent.proposal();
    let entry = fa_model::entry_vid(
        proposal.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    let run = book.run_in_scenario(capability, name, intent)??;
    out.at_book(book)?;
    let recorded = &run.recorded;
    out.event(
        "scenario_run",
        vec![
            ("scenario", s(format!("{:032x}", recorded.scenario.0))),
            ("name", s(name)),
            ("control_entry", s(format!("{:032x}", recorded.control_entry.0))),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
            ("ordinal", Json::Int(run.ordinal as i128)),
            ("entry", s(format!("{:032x}", entry.0))),
            ("rehearsed", Json::Bool(run.rehearsed.is_some())),
        ],
        &format!("reviewed reclose retained in scenario {name}; its case must be rehearsed and dual-approved before publication"),
    );
    Ok(())
}

/// Retain the exact reviewed proposal. The kernel admits only one intrinsic
/// year-end close in an otherwise empty owned draft and preserves its approvals.
fn plan_review_into_draft(
    out: &Out,
    book: &mut Book,
    capability: fa::Capability,
    name: &str,
    intent: PostIntent,
) -> Result<(), Fail> {
    let proposal = intent.proposal();
    let entry = fa_model::entry_vid(
        proposal.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    let planned = book.plan_into_draft(capability, name, intent)??;
    out.at_book(book)?;
    let (plan_digest, proposal_digest) = match &planned.plan {
        Some(preview) => {
            let member = preview.members().last().ok_or_else(|| {
                Fail::Internal("an admitted closing draft has no retained member".into())
            })?;
            (
                s(hex(&preview.digest().map_err(|error| {
                    Fail::Internal(format!("encode the closing draft preview: {error}"))
                })?)),
                s(hex(&member.entry.proposal_digest)),
            )
        }
        None => (Json::Null, Json::Null),
    };
    let recorded = &planned.recorded;
    out.event(
        "draft_planned",
        vec![
            ("draft", s(format!("{:032x}", recorded.draft.0))),
            ("name", s(name)),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
            ("entry", s(format!("{:032x}", entry.0))),
            ("plan_digest", plan_digest),
            ("proposal_digest", proposal_digest),
            ("requested", Json::Null),
            ("moved", Json::Null),
        ],
        &format!(
            "reviewed year-end close retained in draft {name}; independent Close approval is required for promotion{}",
            if recorded.already_recorded {
                "; already planned"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

fn with_approvals(review: PostIntent, args: &Args) -> Result<PostIntent, Fail> {
    let digest = review
        .proposal()
        .proposal_digest()
        .map_err(|error| Fail::Internal(error.to_string()))?;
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
    PostIntent::new(review.proposal().clone(), approvals)
        .map_err(|error| usage(format!("closing approval references: {error}"), EXAMPLE))
}

pub(crate) fn verify_close(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.flag("--period").is_some() || args.positional.len() > 3 {
        return Err(usage(
            "verify close selects one fiscal year",
            "fa verify close FY2026",
        ));
    }
    let supplied = args.positional.get(2).map(String::as_str);
    if supplied.is_some() && args.flag("--fiscal-year").is_some() {
        return Err(usage(
            "select the fiscal year once",
            "fa verify close FY2026",
        ));
    }
    let year = fiscal_year(
        supplied
            .or_else(|| args.flag("--fiscal-year"))
            .ok_or_else(|| {
                usage(
                    "verify close requires a fiscal year",
                    "fa verify close FY2026",
                )
            })?,
    )?;
    let requested_at = known_at(args)?;
    let capability = ctx.capability(args, &["read", "verify"])?;
    require_ops(&capability, &[fa::Op::Read, fa::Op::Verify])?;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        let at = book
            .read_scope(capability.holder(), &capability)??
            .admit_whole_book(requested_at)??;
        if requested_at.is_some() {
            if at.0 == 0 {
                return Err(Fail::Refusal(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    "closing verification selects a prefix outside this book's recorded history",
                    "plan §7.1 / §7.5 (closing verification uses one retained prefix)",
                    "select a recorded sequence of at least 1",
                )));
            }
            if let crate::cli::RecordedSeqCheck::BeyondHead(head) =
                crate::cli::check_recorded_seq_not_future(book, &capability, at)?
            {
                let fix = match head {
                    Some(head) => format!("select a recorded sequence from 1 through {}", head.0),
                    None => "select a recorded sequence at or before the current head".to_string(),
                };
                return Err(Fail::Refusal(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    "closing verification selects a prefix outside this book's recorded history",
                    "plan §7.1 / §7.5 (closing verification uses one retained prefix)",
                    fix,
                )));
            }
        }
        Ok(())
    })?;
    let verification = book.verify_year_end_close(year, requested_at, &capability)??;
    ctx.out.at_prefix(&book, verification.known_at);
    ctx.out.effective(format!("fiscal-year:{year}"));
    let (quantities, quantities_note) = quantities_left(&verification.excluded_quantity_units);
    let fields = vec![
        ("fiscal_year", Json::Int(i128::from(year))),
        ("known_at", Json::Int(i128::from(verification.known_at.0))),
        (
            "base_unit",
            s(registered_unit_code(
                verification.base_unit,
                &book.context().units,
            )?),
        ),
        ("valuation_basis", s("retained-carrying-amounts")),
        (
            "latest_close",
            verification
                .latest_close
                .as_ref()
                .map_or(Json::Null, |close| {
                    s(format!("{:032x}", close.entry_ref.vid.0))
                }),
        ),
        (
            "last_closed_at",
            verification
                .latest_close
                .as_ref()
                .map_or(Json::Null, |close| {
                    Json::Int(i128::from(close.recorded_at.0))
                }),
        ),
        (
            "nominal_zero_at_close",
            verification
                .nominal_zero_at_close
                .map_or(Json::Null, Json::Bool),
        ),
        ("needs_reclose", Json::Bool(verification.needs_reclose)),
        ("residuals", residuals(&verification.residuals, &book)?),
        (EXCLUDED_QUANTITY_UNITS, quantities),
    ];
    if !verification.is_green() || verification.needs_reclose {
        return Err(Fail::Verification {
            message: format!("FY{year} needs a valid closing entry or delta reclose"),
            detail: obj(fields),
            cite: Some("plan §7.5 (nominal balances at the last close and later deltas)".into()),
            fix: Some(format!(
                "prepare and review fa close year-end --fiscal-year {year} --period FY{year}-CLOSE --key <new-key> --review-only"
            )),
        });
    }
    let human = if verification.latest_close.is_some() {
        format!(
            "FY{year}: nominal native and functional balances were zero at the last close and remain zero{quantities_note}"
        )
    } else {
        format!(
            "FY{year}: no income or expense balance to close, so no closing entry was needed{quantities_note}"
        )
    };
    ctx.out.event("close_verified", fields, &human);
    Ok(())
}
