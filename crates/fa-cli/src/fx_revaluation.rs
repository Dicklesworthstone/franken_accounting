//! Journal-derived period-end FX adjustments through ordinary posting.
//!
//! A portable review is an existing canonical PostIntent, retaining both its
//! sealed proposal and immutable source basis. Fresh native admission checks
//! that basis again; an exact recorded retry returns its original outcome.

use std::collections::{BTreeMap, BTreeSet};

use fa::{
    Book, FxCloseRateBinding, FxCloseScope, FxRevaluationRequest, PostBatch, PostIntent,
    PreparedFxRevaluation,
};
use fa_model::entry::FX_REVALUATION_EXTENSION;
use fa_model::{
    ApprovalRef, EntryClass, EntryOrigin, EntryPayload, EvidenceRef, FxRevaluationBasis, Id128,
    Oid, PeriodRef, account_vid, domain_digest, entity_value_vid,
};
use fa_money::Side;
use fa_policy::{Capability, Op};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::cli::{
    ApprovalNeed, Completion, Ctx, Fail, Out, check_post_planning_options, emit_post_plan,
    emit_posted, hex, known_at_read_flag, parse_digest, parse_vid, plan_fx_close_batch_into_draft,
    plan_intent_into_draft, read_review_bytes, render_amount, steps_text, usage, write_review_file,
};
use crate::json::{Json, obj, s};

const EXAMPLE: &str = "fa fx revalue --period FY2026-P03 --account 1200 --rate D:<oid> --key revalue-2026-03 --review-only";
const STAGE_EXAMPLE: &str = "fa close stage-fx --period FY2026-P03 --account 1200 --rate D:<oid> --as-known-at <seq> --key revalue-2026-03 --draft <owned-draft>";
const STAGE_BATCH_EXAMPLE: &str = "fa close stage-fx --period FY2026-P03 --as-known-at <seq> --key <batch-key> --draft <owned-draft> --rate-binding <account-vid>[/<entity-vid>]=D:<oid> ...";
const CLOSE_RATES_EXAMPLE: &str = "fa close fx-rates --period FY2026-P03 --as-known-at <seq> [--rate-binding <account-vid>[/<entity-vid>]=D:<oid>]...";
const GLOBAL_FLAGS: &[&str] = &[
    "--book", "--keys", "--as", "--via", "--format", "--token", "--grant",
];
const GLOBAL_SWITCHES: &[&str] = &["--json", "--help", "--version", "--no-color", "--yes"];

/// The FX verb has several unrelated operations. Reject every supplied option
/// outside this operation's contract, including repeated scalar selectors.
pub(crate) fn options(args: &Args, flags: &[&str], switches: &[&str]) -> Result<(), Fail> {
    for (flag, values) in &args.flags {
        if !flags.contains(&flag.as_str()) && !GLOBAL_FLAGS.contains(&flag.as_str()) {
            return Err(usage(
                format!("{flag} is not used by this FX operation"),
                EXAMPLE,
            ));
        }
        if values.len() > 1
            && !matches!(
                flag.as_str(),
                "--route" | "--evidence" | "--approval" | "--grant" | "--rate-binding"
            )
        {
            return Err(usage(format!("{flag} must be supplied only once"), EXAMPLE));
        }
    }
    let mut seen = BTreeSet::new();
    for switch in &args.switches {
        if !switches.contains(&switch.as_str()) && !GLOBAL_SWITCHES.contains(&switch.as_str()) {
            return Err(usage(
                format!("{switch} is not used by this FX operation"),
                EXAMPLE,
            ));
        }
        if !seen.insert(switch) {
            return Err(usage(
                format!("{switch} must be supplied only once"),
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
            format!("{flag} {value}: {error}"),
            format!("{flag} YYYY-MM-DD"),
        )
    })
}

fn require_ops(capability: &Capability, ops: &[Op]) -> Result<(), Fail> {
    for op in ops {
        fa_policy::require(capability, *op, "period-end FX revaluation")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    Ok(())
}

fn admit_read(book: &Book, capability: &Capability) -> Result<(), Fail> {
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.read_scope(capability.holder(), capability)??;
    Ok(())
}

/// Whole-book admission precedes book-coordinate output and source/review I/O.
fn admit_current(book: &Book, capability: &Capability, op: Op) -> Result<(), Fail> {
    require_ops(capability, &[Op::Read, op])?;
    admit_read(book, capability)?;
    fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.read_scope(capability.holder(), capability)??
        .admit_whole_book(None)??;
    Ok(())
}

pub(crate) fn set_routes(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &["--route", "--effective-from", "--key", "--description"],
        &[],
    )?;
    let effective_from = day(args, "--effective-from")?;
    let key = required(args, "--key")?;
    let mut source_codes = BTreeSet::new();
    let mut supplied = Vec::new();
    for raw in args.flag_all("--route") {
        let fields: Vec<_> = raw.split(':').collect();
        if fields.len() != 3 || fields.iter().any(|field| field.is_empty()) {
            return Err(usage(
                "--route requires <source-account>:<valuation-account>:<unrealized-account>",
                "fa fx routes set --route 1200:1290:7100 --effective-from 2026-01-01 --key fx-routes-v1",
            ));
        }
        if !source_codes.insert(fields[0]) {
            return Err(usage("an FX route repeats a source account", EXAMPLE));
        }
        supplied.push((fields[0], fields[1], fields[2]));
    }
    if supplied.is_empty() {
        return Err(usage(
            "a complete FX route map requires at least one --route",
            "fa fx routes set --route 1200:1290:7100 --effective-from 2026-01-01 --key fx-routes-v1",
        ));
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "schema_change"])?;
    require_ops(&capability, &[Op::Read, Op::SchemaChange])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        if capability.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        admit_current(book, &capability, Op::SchemaChange)
    })?;
    let book_id = book.context().book_id;
    let routes = supplied
        .into_iter()
        .map(|(source, valuation, unrealized)| {
            (
                account_vid(book_id, source),
                fa::FxRevaluationRoute {
                    valuation_account: account_vid(book_id, valuation),
                    unrealized_account: account_vid(book_id, unrealized),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let count = routes.len();
    let description = book.seal_text(
        args.flag("--description")
            .unwrap_or("Period-end FX revaluation routes"),
    )?;
    let recorded = book.set_fx_revaluation_routes(
        fa::FxRevaluationRoutesRequest {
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
        "fx_routes_recorded",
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
        &format!("FX routes: {count} exposure accounts, effective {effective_from}"),
    );
    Ok(())
}

pub(crate) fn closing_rates(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &["--period", "--as-known-at", "--rate-binding"],
        &["--allocate-open-items"],
    )?;
    let period = required(args, "--period")?;
    let at = closing_sequence(args, CLOSE_RATES_EXAMPLE)?;
    let bindings = closing_rate_bindings(args, CLOSE_RATES_EXAMPLE)?;
    if bindings.is_empty() && args.switch("--allocate-open-items") {
        return Err(usage(
            "--allocate-open-items requires rate bindings",
            CLOSE_RATES_EXAMPLE,
        ));
    }
    let capability = ctx.capability(args, &["read", "post"])?;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        require_ops(&capability, &[Op::Read, Op::Post])?;
        book.read_scope(capability.holder(), &capability)??
            .admit_whole_book(Some(at))??;
        if book.is_future_recorded_seq(&capability, at)?? {
            return Err(usage(
                "FX close needs an existing recorded sequence",
                CLOSE_RATES_EXAMPLE,
            ));
        }
        Ok(())
    })?;
    if bindings.is_empty() {
        let inventory = book.fx_close_inventory_at(period, at, &capability)??;
        render_closing_rates(
            &ctx.out,
            &book,
            &capability,
            period,
            at,
            inventory.closing_date,
            inventory
                .scopes
                .into_iter()
                .map(|(scope, unit)| (scope, unit, None)),
        )
    } else {
        let prepared = book.prepare_fx_close_at(period, at, &bindings, &capability)??;
        render_prepared_closing_rates(&ctx.out, &book, &capability, period, at, &prepared)
    }
}

fn closing_sequence(args: &Args, example: &str) -> Result<CommitSeq, Fail> {
    required(args, "--as-known-at")?
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0)
        .map(CommitSeq)
        .ok_or_else(|| {
            usage(
                "--as-known-at requires a positive recorded sequence",
                example,
            )
        })
}

fn closing_rate_bindings(args: &Args, example: &str) -> Result<Vec<FxCloseRateBinding>, Fail> {
    let item_allocation = args.switch("--allocate-open-items");
    let mut bindings = Vec::new();
    for binding in args.flag_all("--rate-binding") {
        let (coordinate, rate) = binding
            .split_once("=D:")
            .ok_or_else(|| usage("invalid --rate-binding", example))?;
        let (account, entity) = coordinate
            .split_once('/')
            .map_or((coordinate, None), |(account, entity)| {
                (account, Some(entity))
            });
        bindings.push(FxCloseRateBinding {
            scope: FxCloseScope {
                source_account: parse_vid(account, "FX closing account")?,
                entity: entity
                    .map(|vid| parse_vid(vid, "FX closing entity"))
                    .transpose()?,
            },
            rate_document: Oid(parse_digest(rate, "FX closing Rate")?),
            item_allocation,
        });
    }
    Ok(bindings)
}

fn render_prepared_closing_rates(
    out: &Out,
    book: &Book,
    capability: &Capability,
    period: &str,
    at: CommitSeq,
    prepared: &[PreparedFxRevaluation],
) -> Result<(), Fail> {
    let date = prepared
        .first()
        .map(PreparedFxRevaluation::closing_date)
        .ok_or_else(|| Fail::Internal("FX close omitted its period-end date".into()))?;
    let rows = prepared.iter().map(|item| {
        (
            FxCloseScope {
                source_account: item.request().source_account,
                entity: item.request().entity,
            },
            item.native_unit(),
            Some(item),
        )
    });
    render_closing_rates(out, book, capability, period, at, date, rows)
}

fn render_closing_rates<'a>(
    out: &Out,
    book: &Book,
    capability: &Capability,
    period: &str,
    at: CommitSeq,
    date: DateDay,
    rows: impl IntoIterator<
        Item = (
            FxCloseScope,
            fa_money::UnitId,
            Option<&'a PreparedFxRevaluation>,
        ),
    >,
) -> Result<(), Fail> {
    let accounts: BTreeMap<_, _> = book
        .accounts_at(at, capability)??
        .into_iter()
        .map(|account| (account.vid, account.code))
        .collect();
    let units = crate::cli::units_at_known_at(book, at);
    let units = units.as_ref();
    let mut rendered = Vec::new();
    let mut human = format!("FX closing rates for {period} at sequence {}", at.0);
    let mut evaluated = false;
    for (scope, unit, prepared) in rows {
        let account = accounts
            .get(&scope.source_account)
            .ok_or_else(|| Fail::Internal("FX close scope has no account".into()))?;
        let unit = units
            .get(unit)
            .ok_or_else(|| Fail::Internal("FX close scope has no registered unit".into()))?;
        let account_vid = format!("{:032x}", scope.source_account.0);
        let entity = scope.entity.map(|vid| format!("{:032x}", vid.0));
        let coordinate = entity.as_ref().map_or_else(
            || account_vid.clone(),
            |entity| format!("{account_vid}/{entity}"),
        );
        let (rate, digest, delta, noop) = if let Some(item) = prepared {
            evaluated = true;
            let rate = hex(&item.request().rate_document.0);
            let delta = render_amount(item.delta(), units)?;
            human.push_str(&format!("\n{account}  {coordinate}=D:{rate}  {delta}"));
            (
                s(rate),
                s(hex(&item.source_digest())),
                s(delta),
                Json::Bool(item.is_noop()),
            )
        } else {
            human.push_str(&format!("\n{account}  {coordinate}=D:<oid>  {}", unit.code));
            (Json::Null, Json::Null, Json::Null, Json::Null)
        };
        rendered.push(obj(vec![
            ("account", s(account)),
            ("account_vid", s(account_vid)),
            ("entity", entity.map_or(Json::Null, s)),
            ("unit", s(&unit.code)),
            ("rate_document", rate),
            ("source_digest", digest),
            ("delta", delta),
            ("noop", noop),
        ]));
    }
    out.at_prefix(book, at);
    out.effective(format!("period:{period}"));
    out.event(
        "close_fx_rates",
        vec![
            ("period", s(period)),
            ("known_at", Json::Int(i128::from(at.0))),
            ("closing_date", s(date.to_string())),
            ("prepared", Json::Bool(evaluated)),
            ("scopes", Json::Arr(rendered)),
        ],
        &human,
    );
    Ok(())
}

pub(crate) fn show_routes(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(args, &["--as-of", "--as-known-at"], &[])?;
    let effective = day(args, "--as-of")?;
    let capability = ctx.capability(args, &["read"])?;
    require_ops(&capability, &[Op::Read])?;
    let mut admitted_at = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        admit_read(book, &capability)?;
        let (requested_at, _) = known_at_read_flag(args, book, out, &capability)?;
        let at = book
            .read_scope(capability.holder(), &capability)??
            .admit_whole_book(requested_at)??;
        if requested_at.is_some() && book.is_future_recorded_seq(&capability, at)?? {
            return Err(Fail::Refusal(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                "FX route history cannot select a future recorded sequence",
                "plan §7.1 (recorded prefixes)",
                "select HEAD or an existing recorded sequence",
            )));
        }
        admitted_at = Some(at);
        Ok(())
    })?;
    let at = admitted_at.ok_or_else(|| Fail::Internal("FX route history is missing".into()))?;
    let routes = book.fx_revaluation_routes_at(effective, Some(at), &capability)??;
    let accounts = book.accounts_at(at, &capability)??;
    let accounts: BTreeMap<_, _> = accounts
        .into_iter()
        .map(|row| (row.vid, row.code))
        .collect();
    let mut rows = Vec::new();
    let mut human = vec![format!(
        "FX routes as of {effective}, recorded through {}",
        at.0
    )];
    if let Some(map) = &routes {
        let code = |vid: &VId| {
            accounts
                .get(vid)
                .ok_or_else(|| Fail::Internal("a retained FX route names a missing account".into()))
        };
        for (source, route) in &map.routes {
            human.push(format!(
                "{}: valuation {}, unrealized {}",
                code(source)?,
                code(&route.valuation_account)?,
                code(&route.unrealized_account)?
            ));
            rows.push(obj(vec![
                ("account", s(code(source)?)),
                ("account_vid", s(format!("{:032x}", source.0))),
                ("valuation_account", s(code(&route.valuation_account)?)),
                (
                    "valuation_vid",
                    s(format!("{:032x}", route.valuation_account.0)),
                ),
                ("unrealized_account", s(code(&route.unrealized_account)?)),
                (
                    "unrealized_vid",
                    s(format!("{:032x}", route.unrealized_account.0)),
                ),
            ]));
        }
    } else {
        human.push("No FX routes were effective at this recorded prefix.".into());
    }
    ctx.out.at_prefix(&book, at);
    ctx.out.effective(format!("as-of:{effective}"));
    ctx.out.event(
        "fx_routes",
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
        &human.join("\n"),
    );
    Ok(())
}

fn leg_preview(
    proposal: &EntryPayload,
    book: &Book,
    capability: &Capability,
    prepared: &PreparedFxRevaluation,
) -> Result<Json, Fail> {
    let accounts: BTreeMap<_, _> = book
        .accounts_at(prepared.known_at(), capability)??
        .into_iter()
        .map(|row| (row.vid, row.code))
        .collect();
    let units = crate::cli::units_at_known_at(book, prepared.known_at());
    let units = units.as_ref();
    Ok(Json::Arr(
        proposal
            .legs
            .iter()
            .enumerate()
            .map(|(ordinal, leg)| {
                let code = accounts.get(&leg.account_ref).ok_or_else(|| {
                    Fail::Internal("prepared FX leg names a missing account".into())
                })?;
                Ok(obj(vec![
                    ("ordinal", Json::Int(ordinal as i128)),
                    ("account", s(code)),
                    ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
                    (
                        "side",
                        s(match leg.side {
                            Side::Debit => "debit",
                            Side::Credit => "credit",
                        }),
                    ),
                    ("amount", s(render_amount(leg.amount, units)?)),
                    (
                        "dimensions",
                        crate::cli::plan_dimensions_json(&leg.dimension_set),
                    ),
                ]))
            })
            .collect::<Result<Vec<_>, Fail>>()?,
    ))
}

fn supplemental_evidence(
    book: &mut Book,
    capability: &Capability,
    args: &Args,
    known_at: Option<CommitSeq>,
) -> Result<Vec<EvidenceRef>, Fail> {
    let evidence = crate::document::parse_evidence(&obj(Vec::new()), args, book)?;
    if let Some(at) = known_at.filter(|_| !evidence.is_empty()) {
        let commitments: BTreeMap<_, _> = book
            .documents(capability, Some(at))??
            .into_iter()
            .map(|document| (document.oid, document.doc_commit))
            .collect();
        for citation in &evidence {
            if commitments.get(&citation.document_oid) != Some(&citation.doc_commit) {
                return Err(usage(
                    format!(
                        "evidence D:{} was absent or differed at sequence {}",
                        hex(&citation.document_oid.0),
                        at.0
                    ),
                    "select evidence retained at that sequence or refresh the close checklist",
                ));
            }
        }
    }
    Ok(evidence)
}

fn proposal(
    book: &Book,
    prepared: &PreparedFxRevaluation,
    principal: VId,
    key: &[u8],
    description: Option<&str>,
    evidence: Vec<EvidenceRef>,
) -> Result<EntryPayload, Fail> {
    let book_id = book.context().book_id;
    let description = description.map_or_else(
        || format!("Period-end FX revaluation {}", prepared.request().period),
        str::to_string,
    );
    Ok(prepared.proposal(EntryPayload {
        schema_minor: 1,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::REVALUATION,
        effective_date: prepared.closing_date(),
        document_date: None,
        description: book.seal_text(&description)?,
        effective_period: Some(PeriodRef {
            calendar: book.context().calendar.id.clone(),
            code: prepared.request().period.clone(),
        }),
        legs: Vec::new(),
        control: None,
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: key.to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid(domain_digest(
                b"fa:intent:v1",
                &[&book_id.0, &principal.0.to_le_bytes(), key],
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

/// A saved review needs the same governed source read as fresh preparation.
/// Do not reprepare it: the native path must recognize exact recorded retries
/// before testing whether new source activity invalidates a fresh publication.
fn read_review_rate(
    book: &mut Book,
    capability: &Capability,
    review: &PostIntent,
) -> Result<(), Fail> {
    let basis = review
        .proposal()
        .extensions
        .iter()
        .find(|(tag, _)| *tag == FX_REVALUATION_EXTENSION)
        .ok_or_else(|| usage("the review has no native FX source basis", EXAMPLE))?;
    let basis = FxRevaluationBasis::decode(&basis.1)
        .map_err(|error| usage(format!("invalid FX source basis: {error}"), EXAMPLE))?;
    let document = match book.read_document_for(capability, &basis.rate_document)?? {
        fa_journal::DocumentRead::Full(document) => document,
        fa_journal::DocumentRead::Redacted(_) => {
            return Err(Fail::Refusal(fa_journal::Refusal::new(
                fa_journal::refusal::code::CAPABILITY,
                fa_journal::refusal::exit::SAFETY,
                "restoring an FX review requires its complete retained Rate document",
                "plan §6.4 / §9.6 (governed source bytes)",
                "use authority permitted to read the complete Rate under its governing redaction contract",
            )));
        }
    };
    if document.book_id != book.context().book_id
        || document.kind != fa_journal::fx::RATE_DOCUMENT_KIND
        || document.mime != fa::FX_RATE_MIME
        || document.oid() != basis.rate_document
        || document.doc_commit() != basis.rate_commit
    {
        return Err(Fail::Refusal(fa_journal::Refusal::new(
            fa_journal::refusal::code::STRUCTURE,
            fa_journal::refusal::exit::USAGE,
            "the FX review does not cite this book's exact canonical Rate document",
            "plan §6.4 (retained rate and computation basis)",
            "restore the unchanged review and its retained Rate evidence",
        )));
    }
    fa::FxRateDocument::decode(&document.bytes)?;
    admit_current(book, capability, Op::Post)
}

fn with_approvals(review: PostIntent, args: &Args) -> Result<PostIntent, Fail> {
    let digest = review
        .proposal()
        .proposal_digest()
        .map_err(|error| Fail::Internal(error.to_string()))?;
    let mut seen = BTreeSet::new();
    let mut approvals = Vec::new();
    for value in args.flag_all("--approval") {
        let approval_vid = parse_vid(value, "--approval")?;
        if !seen.insert(approval_vid) {
            return Err(usage(
                "the same approval is supplied more than once",
                EXAMPLE,
            ));
        }
        approvals.push(ApprovalRef {
            approval_vid,
            approved_digest: digest,
        });
    }
    PostIntent::new(review.proposal().clone(), approvals)
        .map_err(|error| usage(format!("FX approval references: {error}"), EXAMPLE))
}

fn item_allocation_preview(
    prepared: &PreparedFxRevaluation,
    units: &fa_money::UnitRegistry,
) -> Result<Json, Fail> {
    let Some(allocation) = &prepared.basis().item_allocation else {
        return Ok(Json::Null);
    };
    let mut items = Vec::with_capacity(allocation.items.len());
    for item in &allocation.items {
        let current = item
            .historical_base
            .checked_add(item.prior_valuation)
            .map_err(|error| Fail::Internal(error.to_string()))?;
        let delta = item
            .target_base
            .checked_sub(current)
            .map_err(|error| Fail::Internal(error.to_string()))?;
        let render = |amount| render_amount(amount, units).map(s);
        items.push(obj(vec![
            ("target", s(format!("{:032x}", item.target.vid.0))),
            ("target_digest", s(hex(&item.target.entry_digest))),
            ("ordinal", Json::Int(i128::from(item.ordinal))),
            ("open_native", render(item.open_native)?),
            ("historical_base", render(item.historical_base)?),
            ("prior_valuation", render(item.prior_valuation)?),
            ("target_base", render(item.target_base)?),
            ("delta", render(delta)?),
        ]));
    }
    Ok(obj(vec![
        ("law", s("LargestRemainder:v1")),
        ("items", Json::Arr(items)),
    ]))
}

pub(crate) fn revalue(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &[
            "--period",
            "--account",
            "--rate",
            "--key",
            "--entity",
            "--description",
            "--evidence",
            "--approval",
            "--review",
            "--review-out",
            "--digest",
            "--plan-out",
            "--draft",
            "--as-known-at",
        ],
        &["--dry-run", "--review-only", "--allocate-open-items"],
    )?;
    revalue_mode(ctx, args, false)
}

pub(crate) fn stage(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &[
            "--period",
            "--account",
            "--rate",
            "--rate-binding",
            "--key",
            "--entity",
            "--description",
            "--evidence",
            "--draft",
            "--as-known-at",
        ],
        &["--allocate-open-items"],
    )?;
    if args.switch("--yes") {
        return Err(usage("stage-fx does not take --yes", STAGE_EXAMPLE));
    }
    if args.flag("--rate-binding").is_some() {
        return stage_closing_inventory(ctx, args);
    }
    revalue_mode(ctx, args, true)
}

fn stage_closing_inventory(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if ["--account", "--entity", "--rate"]
        .into_iter()
        .any(|flag| args.flag(flag).is_some())
    {
        return Err(usage(
            "use account, entity and rate selectors for one scope, or rate bindings for the complete inventory",
            STAGE_BATCH_EXAMPLE,
        ));
    }
    let period = required(args, "--period")?;
    let at = closing_sequence(args, STAGE_BATCH_EXAMPLE)?;
    let name = required(args, "--draft")?;
    let key = required(args, "--key")?.as_bytes();
    let bindings = closing_rate_bindings(args, STAGE_BATCH_EXAMPLE)?;
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        admit_current(book, &capability, Op::Post)?;
        book.read_scope(principal, &capability)??
            .admit_whole_book(Some(at))??;
        if book.is_future_recorded_seq(&capability, at)?? {
            return Err(usage(
                "--as-known-at must name an already recorded sequence",
                STAGE_BATCH_EXAMPLE,
            ));
        }
        Ok(())
    })?;
    let prepared = book.prepare_fx_close_at(period, at, &bindings, &capability)??;
    let evidence = supplemental_evidence(&mut book, &capability, args, Some(at))?;
    let mut intents = Vec::new();
    for item in prepared.iter().filter(|item| !item.is_noop()) {
        let entity = item.basis().entity.map(|id| id.0.to_le_bytes());
        let member_key = domain_digest(
            b"fa:close-fx-member:v1",
            &[
                name.as_bytes(),
                key,
                &item.basis().source_account.0.to_le_bytes(),
                entity.as_ref().map_or(&[], |bytes| bytes.as_slice()),
            ],
        );
        let proposal = proposal(
            &book,
            item,
            principal,
            &member_key,
            args.flag("--description"),
            evidence.clone(),
        )?;
        intents
            .push(PostIntent::new(proposal, Vec::new()).map_err(|error| {
                usage(format!("FX batch member: {error}"), STAGE_BATCH_EXAMPLE)
            })?);
    }
    if intents.is_empty() {
        let current_at = book.head(&capability)??;
        let current = book.prepare_fx_close_at(period, current_at, &bindings, &capability)??;
        if current
            .iter()
            .zip(&prepared)
            .any(|(now, old)| !now.is_noop() || !now.reproduces_basis(old.basis()))
        {
            return Err(stale_fx_noop());
        }
        return render_prepared_closing_rates(&ctx.out, &book, &capability, period, at, &prepared);
    }
    let batch = PostBatch::new(key.to_vec(), intents)
        .map_err(|error| usage(format!("FX batch: {error}"), STAGE_BATCH_EXAMPLE))?;
    ctx.out.effective(format!("period:{period}"));
    plan_fx_close_batch_into_draft(&ctx.out, &mut book, capability, name, batch, &prepared)
}

fn stale_fx_noop() -> Fail {
    Fail::Refusal(fa_journal::Refusal::new(
        fa_journal::refusal::code::PLAN_INVALIDATED,
        fa_journal::refusal::exit::CONFLICT,
        "the FX no-op no longer reproduces its selected exposure, rate and routes",
        "plan §5.10 / §12.4 (source-bound revaluation)",
        "refresh the period checklist and select its recorded sequence",
    ))
}

fn revalue_mode(ctx: &mut Ctx<'_>, args: &Args, stage_only: bool) -> Result<(), Fail> {
    check_post_planning_options(args)?;
    let review_only = args.switch("--review-only") || args.flag("--review-out").is_some();
    if review_only && args.switch("--dry-run") {
        return Err(usage(
            "choose a proposal review or a native --dry-run plan",
            EXAMPLE,
        ));
    }
    let draft = args.flag("--draft");
    let saved_review = args.flag("--review");
    let known_at = args
        .flag("--as-known-at")
        .map(|value| {
            value
                .parse::<u64>()
                .map(CommitSeq)
                .map_err(|_| usage("--as-known-at requires a recorded sequence", STAGE_EXAMPLE))
        })
        .transpose()?;
    if stage_only {
        if known_at.is_none() || draft.is_none() {
            return Err(usage(
                "stage-fx requires a recorded sequence and an owned draft",
                STAGE_EXAMPLE,
            ));
        }
    } else if known_at.is_some() && (saved_review.is_some() || !review_only) {
        return Err(usage(
            "--as-known-at is for a fresh FX proposal review",
            EXAMPLE,
        ));
    }
    if !stage_only
        && draft.is_some()
        && (saved_review.is_none()
            || review_only
            || args.switch("--dry-run")
            || args.flag("--plan-out").is_some()
            || args.switch("--yes"))
    {
        return Err(usage(
            "--draft needs an unchanged --review; use close stage-fx to stage a fresh observation",
            STAGE_EXAMPLE,
        ));
    }
    if draft.is_some() {
        let _ = required(args, "--draft")?;
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    require_ops(&capability, &[Op::Read, Op::Post])?;
    let bound = ctx.authority().is_some();
    if let Some(path) = saved_review {
        if review_only
            || args.switch("--allocate-open-items")
            || [
                "--period",
                "--account",
                "--rate",
                "--key",
                "--entity",
                "--description",
                "--evidence",
            ]
            .iter()
            .any(|flag| args.flag(flag).is_some())
        {
            return Err(usage(
                "a restored FX review supplies the complete unchanged proposal",
                "fa fx revalue --review <file|hex|-> --digest <review_digest> [--approval <vid>] [--dry-run]",
            ));
        }
        let expected = parse_digest(required(args, "--digest")?, "review digest")?;
        let mut restored = None;
        let mut book = ctx.books.open_admitted(args, |book| {
            if !args.switch("--dry-run") {
                fa_policy::admit_direct_write(&capability)
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                if draft.is_none() && capability.profile() == fa_policy::Profile::Agent {
                    return Err(Fail::Refusal(fa_journal::policy::refusal(
                        &fa_policy::Denial::AgentOnTrunk,
                    )));
                }
            }
            admit_current(book, &capability, Op::Post)?;
            let bytes = read_review_bytes(&ctx.files, path, bound)?;
            let review = PostIntent::decode(&bytes).map_err(|error| {
                usage(
                    format!("invalid FX review: {error}"),
                    "use the unchanged FX review bytes",
                )
            })?;
            if review
                .canonical_bytes()
                .map_err(|error| Fail::Internal(error.to_string()))?
                != bytes
                || review
                    .digest()
                    .map_err(|error| Fail::Internal(error.to_string()))?
                    != expected
                || review.proposal().class != EntryClass::REVALUATION
                || review.proposal().book_id != book.context().book_id
                || review.proposal().branch_id != Id128::TRUNK
                || review.proposal().principal_ref != principal
                || !review.approvals().is_empty()
            {
                return Err(usage(
                    "FX review bytes, digest, book, type or acting principal do not match",
                    "restore the unchanged review and its independently retained review_digest under the original principal",
                ));
            }
            restored = Some(with_approvals(review, args)?);
            Ok(())
        })?;
        let intent =
            restored.ok_or_else(|| Fail::Internal("restored FX review is missing".into()))?;
        read_review_rate(&mut book, &capability, &intent)?;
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
        return emit_posted(&ctx.out, posted, "Revaluation", false, None, None);
    }
    if args.flag("--digest").is_some() || args.flag("--approval").is_some() {
        return Err(usage(
            "approvals and a digest require an unchanged --review",
            EXAMPLE,
        ));
    }
    let period = required(args, "--period")?;
    let source_code = required(args, "--account")?;
    let rate_text = required(args, "--rate")?;
    let rate_oid = rate_text.strip_prefix("D:").ok_or_else(|| {
        usage(
            "--rate requires a retained document reference D:<oid>",
            EXAMPLE,
        )
    })?;
    let rate_document = Oid(parse_digest(rate_oid, "--rate D:oid")?);
    let _ = required(args, "--key")?;
    if args.flag("--entity").is_some_and(str::is_empty) {
        return Err(usage("--entity must name a legal-entity code", EXAMPLE));
    }
    let request = |book_id| FxRevaluationRequest {
        period: period.to_string(),
        source_account: account_vid(book_id, source_code),
        rate_document,
        entity: args
            .flag("--entity")
            .map(|code| entity_value_vid(book_id, code)),
        item_allocation: args.switch("--allocate-open-items"),
    };
    let mut prepared = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if draft.is_some() || (!review_only && !args.switch("--dry-run")) {
            fa_policy::admit_direct_write(&capability)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if !review_only
            && draft.is_none()
            && !args.switch("--dry-run")
            && capability.profile() == fa_policy::Profile::Agent
        {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        admit_current(book, &capability, Op::Post)?;
        if let Some(at) = known_at {
            book.read_scope(principal, &capability)??
                .admit_whole_book(Some(at))??;
            // A bound access receipt must not create the selected sequence.
            if at.0 == 0 || book.is_future_recorded_seq(&capability, at)?? {
                return Err(usage(
                    "--as-known-at must name an already recorded sequence",
                    STAGE_EXAMPLE,
                ));
            }
        } else {
            // Keep HEAD's established pre-receipt observation coordinate.
            let request = request(book.context().book_id);
            prepared = Some(book.prepare_fx_revaluation(&request, &capability)??);
        }
        Ok(())
    })?;
    let prepared = if known_at.is_some() {
        let request = request(book.context().book_id);
        book.prepare_fx_revaluation_at(&request, known_at, &capability)??
    } else {
        prepared.ok_or_else(|| Fail::Internal("FX preparation is missing".into()))?
    };
    ctx.out.at_prefix(&book, prepared.known_at());
    ctx.out.effective(format!("period:{period}"));
    let entity = prepared
        .basis()
        .entity
        .map_or(Json::Null, |vid| s(format!("{:032x}", vid.0)));
    if prepared.is_noop() {
        if known_at.is_some() && !args.flag_all("--evidence").is_empty() {
            supplemental_evidence(&mut book, &capability, args, known_at)?;
        }
        if stage_only {
            let current = book.prepare_fx_revaluation(prepared.request(), &capability)??;
            if !current.is_noop() || !current.reproduces_basis(prepared.basis()) {
                return Err(stale_fx_noop());
            }
        }
        let units = crate::cli::units_at_known_at(&book, prepared.known_at());
        let render = |amount| render_amount(amount, units.as_ref()).map(s);
        ctx.out.event(
            "fx_revaluation_noop",
            vec![
                ("period", s(period)),
                ("closing_date", s(prepared.closing_date().to_string())),
                ("known_at", Json::Int(i128::from(prepared.known_at().0))),
                ("account", s(source_code)),
                ("account_vid", s(format!("{:032x}", prepared.request().source_account.0))),
                ("entity", entity),
                ("source_native_net", render(prepared.source_native_net())?),
                ("current_carrying_net", render(prepared.current_carrying_net())?),
                ("target_base_net", render(prepared.target_base_net())?),
                ("reason", s(if prepared.basis().item_allocation.is_some() {
                    "every open item's carrying value already equals its allocated closing target; no entry was published"
                } else {
                    "functional carrying value already equals the closing-rate target; no entry was published"
                })),
            ],
            "FX carrying value already equals the closing-rate target; no entry was published",
        );
        return Ok(());
    }
    let evidence = supplemental_evidence(&mut book, &capability, args, known_at)?;
    let proposal = proposal(
        &book,
        &prepared,
        principal,
        required(args, "--key")?.as_bytes(),
        args.flag("--description"),
        evidence,
    )?;
    let intent = PostIntent::new(proposal, Vec::new())
        .map_err(|error| usage(format!("FX proposal: {error}"), EXAMPLE))?;
    if let Some(name) = draft {
        return plan_intent_into_draft(&ctx.out, &mut book, capability, name, intent);
    }
    if stage_only {
        return Err(Fail::Internal(
            "stage-fx reached the posting path without a draft".into(),
        ));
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
        let legs = leg_preview(intent.proposal(), &book, &capability, &prepared)?;
        let units = crate::cli::units_at_known_at(&book, prepared.known_at());
        let units = units.as_ref();
        let render = |amount| render_amount(amount, units).map(s);
        let fields = vec![
            ("period", s(period)),
            ("closing_date", s(prepared.closing_date().to_string())),
            ("known_at", Json::Int(i128::from(prepared.known_at().0))),
            ("account", s(source_code)),
            (
                "account_vid",
                s(format!("{:032x}", prepared.request().source_account.0)),
            ),
            ("entity", entity),
            ("rate_document", s(hex(&rate_document.0))),
            (
                "routes_entry",
                s(format!("{:032x}", prepared.basis().routes_entry.0)),
            ),
            ("routes_digest", s(hex(&prepared.basis().routes_digest))),
            ("source_digest", s(hex(&prepared.source_digest()))),
            ("source_native_net", render(prepared.source_native_net())?),
            ("source_base_net", render(prepared.source_base_net())?),
            (
                "prior_adjustment_net",
                render(prepared.prior_adjustment_net())?,
            ),
            (
                "current_carrying_net",
                render(prepared.current_carrying_net())?,
            ),
            ("target_base_net", render(prepared.target_base_net())?),
            ("delta", render(prepared.delta())?),
            (
                "item_allocation",
                item_allocation_preview(&prepared, units)?,
            ),
            ("legs", legs),
            ("review_digest", s(hex(&review_digest))),
            ("proposal_digest", s(hex(&proposal_digest))),
            ("bytes", s(hex(&bytes))),
            ("file", args.flag("--review-out").map_or(Json::Null, s)),
            (
                "scope",
                s(if prepared.basis().item_allocation.is_some() {
                    "period-end-fx-item-revaluation-proposal"
                } else {
                    "period-end-fx-revaluation-proposal"
                }),
            ),
        ];
        let mut human = format!(
            "FX revaluation for {source_code} in {period}, closing {} at sequence {}\nForeign exposure: {}\nOriginal functional carrying: {}; prior adjustments: {}\nCurrent carrying: {}; closing-rate target: {}; adjustment: {}\nProposal {}\nReview {}\nNothing was published; retain the complete review bytes or file to approve, plan or post this unchanged proposal.",
            prepared.closing_date(),
            prepared.known_at().0,
            render_amount(prepared.source_native_net(), units)?,
            render_amount(prepared.source_base_net(), units)?,
            render_amount(prepared.prior_adjustment_net(), units)?,
            render_amount(prepared.current_carrying_net(), units)?,
            render_amount(prepared.target_base_net(), units)?,
            render_amount(prepared.delta(), units)?,
            hex(&proposal_digest),
            hex(&review_digest),
        );
        if let Some(allocation) = &prepared.basis().item_allocation {
            human.push_str("\nOpen-item closing values (LargestRemainder v1):");
            for item in &allocation.items {
                human.push_str(&format!(
                    "\n  E:{:032x}:{}: native {}; historical {}; prior valuation {}; closing target {}",
                    item.target.vid.0,
                    item.ordinal,
                    render_amount(item.open_native, units)?,
                    render_amount(item.historical_base, units)?,
                    render_amount(item.prior_valuation, units)?,
                    render_amount(item.target_base, units)?,
                ));
            }
        }
        if let Some(path) = args.flag("--review-out") {
            write_review_file(&ctx.files, path, &bytes)?;
            human.push_str(&format!("\nReview file: {path}"));
        } else {
            human.push_str(&format!(
                "\nComplete canonical review bytes (hex):\n{}",
                hex(&bytes)
            ));
        }
        let steps = Completion {
            record: "fa fx revalue",
            options: "--yes",
            approval: ApprovalNeed::IfAsked,
        }
        .steps(args, &hex(&review_digest));
        human.push_str(&steps_text(&steps));
        ctx.out
            .event_with_actions("fx_revaluation_reviewed", fields, &human, &steps);
        return Ok(());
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
    emit_posted(&ctx.out, posted, "Revaluation", false, None, None)
}
