//! Posting, reclassification, reversal, reserve/resolve, batch submission,
//! and review-restoration command handlers (extracted from `cli.rs`, `fa-r8zg.5`).

use fa::PostIntent;
use fa::book::{Book, BookError};
use fa_journal::{BookContext, Capability, PostRequest, Refusal, exit};
use fa_model::{
    ControlPayload, Disposition, EntryClass, EntryOrigin, EntryPayload, Id128, LegPayload, Oid,
    Pending, PeriodRef, account_vid,
};
use fa_money::{Amount, Side};
use fa_registry::reason_codes::{Reason, ReasonCodes};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::args::{Args, nearest};
use crate::document;
use crate::fx::strict_object;
use crate::json::{Json, obj, s};

use super::{
    ApprovalNeed, Completion, Ctx, Fail, Files, HoldTiming, Out, RetainedReview, batch_plan,
    build_scenario_source_request, correction_review, display_reader, document_claim,
    emit_post_plan, emit_posted_timed, gate, hex, hold_deadline, optional_str, parse_json,
    plan_batch_into_draft, plan_document_into_draft, plan_document_into_scenario,
    read_review_bytes, render_amount, req_str, scenario_batch, steps_text, timeout_of, usage,
    write_review_file,
};

/// A 64-hex digest from a flag.
pub(crate) fn parse_digest(text: &str, what: &str) -> Result<[u8; 32], Fail> {
    let bad = || {
        usage(
            format!("{what} `{text}` is not a 64-hex digest"),
            format!("{what} <proposal_digest printed by --plan-out>"),
        )
    };
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut digest = [0u8; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(digest)
}

/// A 32-hex entry identity from an intent field.
pub(crate) fn parse_vid(text: &str, what: &str) -> Result<VId, Fail> {
    u128::from_str_radix(text, 16).map(VId).map_err(|_| {
        usage(
            format!("{what} `{text}` is not a 32-hex vid"),
            format!("{what}: the `vid` from the posted event"),
        )
    })
}

fn parse_amount_for_date(
    ctx: &BookContext,
    book: &Book,
    text: &str,
    effective_date: Option<DateDay>,
) -> Result<Amount, fa_money::AmountError> {
    match effective_date {
        Some(day) => fa_journal::parse_amount_on(&ctx.units, book.unit_cutovers(), text, day),
        None => Amount::parse(text, &ctx.units),
    }
}

const SETTLES_EXAMPLE: &str =
    "settles: [{\"entry\": \"<vid>\", \"ordinal\": 0, \"amount\": \"300.00 USD\"}]";

/// A leg's `settles` array: `{entry, ordinal, amount}` per application; the
/// entry's current digest is read from the book so the handle self-verifies.
#[allow(clippy::too_many_arguments)]
fn parse_settles(
    leg_doc: &Json,
    what: &str,
    ctx: &BookContext,
    book: &mut Book,
    capability: &Capability,
    earlier: &batch_plan::PriorEntries,
    carrying_draft: Option<(&Capability, &str)>,
    effective_date: Option<DateDay>,
) -> Result<Vec<fa_model::Settlement>, Fail> {
    let Some(list) = leg_doc.get("settles") else {
        return Ok(Vec::new());
    };
    let Some(list) = list.as_arr() else {
        return Err(usage(
            format!("{what}: `settles` must be an array"),
            SETTLES_EXAMPLE,
        ));
    };
    let mut out = Vec::with_capacity(list.len());
    for (j, item) in list.iter().enumerate() {
        let what = format!("{what}.settles[{j}]");
        strict_object(
            item,
            &["entry", "ordinal", "amount"],
            &what,
            SETTLES_EXAMPLE,
        )?;
        let vid = parse_vid(req_str(item, "entry", &what)?, &format!("{what}.entry"))?;
        let target = match carrying_draft {
            Some((capability, name)) => book
                .draft_source_entry_ref(capability, name, vid)??
                .or_else(|| earlier.get(&vid).map(|entry| entry.entry_ref(vid))),
            None => batch_plan::target_entry(book, capability, earlier, vid)?
                .map(|entry| entry.entry_ref(vid)),
        };
        let Some(target) = target else {
            return Err(if carrying_draft.is_some() {
                usage(
                    format!(
                        "{what}: entry {:032x} is unavailable for this application",
                        vid.0
                    ),
                    "supply an authorized retained open-item identity; an authorized reader can list open items",
                )
            } else {
                usage(
                    format!("{what}: no entry {:032x} in this book", vid.0),
                    "fa open-items --account <code> lists the open items to apply to",
                )
            });
        };
        let ordinal = match item.get("ordinal") {
            Some(Json::Int(n)) => u16::try_from(*n).map_err(|_| {
                usage(
                    format!("{what}: ordinal {n} is out of range"),
                    "ordinal: the 0-based index of the open item's leg",
                )
            })?,
            Some(other) => match other.as_str().and_then(|t| t.parse::<u16>().ok()) {
                Some(n) => n,
                None => {
                    return Err(usage(
                        format!("{what}: ordinal must be a small non-negative integer"),
                        "ordinal: the 0-based index of the open item's leg",
                    ));
                }
            },
            None => 0,
        };
        let amount_s = req_str(item, "amount", &what)?;
        let amount = parse_amount_for_date(ctx, book, amount_s, effective_date).map_err(|e| {
            usage(
                format!("{what}: amount `{amount_s}`: {e:?}"),
                "amount: \"300.00 USD\" (exact, in the leg's unit)",
            )
        })?;
        out.push(fa_model::Settlement {
            target,
            ordinal,
            amount,
        });
    }
    Ok(out)
}

/// The `legs` array of an intent: each leg with its optional `source_ordinal`
/// (meaningful only for a Resolution(Posts)). A field the ledger would not
/// record is refused, so a misspelled `party` or `settles` never posts a leg
/// that lacks it.
#[allow(clippy::too_many_arguments)]
fn parse_legs(
    doc: &Json,
    ctx: &BookContext,
    book: &mut Book,
    capability: &Capability,
    earlier: &batch_plan::PriorEntries,
    carrying_draft: Option<(&Capability, &str)>,
    effective_date: Option<DateDay>,
) -> Result<Vec<(LegPayload, Option<u16>)>, Fail> {
    let legs_doc = doc.get("legs").and_then(Json::as_arr).ok_or_else(|| {
        usage(
            "intent: `legs` must be an array (or `reverses` a vid)",
            "fa robot-docs examples",
        )
    })?;
    let mut legs = Vec::with_capacity(legs_doc.len());
    for (i, l) in legs_doc.iter().enumerate() {
        let what = format!("legs[{i}]");
        if l.get("base_amount").is_some() || l.get("base_totals").is_some() {
            return Err(usage(
                format!("{what}: functional values must be derived from retained Rate evidence"),
                "remove base_amount/base_totals and supply intent.fx with a named law and Rate document OIDs",
            ));
        }
        strict_object(
            l,
            &[
                "side",
                "account",
                "amount",
                "entity",
                "party",
                "dimensions",
                "memo",
                "settles",
                "source_ordinal",
            ],
            &what,
            "a leg has side, account and amount, and may have entity, party, dimensions, memo, settles and source_ordinal: {\"side\": \"debit\", \"account\": \"1200\", \"amount\": \"10.00 USD\", \"party\": \"C-17\", \"dimensions\": {\"cost_center\": \"CC10\"}}",
        )?;
        let side = match req_str(l, "side", &what)? {
            "debit" | "dr" | "Debit" => Side::Debit,
            "credit" | "cr" | "Credit" => Side::Credit,
            other => {
                return Err(usage(
                    format!("{what}: side `{other}`"),
                    "side: debit|credit",
                ));
            }
        };
        let account = req_str(l, "account", &what)?;
        let amount_s = req_str(l, "amount", &what)?;
        let amount = parse_amount_for_date(ctx, book, amount_s, effective_date).map_err(|e| {
            usage(
                format!("{what}: amount `{amount_s}`: {e:?}"),
                "amount: \"1500.00 USD\" (exact, at the unit's scale, non-negative)",
            )
        })?;
        let ordinal = match l.get("source_ordinal") {
            None => None,
            Some(Json::Int(n)) => Some(u16::try_from(*n).map_err(|_| {
                usage(
                    format!("{what}: source_ordinal {n} is out of range"),
                    "source_ordinal: the 0-based index of the hold leg this leg draws from",
                )
            })?),
            Some(other) => match other.as_str().and_then(|t| t.parse::<u16>().ok()) {
                Some(n) => Some(n),
                None => {
                    return Err(usage(
                        format!("{what}: source_ordinal must be a small non-negative integer"),
                        "source_ordinal: the 0-based index of the hold leg this leg draws from",
                    ));
                }
            },
        };
        let memo = match l.get("memo") {
            None | Some(Json::Null) => None,
            Some(Json::Str(m)) if m.is_empty() => None,
            Some(Json::Str(m)) => Some(book.seal_text(m)?),
            Some(_) => {
                return Err(usage(
                    format!("{what}: memo must be a string"),
                    "memo: \"optional leg memo\"",
                ));
            }
        };
        let mut leg = LegPayload::simple(side, account_vid(ctx.book_id, account), amount);
        leg.memo = memo;
        leg.settles = parse_settles(
            l,
            &what,
            ctx,
            book,
            capability,
            earlier,
            carrying_draft,
            effective_date,
        )?;
        // A leg names its legal entity (required in a multi-entity book)
        // and its counterparty by code; the kernel checks both exist
        // (plan §4.1, §4.5). Dimension ids ascend: entity 1, the registered
        // kinds 2..=9, party 12.
        let code_field = |field: &str| -> Result<Option<&str>, Fail> {
            match l.get(field) {
                None | Some(Json::Null) => Ok(None),
                Some(Json::Str(code)) if !code.is_empty() => Ok(Some(code.as_str())),
                Some(_) => Err(usage(
                    format!("{what}: {field} must be a non-empty code"),
                    "legs: [{\"side\": \"debit\", \"account\": \"1200\", \"amount\": \"10.00 USD\", \"entity\": \"ACME\", \"party\": \"C-17\"}]",
                )),
            }
        };
        if let Some(code) = code_field("entity")? {
            leg.dimension_set.push((
                fa_model::LEGAL_ENTITY_DIMENSION,
                fa_model::entity_value_vid(ctx.book_id, code),
            ));
        }
        if let Some(code) = code_field("party")? {
            leg.dimension_set.push((
                fa_model::PARTY_DIMENSION,
                fa_model::party_value_vid(ctx.book_id, code),
            ));
        }
        // The registered dimensions (cost center, project, ...; fa-ficc),
        // kept ascending by dimension id as the model requires.
        leg.dimension_set
            .extend(crate::dimension::leg_dimensions(l, &what, ctx.book_id)?);
        leg.dimension_set.sort_by_key(|(dimension, _)| *dimension);
        legs.push((leg, ordinal));
    }
    Ok(legs)
}

pub(super) fn post_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.switch("--record-refusal")
        && (args.switch("--dry-run")
            || args.switch("--review-only")
            || [
                "--draft",
                "--scenario",
                "--review",
                "--review-out",
                "--plan-out",
                "--balancing",
            ]
            .iter()
            .any(|flag| args.flag(flag).is_some()))
    {
        return Err(usage(
            "--record-refusal requires a single direct post without balancing or review",
            "omit --record-refusal to rehearse, review or stage an intent",
        ));
    }
    post_with(ctx, args, None)
}

/// `fa reclass <vid> --from <account> --to <account> --amount "<amount>"
/// --reason <name>` (plan §8.2, Appendix B `Reclass`; bead fa-xvba): a
/// Reclassification citing the target with `Reclassifies`, moving `amount`
/// of its leg on `from` to `to` with the leg's side and dimensions. The
/// date, period and evidence default to the target's; the default key is
/// `reclass:<target>:<from>:<to>:<amount>`.
pub(super) fn reclass_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa reclass <vid> --from 6100 --to 6200 --amount \"300.00 USD\" --reason WrongAccount [--effective YYYY-MM-DD] [--description <text>] [--key K] [--dry-run | --review-out <new-file>]";
    if args.positional.len() != 2 {
        return Err(usage("reclass needs exactly one entry vid", EXAMPLE));
    }
    for flag in [
        "--from",
        "--to",
        "--amount",
        "--reason",
        "--effective",
        "--period",
        "--key",
        "--description",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("reclass takes only one {flag}"), EXAMPLE));
        }
    }
    let target = args.positional[1]
        .strip_prefix("E:")
        .unwrap_or(&args.positional[1]);
    let vid = parse_vid(target, "reclass target")?;
    let need = |flag: &str| {
        args.flag(flag)
            .ok_or_else(|| usage(format!("reclass needs {flag}"), EXAMPLE))
    };
    let (from, to, amount) = (need("--from")?, need("--to")?, need("--amount")?);
    let key = args.flag("--key").map_or_else(
        || format!("reclass:{:032x}:{from}:{to}:{amount}", vid.0),
        str::to_string,
    );
    let mut fields = vec![
        ("class", s("Reclassification")),
        ("reclassifies", s(format!("{:032x}", vid.0))),
        (
            "moves",
            Json::Arr(vec![obj(vec![
                ("from", s(from)),
                ("to", s(to)),
                ("amount", s(amount)),
            ])]),
        ),
        ("idempotency_key", s(key)),
    ];
    for (flag, field) in [
        ("--reason", "reason"),
        ("--effective", "effective_date"),
        ("--period", "effective_period"),
        ("--description", "description"),
    ] {
        if let Some(value) = args.flag(flag) {
            fields.push((field, s(value)));
        }
    }
    post_document(ctx, args, Some(EntryClass::RECLASSIFICATION), obj(fields))
}

/// Reverse an identified entry without making the operator re-enter its
/// legs. The original effective date is the default, never today's date or
/// the next open period; any explicit date still passes the kernel's law.
pub(crate) fn reverse_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.flag("--review").is_some() {
        return correction_review::restore(ctx, args);
    }
    if args.flag("--replace-with").is_none()
        && (args.switch("--review-only")
            || [
                "--review-out",
                "--digest",
                "--approval",
                "--reversal-approval",
            ]
            .iter()
            .any(|flag| !args.flag_all(flag).is_empty()))
    {
        return Err(usage(
            "correction reviews retain both the reversal and the corrected replacement",
            "fa reverse <vid> --reason <name> --replace-with <corrected.json|-> --review-only; restore a complete pair with fa replace --review <file|hex|-> --digest <review_digest>",
        ));
    }
    if args.positional.len() != 2 {
        return Err(usage(
            "reverse needs exactly one entry vid",
            "fa reverse <vid> --reason WrongAccount [--effective YYYY-MM-DD]",
        ));
    }
    for flag in [
        "--reason",
        "--effective",
        "--period",
        "--key",
        "--description",
        "--replace-with",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("reverse takes only one {flag}"),
                "fa reverse <vid> --reason WrongAccount [--effective YYYY-MM-DD]",
            ));
        }
    }
    let target = args.positional[1]
        .strip_prefix("E:")
        .unwrap_or(&args.positional[1]);
    let vid = parse_vid(target, "reverse target")?;
    let key = args
        .flag("--key")
        .map(str::to_string)
        .unwrap_or_else(|| format!("reverse:{:032x}", vid.0));
    let mut fields = vec![
        ("class", s("Reversal")),
        ("reverses", s(format!("{:032x}", vid.0))),
        ("idempotency_key", s(key)),
    ];
    for (flag, field) in [
        ("--reason", "reason"),
        ("--effective", "effective_date"),
        ("--period", "effective_period"),
        ("--description", "description"),
    ] {
        if let Some(value) = args.flag(flag) {
            fields.push((field, s(value)));
        }
    }
    if let Some(path) = args.flag("--replace-with") {
        return correction(ctx, args, vid, &obj(fields), path);
    }
    post_document(ctx, args, Some(EntryClass::REVERSAL), obj(fields))
}

/// `fa reverse <vid> --replace-with <intent>` (plan §8.2, bead fa-giar): the
/// target's exact Reversal and its corrected Replacement commit as one pair,
/// both or neither, under the reversal's reason. The replacement intent is an
/// ordinary entry intent without `class` or a supersession field; its date,
/// period and key default to the target's date, the target's period and
/// `replace:<target vid>`.
fn correction(
    ctx: &mut Ctx<'_>,
    args: &Args,
    vid: VId,
    reversal: &Json,
    path: &str,
) -> Result<(), Fail> {
    const FIX: &str = "fa reverse <vid> --reason <name> --replace-with <corrected entry intent>; the intent carries the corrected legs (and optionally effective_date, description, evidence)";
    correction_review::options(args, false)?;
    let text = ctx.files.read_text(path)?;
    let doc = parse_json(path, &text)?;
    let Json::Obj(supplied) = &doc else {
        return Err(usage("the replacement intent must be an object", FIX));
    };
    for field in ["class", "reverses", "reason", "resolves", "intents"] {
        if doc.get(field).is_some() {
            return Err(usage(
                format!(
                    "the replacement intent takes no `{field}`: fa reverse supplies the class, the target and the reason"
                ),
                FIX,
            ));
        }
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, crate::fx::request_ops(args, &doc))?;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::fx::admit_intent_sources(book, &capability, &doc)
    })?;
    let draft_name = args.flag("--draft");
    let target = if let Some(name) = draft_name.filter(|_| capability.branch().is_some()) {
        let effective_date = match doc.get("effective_date").and_then(Json::as_str) {
            Some(date_s) => Some(DateDay::parse(date_s).map_err(|e| {
                usage(
                    format!("effective_date `{date_s}`: {e:?}"),
                    "effective_date: \"YYYY-MM-DD\"",
                )
            })?),
            None => None,
        };
        book.read_draft_reversal_source(
            &capability,
            name,
            vid,
            effective_date,
            doc.get("effective_period").and_then(Json::as_str),
        )??
    } else {
        book.read_posting_target(&capability, vid)??
    };
    let Some(target) = target else {
        return Err(usage(
            format!("reverse: no entry {:032x} in this book", vid.0),
            "fa entry show <vid> to check the identity",
        ));
    };
    let mut fields = supplied.clone();
    fields.push(("class".into(), s("Replacement")));
    if doc.get("effective_date").is_none() {
        fields.push((
            "effective_date".into(),
            s(target.proposal.effective_date.to_string()),
        ));
        if doc.get("effective_period").is_none()
            && let Some(period) = &target.proposal.effective_period
        {
            fields.push(("effective_period".into(), s(&period.code)));
        }
    }
    if doc.get("idempotency_key").is_none() {
        fields.push((
            "idempotency_key".into(),
            s(format!("replace:{:032x}", vid.0)),
        ));
    }
    let empty_prior = batch_plan::PriorEntries::new();
    let BuiltPost {
        request: reversal_req,
        reversal_detail,
        ..
    } = build_post_request_with_prior(
        out,
        &mut book,
        args,
        Some(EntryClass::REVERSAL),
        reversal,
        who,
        capability.clone(),
        &empty_prior,
        draft_name,
    )?;
    let (_, reason) = reversal_detail
        .ok_or_else(|| Fail::Internal("a typed reversal was built without its reason".into()))?;
    let BuiltPost {
        request: mut replacement_req,
        ..
    } = build_post_request_with_prior(
        out,
        &mut book,
        args,
        None,
        &Json::Obj(fields),
        who,
        capability,
        &empty_prior,
        draft_name,
    )?;
    replacement_req
        .proposal
        .supersession
        .push(fa_model::Supersession {
            target: target.entry_ref(vid),
            kind: fa_model::SupersessionKind::Replaces,
            reason_code: reason.code,
        });
    document_claim::keep_place(
        &mut replacement_req.proposal,
        &target.proposal,
        target.entry_ref(vid),
    )?;
    correction_review::finish(
        out,
        &mut book,
        &ctx.files,
        args,
        reversal_req,
        replacement_req,
    )
}

/// Reason names and numeric codes have one registry-backed meaning. The
/// reason is part of the sealed proposal and therefore part of retry
/// identity; the caller's explanation belongs in its description.
pub(super) fn reversal_reason(value: Option<&Json>) -> Result<Reason, Fail> {
    let reasons =
        ReasonCodes::embedded().map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
    let supplied = value.and_then(Json::as_str);
    let reason = supplied.and_then(|text| {
        reasons.rows.iter().find(|r| {
            r.scope == "supersession"
                && (r.name == text || text.parse::<u16>().ok() == Some(r.code))
        })
    });
    if let Some(reason) = reason {
        return Ok(reason.clone());
    }
    let names: Vec<&str> = reasons
        .rows
        .iter()
        .filter(|r| r.scope == "supersession")
        .map(|r| r.name.as_str())
        .collect();
    let nearest_name = supplied.and_then(|name| nearest(name, &names));
    let suggestion = nearest_name
        .map(|name| format!("did you mean `{name}`? "))
        .unwrap_or_default();
    // The registered names, the nearest spelling first.
    let mut one_of: Vec<String> = nearest_name.map(str::to_string).into_iter().collect();
    one_of.extend(
        names
            .iter()
            .filter(|n| Some(**n) != nearest_name)
            .map(|n| (*n).to_string()),
    );
    Err(Refusal::new(
        fa_journal::refusal::code::SUPERSESSION_REASON,
        exit::REFUSAL,
        match supplied {
            Some(name) => format!("reversal reason `{name}` is not registered"),
            None => "a reversal requires a registered reason string".to_string(),
        },
        "plan §8.2; registries/reason_codes.toml (scope supersession)",
        format!(
            "{suggestion}set `reason` in the reversal intent, or `fa reverse <vid> --reason <name>`; registered reasons: {}",
            reasons.listing("supersession")
        ),
    )
    .or_field_change("reason", one_of)
    .into())
}

pub(crate) fn lineage_json(link: &fa_model::Supersession, reasons: &ReasonCodes) -> Json {
    obj(vec![
        ("entry", s(format!("{:032x}", link.target.vid.0))),
        ("kind", s(format!("{:?}", link.kind))),
        ("reason_code", Json::Int(i128::from(link.reason_code))),
        (
            "reason",
            reasons
                .get("supersession", link.reason_code)
                .map_or(Json::Null, |reason| s(&reason.name)),
        ),
    ])
}

pub(super) fn reserve_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    post_with(ctx, args, Some(EntryClass::PENDING))
}

pub(super) fn resolve_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    post_with(ctx, args, Some(EntryClass::RESOLUTION))
}

fn post_with(ctx: &mut Ctx<'_>, args: &Args, forced: Option<EntryClass>) -> Result<(), Fail> {
    check_post_planning_options(args)?;
    if args.flag("--review").is_some() {
        return post_review(ctx, args);
    }
    if args.flag("--digest").is_some() || !args.flag_all("--approval").is_empty() {
        return Err(usage(
            "--digest and --approval restore a sealed review; nothing was posted",
            POST_REVIEW_EXAMPLE,
        ));
    }
    let path = args.require("--intent", "entry.json (or - for stdin)")?;
    let text = ctx.files.read_text(path)?;
    let doc = parse_json(path, &text)?;
    post_document(ctx, args, forced, doc)
}

/// Construct a fixed recurring template using the ordinary intent parser.
/// The schedule kernel admits its supported template subset independently.
pub(crate) fn recurring_template(
    out: &Out,
    book: &mut Book,
    args: &Args,
    doc: &Json,
    principal: VId,
    capability: Capability,
) -> Result<EntryPayload, Fail> {
    if doc.get("fx").is_some() || doc.get("external_subledger").is_some() {
        return Err(usage(
            "recurring templates require fixed native-unit legs without source-derived FX or external feeds",
            "provide an Original entry intent with explicit legs and a start effective_date",
        ));
    }
    if doc.get("document").is_some() {
        return Err(usage(
            "a recurring template posts every period, and a document has one number",
            "remove `document` from the template; enter each period's own document with fa bill or fa invoice --number",
        ));
    }
    if duplicate_reason(args, doc)?.is_some() {
        return Err(usage(
            "a recurring template posts every period, and a reason why an entry is no duplicate speaks for one",
            "remove `allow_duplicate` from the template",
        ));
    }
    Ok(build_post_request(
        out,
        book,
        args,
        Some(EntryClass::ORIGINAL),
        doc,
        principal,
        capability,
    )?
    .request
    .proposal)
}

/// A batch member's failure names its member; nothing in the batch is posted.
pub(super) fn batch_member_fail(index: usize, fail: Fail) -> Fail {
    match fail {
        Fail::Usage(e) => usage(format!("batch member {index}: {}", e.message), e.fix),
        Fail::Refusal(r) => Fail::Refusal(
            Refusal {
                message: format!("batch member {index}: {}", r.message),
                ..r
            }
            .at("member", index),
        ),
        other => other,
    }
}

/// Above this many members a batch is announced as slow. The substrate prepares
/// the whole staged batch again for each member, so the time grows with the
/// square of the size: a release build took 6 s for 256 members and 185 s for
/// 1,000 on another machine. The warning goes when that does (fa-wo2n).
const LONG_BATCH_MEMBERS: usize = 250;

/// `fa post --intent` with a PostBatch intent (plan §5.8, Appendix B):
/// `{"idempotency_key": K, "intents": [<entry intent>, ...]}` commits every
/// member atomically and in order, each member seeing the earlier members'
/// effects (an invoice and its application in one batch: the application
/// names the invoice's identity-derived vid). The batch key is the identity
/// of its IntentOutcome, so an identical retry returns the recorded outcome.
pub(super) fn post_batch_document(
    ctx: &mut Ctx<'_>,
    args: &Args,
    doc: &Json,
    draft: Option<&str>,
) -> Result<(), Fail> {
    const FIX: &str = "a batch intent is {\"idempotency_key\": \"...\", \"intents\": [<entry intent>, ...]}; fa robot-docs examples shows an entry intent";
    for flag in [
        "--balancing",
        "--timeout-ns",
        "--reverse-on",
        "--prior-period-error",
        "--evidence",
        "--relates-to",
    ] {
        if !args.flag_all(flag).is_empty() {
            return Err(usage(
                format!("a batch intent takes no {flag}; nothing was posted"),
                "put timeout_ns, reverse_on, prior_period_error and evidence in each member intent; rehearse prior-period adjustments on their case scenario",
            ));
        }
    }
    if !args.flag_all("--allow-duplicate").is_empty() {
        return Err(usage(
            "a batch intent takes no --allow-duplicate: a reason speaks for one entry; nothing was posted",
            "put \"allow_duplicate\": \"<reason>\" in each member that needs it",
        ));
    }
    let Json::Obj(fields) = doc else {
        return Err(usage("a batch intent must be an object", FIX));
    };
    if fields.iter().any(|(field, _)| field == "allow_duplicate") {
        return Err(usage(
            "batch intent: allow_duplicate speaks for one entry; nothing was posted",
            "put \"allow_duplicate\": \"<reason>\" in each member that needs it",
        ));
    }
    if let Some((field, _)) = fields
        .iter()
        .find(|(field, _)| !matches!(field.as_str(), "idempotency_key" | "intents"))
    {
        return Err(usage(format!("batch intent: unknown field `{field}`"), FIX));
    }
    let Some(Json::Str(key)) = doc.get("idempotency_key") else {
        return Err(usage("a batch intent needs a string idempotency_key", FIX));
    };
    let Some(Json::Arr(members)) = doc.get("intents") else {
        return Err(usage(
            "batch intent: intents must be an array of entry intents",
            FIX,
        ));
    };
    if members.len() > LONG_BATCH_MEMBERS {
        ctx.out.warn(format!(
            "a batch of {} entries takes a while: the time grows with the square of its size, and 1,000 took about three minutes; unless they must stand or fall together, post about 100 at a time",
            members.len()
        ));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, crate::fx::request_ops(args, doc))?;
    let with_read = ctx.capability(args, &["read", "post"])?;
    // Records this host's clock before a timed hold (fa-o9b7).
    let clock = ctx.capability(args, &["post", "read", "witness"])?;
    let time_recorded = ctx.time_already_recorded();
    let through_daemon = ctx.routed_through_daemon();
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| match draft {
        Some(name) => crate::fx::admit_draft_intent_sources(book, &capability, doc, name),
        None => crate::fx::admit_intent_sources(book, &capability, doc),
    })?;
    let capability = if crate::fx::transfers_carrying_value(&book, doc) {
        with_read.clone()
    } else {
        capability
    };
    let mut intents = Vec::with_capacity(members.len());
    let mut classes = Vec::with_capacity(members.len());
    let mut reviewed = Vec::with_capacity(members.len());
    let mut earlier = batch_plan::PriorEntries::new();
    if let Some(name) = draft {
        for entry in book.draft_entries(&capability, name)?? {
            let vid = batch_plan::proposal_vid(&entry.proposal)?;
            if earlier.insert(vid, entry).is_some() {
                return Err(Fail::Internal(
                    "a retained draft repeats an entry identity".into(),
                ));
            }
        }
    }
    let staged: Vec<VId> = earlier.keys().copied().collect();
    let mut incoming = batch_plan::PriorEntries::new();
    for (i, member) in members.iter().enumerate() {
        reviewed.push(crate::disposal::is_batch_review(member));
        let intent = match crate::disposal::batch_review(member, book.context().book_id, who)
            .map_err(|f| batch_member_fail(i, f))?
        {
            Some(intent) => {
                classes.push("Original".to_string());
                intent
            }
            None => {
                let built = build_post_request_with_prior(
                    out,
                    &mut book,
                    args,
                    None,
                    member,
                    who,
                    capability.clone(),
                    &earlier,
                    draft,
                )
                .map_err(|f| batch_member_fail(i, f))?;
                classes.push(built.class_name);
                PostIntent::new(built.request.proposal, built.request.approvals).map_err(|e| {
                    usage(format!("batch member {i}: {e}"), "check the member intent")
                })?
            }
        };
        if draft.is_some() {
            batch_plan::remember(&mut incoming, &intent).map_err(|f| batch_member_fail(i, f))?;
            let vid = batch_plan::proposal_vid(intent.proposal())?;
            // Original reviewed targets win on a retry: fresh private-text
            // salts must not rewrite a later member's authenticated EntryRef.
            earlier.entry(vid).or_insert_with(|| incoming[&vid].clone());
        } else {
            batch_plan::remember(&mut earlier, &intent).map_err(|f| batch_member_fail(i, f))?;
        }
        intents.push(intent);
    }
    let batch = fa::PostBatch::new(key.as_bytes().to_vec(), intents)
        .map_err(|e| usage(format!("batch intent: {e}; nothing was posted"), FIX))?;
    // submit_post_batch commits unless this is a rehearsal or a draft.
    let rehearsal = draft.is_none() && (args.switch("--dry-run") || out.is_bound_agent());
    let staged: Vec<(VId, &EntryPayload)> = staged
        .iter()
        .filter_map(|vid| Some((*vid, &earlier.get(vid)?.proposal)))
        .collect();
    check_similar_members(
        out, &book, &batch, &reviewed, &with_read, &staged, rehearsal,
    )?;
    if draft.is_none() && !rehearsal {
        let proposals: Vec<_> = batch.members().iter().map(PostIntent::proposal).collect();
        record_clock_for_holds(
            &mut book,
            out,
            args,
            time_recorded,
            through_daemon,
            &clock,
            &proposals,
            |book| {
                let _ = book.plan_batch(batch.clone(), &capability)??;
                Ok(())
            },
        )?;
    }
    submit_post_batch(
        out, &mut book, &ctx.files, args, batch, capability, &classes, draft,
    )
}

/// One publication path for explicit batches and typed compound operations.
/// Every caller supplies already resolved proposals; planning, draft retention,
/// current authority, atomic publication and retries remain native batch law.
#[allow(clippy::too_many_arguments)]
pub(crate) fn submit_post_batch(
    out: &Out,
    book: &mut Book,
    files: &Files,
    args: &Args,
    batch: fa::PostBatch,
    capability: Capability,
    classes: &[String],
    draft: Option<&str>,
) -> Result<(), Fail> {
    let key = std::str::from_utf8(batch.idempotency_key())
        .map_err(|error| Fail::Internal(format!("CLI batch key is not UTF-8: {error}")))?
        .to_string();
    if let Some(name) = draft {
        return plan_batch_into_draft(out, book, capability, name, batch);
    }
    if args.switch("--dry-run") || out.is_bound_agent() {
        let plan = book
            .plan_batch(batch.clone(), &capability)?
            .map_err(|refusal| {
                document_claim::explained(out, &capability, refusal, |reader| {
                    book.plan_batch(batch, reader)
                })
            })?;
        return batch_plan::emit(out, book, files, args, &plan, &capability);
    }
    let timeouts: Vec<_> = batch
        .members()
        .iter()
        .map(|member| timeout_of(member.proposal()))
        .collect();
    let posted = book.post_batch(batch, &capability)??;
    out.at_write(book, posted.recorded_at, posted.already_recorded)?;
    document_claim::note_repeated_batch(out, book, &capability, &posted)?;
    let reader = display_reader(out, &capability)?;
    let members_json = posted
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let (deadline, deadline_utc_ns) = hold_deadline(
                book,
                &reader,
                timeouts.get(i).copied().flatten(),
                posted.recorded_at,
            )?;
            Ok(obj(vec![
                ("index", Json::Int(i as i128)),
                ("vid", s(format!("{:032x}", e.vid.0))),
                ("entry_digest", s(hex(&e.entry_digest))),
                (
                    "class",
                    classes.get(i).map_or(Json::Null, |c| s(c.as_str())),
                ),
                (
                    "period",
                    posted.periods.get(i).map_or(Json::Null, |p| s(p.as_str())),
                ),
                ("deadline", deadline),
                ("deadline_utc_ns", deadline_utc_ns),
            ]))
        })
        .collect::<Result<Vec<Json>, Fail>>()?;
    let human = if posted.already_recorded {
        format!(
            "Batch `{key}` is already recorded as outcome {:032x} at sequence {}: {} entries; nothing new was written.",
            posted.outcome.0,
            posted.recorded_at.0,
            posted.entries.len()
        )
    } else {
        format!(
            "Posted batch `{key}` atomically at sequence {}: {} entries, outcome {:032x}.\n{}",
            posted.recorded_at.0,
            posted.entries.len(),
            posted.outcome.0,
            posted
                .entries
                .iter()
                .enumerate()
                .map(|(i, e)| format!("  {i}: {:032x}", e.vid.0))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    out.event(
        "batch_posted",
        vec![
            ("outcome", s(format!("{:032x}", posted.outcome.0))),
            ("idempotency_key", s(key.as_str())),
            ("recorded_at", Json::Int(i128::from(posted.recorded_at.0))),
            ("already_recorded", Json::Bool(posted.already_recorded)),
            ("members", Json::Arr(members_json)),
        ],
        &human,
    );
    Ok(())
}

pub(crate) fn check_post_planning_options(args: &Args) -> Result<(), Fail> {
    if args.flag_all("--plan-out").len() > 1 {
        return Err(usage(
            "--plan-out may be supplied only once",
            "choose one new plan output file",
        ));
    }
    if let Some(path) = args.flag("--plan-out") {
        if !args.switch("--dry-run") {
            return Err(usage(
                "--plan-out requires --dry-run; nothing was posted",
                "add --dry-run to rehearse the entry and save its exact plan",
            ));
        }
        if path == "-" {
            return Err(usage(
                "--plan-out names a new file; - is not an output file",
                "omit --plan-out to receive the complete plan bytes as hex on stdout",
            ));
        }
    }
    Ok(())
}

fn balancing_leg(args: &Args) -> Result<Option<u16>, Fail> {
    args.flag("--balancing")
        .map(|value| {
            value.parse::<u16>().map_err(|_| {
                usage(
                    format!("--balancing `{value}` is not a leg ordinal"),
                    "--balancing 0 or --balancing 1 (the leg whose account's limit decides the amount)",
                )
            })
        })
        .transpose()
}

/// Preserve the requested amount in the intent. Availability is resolved by
/// the posting kernel against its witnessed state, including scratch replays.
pub(super) fn prepare_balancing_request(
    args: &Args,
    mut req: PostRequest,
) -> Result<PostRequest, Fail> {
    if let Some(leg) = balancing_leg(args)? {
        req.proposal = fa_journal::balancing_proposal(req.proposal, leg)?;
    }
    Ok(req)
}

pub(super) struct BuiltPost {
    pub(super) request: PostRequest,
    pub(super) class_name: String,
    pub(super) typed_reversal: bool,
    pub(super) reversal_detail: Option<(String, Reason)>,
}

/// Build an adjustment-layer `PostRequest` (`Original` or `Adjusting`) with
/// the ordinary entry parser so `fa recon post` can attach its sealed
/// Schedule M-1/M-3 / statutory reason-code tag before planning or posting.
pub(crate) fn build_recon_post_request(
    out: &Out,
    book: &mut Book,
    args: &Args,
    doc: &Json,
    principal: VId,
    capability: Capability,
) -> Result<(PostRequest, String), Fail> {
    let built = build_post_request(out, book, args, None, doc, principal, capability)?;
    Ok((built.request, built.class_name))
}

/// Build a typed operation's Original member with the ordinary entry parser.
/// Its caller must admit current authority before any source or chart access.
pub(crate) fn build_original_post_intent(
    out: &Out,
    book: &mut Book,
    args: &Args,
    doc: &Json,
    principal: VId,
    capability: Capability,
) -> Result<PostIntent, Fail> {
    let built = build_post_request(
        out,
        book,
        args,
        Some(EntryClass::ORIGINAL),
        doc,
        principal,
        capability,
    )?;
    PostIntent::new(built.request.proposal, built.request.approvals).map_err(|error| {
        usage(
            format!("invalid Original member: {error}"),
            "check the typed document's inputs",
        )
    })
}

/// Build and bind the invoice member before its scenario inventory relief.
/// FX retries recover their original seals after valuation and key scoping,
/// so the following native disposal members see the same immutable invoice.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_scenario_invoice_intent(
    out: &Out,
    book: &mut Book,
    args: &Args,
    doc: &Json,
    principal: VId,
    capability: &Capability,
    name: &str,
) -> Result<PostIntent, Fail> {
    let (invoice, retained) = if doc.get("fx").is_some() {
        let (built, retained) = build_scenario_source_request(
            out,
            book,
            args,
            Some(EntryClass::ORIGINAL),
            doc,
            principal,
            capability,
            name,
        )?;
        let invoice =
            PostIntent::new(built.request.proposal, built.request.approvals).map_err(|error| {
                usage(
                    format!("invalid scenario invoice: {error}"),
                    "check the typed document's inputs",
                )
            })?;
        (invoice, retained)
    } else {
        (
            build_original_post_intent(out, book, args, doc, principal, capability.clone())?,
            None,
        )
    };
    let invoice = crate::typed::scope_scenario_invoice(book, capability, name, &invoice)?;
    scenario_batch::preserve_retained_member(book, invoice, retained.as_ref())
}

/// The timing fields of an entry intent, and the earlier period an
/// Adjusting entry's out-of-period correction relates to (plan §8.2).
struct PostTiming {
    timeout_ns: Option<u64>,
    reverse_on: Option<DateDay>,
    prior_period_error: Option<String>,
    relates_to: Option<String>,
}

/// Parse complete pairs into the canonical proposal before planning or approval.
/// Reversals inherit their target's exact terms; there is no independent match
/// command and no partially posted counterpart.
fn attach_intercompany_pairs(doc: &Json, proposal: &mut EntryPayload) -> Result<(), Fail> {
    const FIX: &str = "intercompany_pairs is an array of {pair_key, left_leg, right_leg[, difference_leg]}; ordinals are zero-based and ascending; each pair names opposite-side reciprocal legs in distinct legal entities of this same complete entry, with optional base-unit difference_leg on an intercompany_difference account for FX differences";
    let Json::Obj(fields) = doc else {
        return Err(usage("intent must be an object", FIX));
    };
    let mut supplied = fields
        .iter()
        .filter(|(name, _)| name == "intercompany_pairs");
    let Some((_, value)) = supplied.next() else {
        return Ok(());
    };
    if supplied.next().is_some() {
        return Err(usage("intercompany_pairs was supplied more than once", FIX));
    }
    if !matches!(proposal.class, EntryClass::ORIGINAL | EntryClass::ADJUSTING) {
        return Err(usage(
            "only Original and Adjusting intents declare pairs; a Reversal inherits its target's exact declaration",
            FIX,
        ));
    }
    let Json::Arr(items) = value else {
        return Err(usage("intercompany_pairs must be an array", FIX));
    };
    if items.is_empty() || items.len() > fa_model::limits::MAX_LEGS_PER_ENTRY / 2 {
        return Err(usage(
            "intercompany_pairs has an invalid number of pairs",
            FIX,
        ));
    }
    let mut pairs = Vec::with_capacity(items.len());
    for item in items {
        let Json::Obj(fields) = item else {
            return Err(usage("each intercompany pair must be an object", FIX));
        };
        let mut seen = std::collections::BTreeSet::new();
        for (name, _) in fields {
            if !matches!(
                name.as_str(),
                "pair_key" | "left_leg" | "right_leg" | "difference_leg"
            ) || !seen.insert(name)
            {
                return Err(usage(
                    format!("unknown or repeated intercompany pair field {name}"),
                    FIX,
                ));
            }
        }
        let pair_key = item
            .get("pair_key")
            .and_then(Json::as_str)
            .ok_or_else(|| usage("intercompany pair_key must be a string", FIX))?;
        let ordinal = |name: &str| -> Result<u16, Fail> {
            match item.get(name) {
                Some(Json::Int(value)) => u16::try_from(*value)
                    .map_err(|_| usage(format!("intercompany {name} is out of range"), FIX)),
                _ => Err(usage(
                    format!("intercompany {name} must be an integer"),
                    FIX,
                )),
            }
        };
        let difference_leg = match item.get("difference_leg") {
            None | Some(Json::Null) => None,
            Some(Json::Int(value)) => Some(
                u16::try_from(*value)
                    .map_err(|_| usage("intercompany difference_leg is out of range", FIX))?,
            ),
            Some(_) => {
                return Err(usage("intercompany difference_leg must be an integer", FIX));
            }
        };
        pairs.push(fa_model::IntercompanyPair {
            pair_key: pair_key.to_string(),
            left_leg: ordinal("left_leg")?,
            right_leg: ordinal("right_leg")?,
            difference_leg,
        });
    }
    pairs.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
    proposal
        .set_intercompany_pairs(&fa_model::IntercompanyPairs { pairs })
        .map_err(|error| usage(error.to_string(), FIX))
}

/// Timing is request data. The posting kernel resolves its committed tick
/// anchor and schedule law, and judges the prior period; the CLI never reads
/// a clock or creates an effect.
fn post_timing(args: &Args, doc: &Json, class: EntryClass) -> Result<PostTiming, Fail> {
    let Json::Obj(fields) = doc else {
        return Err(usage("intent must be an object", "fa robot-docs examples"));
    };
    const FIELDS: &[&str] = &[
        "class",
        "effective_date",
        "document_date",
        "effective_period",
        "idempotency_key",
        "description",
        "legs",
        "evidence",
        "event",
        "reverses",
        "reclassifies",
        "revises",
        "restates",
        "moves",
        "reason",
        "resolves",
        "disposition",
        "amount",
        "proportion",
        "timeout_ns",
        "reverse_on",
        "prior_period_error",
        "relates_to",
        "fx",
        "application",
        "intercompany_pairs",
        "document",
        "external_subledger",
        "obligation_maturity",
        "receivable_maturity",
        "valuation_adjustments",
        "allow_duplicate",
    ];
    if let Some((field, _)) = fields
        .iter()
        .find(|(field, _)| !FIELDS.contains(&field.as_str()))
    {
        let known = nearest(field, FIELDS).map_or_else(
            || format!("an entry intent takes {}", FIELDS.join(", ")),
            |known| format!("did you mean `{known}`?"),
        );
        return Err(usage(
            format!("intent: unknown field `{field}`"),
            format!("{known}; fa robot-docs examples shows intents that post"),
        ));
    }
    for (field, flag, allowed, name) in [
        ("timeout_ns", "--timeout-ns", EntryClass::PENDING, "Pending"),
        (
            "reverse_on",
            "--reverse-on",
            EntryClass::ADJUSTING,
            "Adjusting",
        ),
        (
            "prior_period_error",
            "--prior-period-error",
            EntryClass::ADJUSTING,
            "Adjusting",
        ),
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                format!("supply one {flag} value, or use the intent's {field} field"),
            ));
        }
        if doc.get(field).is_some() && args.flag(flag).is_some() {
            return Err(usage(
                format!("{field} was supplied in both the intent and {flag}"),
                format!("supply {field} in the intent or {flag}, once"),
            ));
        }
        if (doc.get(field).is_some() || args.flag(flag).is_some()) && class != allowed {
            return Err(usage(
                format!("{field} belongs to a {name} entry only"),
                format!("remove {field}/{flag}, or use class {name}"),
            ));
        }
    }
    let bad_timeout = || {
        usage(
            "timeout_ns must be an integer from 0 through 18446744073709551615 nanoseconds",
            "timeout_ns: 5000000000, or --timeout-ns 5000000000 (five seconds from the latest committed TimeEvidence tick)",
        )
    };
    let timeout_ns = match doc.get("timeout_ns") {
        Some(Json::Int(n)) => Some(u64::try_from(*n).map_err(|_| bad_timeout())?),
        Some(_) => return Err(bad_timeout()),
        None => args
            .flag("--timeout-ns")
            .map(|text| {
                if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad_timeout());
                }
                text.parse::<u64>().map_err(|_| bad_timeout())
            })
            .transpose()?,
    };
    let reverse_text = match doc.get("reverse_on") {
        Some(Json::Str(text)) => Some(text.as_str()),
        Some(_) => {
            return Err(usage(
                "reverse_on must be a civil-date string",
                "reverse_on: \"YYYY-MM-DD\", or --reverse-on YYYY-MM-DD",
            ));
        }
        None => args.flag("--reverse-on"),
    };
    let reverse_on = reverse_text
        .map(|text| {
            DateDay::parse(text).map_err(|e| {
                usage(
                    format!("reverse_on `{text}`: {e:?}"),
                    "reverse_on: \"YYYY-MM-DD\", or --reverse-on YYYY-MM-DD",
                )
            })
        })
        .transpose()?;
    let prior_period_error = match doc.get("prior_period_error") {
        Some(Json::Str(code)) => Some(code.clone()),
        Some(_) => {
            return Err(usage(
                "prior_period_error must be a period code string",
                "prior_period_error: \"FY2025-P12\", or --prior-period-error FY2025-P12 (the earlier period whose error this Adjusting entry corrects)",
            ));
        }
        None => args.flag("--prior-period-error").map(str::to_string),
    };
    if args.flag_all("--relates-to").len() > 1
        || (doc.get("relates_to").is_some() && args.flag("--relates-to").is_some())
    {
        return Err(usage(
            "relates_to must be supplied once, in the intent or --relates-to",
            "use relates_to: \"FY2025-P12\" on the scenario intent for a PriorPeriodAdjustment case",
        ));
    }
    let relates_to = match doc.get("relates_to") {
        Some(Json::Str(code)) if !code.trim().is_empty() => Some(code.clone()),
        Some(_) => {
            return Err(usage(
                "relates_to must name the corrected earlier period",
                "relates_to: \"FY2025-P12\", or --relates-to FY2025-P12",
            ));
        }
        None => args.flag("--relates-to").map(str::to_string),
    };
    if relates_to.is_some()
        && !matches!(
            class,
            EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::PRIOR_PERIOD_ADJUSTMENT
        )
    {
        return Err(usage(
            "relates_to belongs to a prior-period adjustment or its Original/Adjusting scenario template",
            "rehearse an adjustment through retained_earnings with fa post --scenario <name> --relates-to <prior-period> --intent <file>",
        ));
    }
    Ok(PostTiming {
        timeout_ns,
        reverse_on,
        prior_period_error,
        relates_to,
    })
}

/// Resolve and seal the request once. Planning and posting must use these
/// same bytes; rebuilding a description would change its randomized seal.
pub(super) fn build_post_request(
    out: &Out,
    book: &mut Book,
    args: &Args,
    forced: Option<EntryClass>,
    doc: &Json,
    who: VId,
    capability: Capability,
) -> Result<BuiltPost, Fail> {
    build_post_request_with_prior(
        out,
        book,
        args,
        forced,
        doc,
        who,
        capability,
        &batch_plan::PriorEntries::new(),
        None,
    )
}

/// What an exact Reversal keeps from its target, byte for byte, with the lowest
/// schema minor that may carry it. The kernel requires each of them on the
/// Reversal as well, so one missing here makes every entry of that kind
/// impossible to reverse.
const KEPT_BY_REVERSAL: [(u16, u16); 9] = [
    (
        fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION,
        fa_model::entry::FX_ITEM_CARRYING_SCHEMA_MINOR,
    ),
    (
        fa_model::entry::LOT_DISPOSAL_EXTENSION,
        fa_model::entry::LOT_DISPOSAL_SCHEMA_MINOR,
    ),
    (
        fa_model::entry::ASSET_CHARGE_EXTENSION,
        fa_model::entry::ASSET_CHARGE_SCHEMA_MINOR,
    ),
    (
        fa_model::entry::APPLICATION_TERMS_EXTENSION,
        fa_model::entry::APPLICATION_TERMS_SCHEMA_MINOR,
    ),
    (
        fa_model::entry::FX_SETTLEMENT_TERMS_EXTENSION,
        fa_model::entry::FX_SETTLEMENT_TERMS_SCHEMA_MINOR,
    ),
    (
        fa_model::entry::INTERCOMPANY_PAIRS_EXTENSION,
        fa_model::entry::INTERCOMPANY_PAIRS_SCHEMA_MINOR,
    ),
    (
        fa_model::entry::FX_CARRYING_TRANSFER_EXTENSION,
        fa_model::entry::EXTENSIONS_MINOR,
    ),
    (
        fa_model::entry::ASSET_DISPOSAL_EXTENSION,
        fa_model::entry::ASSET_CHARGE_SCHEMA_MINOR,
    ),
    (
        fa_model::entry::ASSET_IMPAIRMENT_EXTENSION,
        fa_model::entry::ASSET_CHARGE_SCHEMA_MINOR,
    ),
];

/// A batch may resolve only earlier members' sealed proposals. These are
/// request construction inputs; the carried native transaction independently
/// checks their identities, digests, admission and open amounts before commit.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_post_request_with_prior(
    out: &Out,
    book: &mut Book,
    args: &Args,
    forced: Option<EntryClass>,
    doc: &Json,
    who: VId,
    capability: Capability,
    earlier: &batch_plan::PriorEntries,
    draft: Option<&str>,
) -> Result<BuiltPost, Fail> {
    if doc.get("fx").is_some() || doc.get("external_subledger").is_some() {
        if let Some(name) = draft.filter(|_| capability.branch().is_some()) {
            book.admit_draft_sources(&capability, name)??;
        } else {
            fa_policy::admit_read(&capability, who, book.context().book_id)
                .and_then(|()| {
                    fa_policy::require(
                        &capability,
                        fa_policy::Op::Post,
                        "preparing an FX-valued posting",
                    )
                })
                .and_then(|()| {
                    fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                })
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            book.read_scope(who, &capability)??;
        }
    }
    let ctx = book.context().clone();
    let carrying_draft = draft
        .filter(|_| capability.branch().is_some())
        .map(|name| (&capability, name));
    let class_name = match doc.get("class") {
        None => match forced {
            Some(EntryClass::PENDING) => "Pending",
            Some(EntryClass::RESOLUTION) => "Resolution",
            Some(EntryClass::REVERSAL) => "Reversal",
            Some(EntryClass::ADJUSTING) => "Adjusting",
            _ => "Original",
        },
        Some(Json::Str(name)) => name,
        Some(_) => {
            return Err(usage(
                "intent: class must be a string",
                "class: Pending|Adjusting|Original|…",
            ));
        }
    };
    let class = EntryClass::from_name(class_name).ok_or_else(|| {
        usage(
            format!("unknown class `{class_name}`"),
            "class: Original|Adjusting|Reversal|Pending|Resolution|…",
        )
    })?;
    if forced.is_some_and(|f| f != class) {
        return Err(usage(
            format!(
                "`fa {}` posts a {} but the intent says class `{class_name}`",
                args.positional
                    .first()
                    .map(String::as_str)
                    .unwrap_or("post"),
                forced.and_then(EntryClass::name).unwrap_or("?")
            ),
            "remove `class` from the intent, or use `fa post`",
        ));
    }
    let PostTiming {
        timeout_ns,
        reverse_on,
        prior_period_error,
        relates_to,
    } = post_timing(args, doc, class)?;
    let typed_reversal = forced == Some(EntryClass::REVERSAL);
    if doc.get("reclassifies").is_some() && class != EntryClass::RECLASSIFICATION {
        return Err(usage(
            "`reclassifies` names the target of a Reclassification only",
            "set class: \"Reclassification\" (or use fa reclass), or remove `reclassifies`",
        ));
    }
    if doc.get("amount").is_some() && class != EntryClass::RESOLUTION {
        return Err(usage(
            "`amount` posts a two-leg hold: it belongs to a Resolution (fa post-reserve) only",
            "name the entry's legs in `legs`",
        ));
    }
    if doc.get("proportion").is_some() && class != EntryClass::RESOLUTION {
        return Err(usage(
            "a proportional post belongs to a Resolution of a held entry",
            "use fa post-reserve --proportion 0.37 --law BalancedLargestRemainder, or remove proportion",
        ));
    }
    if doc.get("revises").is_some() && class != EntryClass::REVISION {
        return Err(usage(
            "`revises` names the target of a Revision only",
            "set class: \"Revision\" and plan it in its Revision case's scenario, or remove `revises`",
        ));
    }
    if doc.get("restates").is_some() && class != EntryClass::RESTATEMENT {
        return Err(usage(
            "`restates` names the target of a Restatement only",
            "set class: \"Restatement\" and plan it in its Restatement case's scenario, or remove `restates`",
        ));
    }
    let dated_by_target = typed_reversal
        || class == EntryClass::RECLASSIFICATION
        || class == EntryClass::REVISION
        || class == EntryClass::RESTATEMENT;
    let supplied_date = if dated_by_target && doc.get("effective_date").is_none() {
        None
    } else {
        let date_s = req_str(doc, "effective_date", "intent")?;
        Some(DateDay::parse(date_s).map_err(|e| {
            usage(
                format!("effective_date `{date_s}`: {e:?}"),
                "effective_date: \"YYYY-MM-DD\"",
            )
        })?)
    };
    let mut target_date = None;
    let mut target_period = None;
    let key = req_str(doc, "idempotency_key", "intent")?;
    let key = document_claim::request_key(book, &capability, args, key)?;
    let description = optional_str(doc, "description", "intent")?.unwrap_or("");
    let period_code = optional_str(doc, "effective_period", "intent")?;
    // The source document's own date (Appendix A `document_date`): recorded
    // on the entry, and judged against its period for cutoff (plan §5.1).
    let document_date = match doc.get("document_date") {
        None | Some(Json::Null) => None,
        Some(Json::Str(text)) => Some(DateDay::parse(text).map_err(|e| {
            usage(
                format!("document_date `{text}`: {e:?}"),
                "document_date: \"YYYY-MM-DD\", the source document's own date",
            )
        })?),
        Some(_) => {
            return Err(usage(
                "intent: `document_date` must be a string",
                "document_date: \"YYYY-MM-DD\"",
            ));
        }
    };
    // A Reversal names its target; its legs are the exact side-swap of the
    // target's, derived here so an agent never has to retype amounts. A
    // Resolution names the hold it resolves and either posts a sub-vector
    // drawn leg by leg from it or voids it (plan §5.4).
    let mut supersession = Vec::new();
    let mut pending = None;
    let mut control = None;
    let mut proportional_extension = None;
    let mut reversal_detail = None;
    let mut reversal_base_totals = None;
    let mut reversal_rate_evidence = Vec::new();
    let mut kept_by_reversal = Vec::new();
    let mut put_back = None;
    let mut target_evidence = Vec::new();
    let legs: Vec<LegPayload> = if class == EntryClass::RECLASSIFICATION {
        // A Reclassification names its target and moves part of its legs to
        // other accounts (plan §8.2, Appendix B Reclass; bead fa-xvba). A move
        // takes the target's leg side and dimensions on `from`, so the caller
        // names accounts and an amount, never a side. The date, period and
        // evidence default to the target's.
        const FIX: &str = "fa reclass <vid> --from <account> --to <account> --amount \"<amount>\" --reason <name>";
        if doc.get("reverses").is_some() || doc.get("resolves").is_some() {
            return Err(usage(
                "a Reclassification names its target with `reclassifies` only",
                FIX,
            ));
        }
        let target_s = doc
            .get("reclassifies")
            .and_then(Json::as_str)
            .ok_or_else(|| {
                usage(
                    "a Reclassification names its target: `reclassifies` (vid)",
                    FIX,
                )
            })?;
        let reason = reversal_reason(doc.get("reason"))?;
        if reason.name == "Other" && description.trim().is_empty() {
            return Err(Refusal::new(
                fa_journal::refusal::code::SUPERSESSION_REASON,
                exit::REFUSAL,
                "the reclassification reason Other requires a description",
                "plan §8.2 (Other(text)); registries/reason_codes.toml",
                "state the reason in the intent's description or use `fa reclass <vid> ... --reason Other --description <explanation>`",
            )
            .into());
        }
        let vid = parse_vid(target_s, "reclassifies")?;
        let Some(target) = batch_plan::target_entry(book, &capability, earlier, vid)? else {
            return Err(usage(
                format!("reclassifies: no entry {target_s} in this book"),
                "fa entry show <vid> to check the identity",
            ));
        };
        supersession.push(fa_model::Supersession {
            target: target.entry_ref(vid),
            kind: fa_model::SupersessionKind::Reclassifies,
            reason_code: reason.code,
        });
        target_date = Some(target.proposal.effective_date);
        target_period = target.proposal.effective_period.clone();
        target_evidence.clone_from(&target.proposal.evidence);
        match (doc.get("moves"), doc.get("legs")) {
            (Some(Json::Arr(moves)), None) if !moves.is_empty() => {
                let mut legs = Vec::with_capacity(moves.len() * 2);
                for (i, m) in moves.iter().enumerate() {
                    let what = format!("moves[{i}]");
                    let from = req_str(m, "from", &what)?;
                    let to = req_str(m, "to", &what)?;
                    let amount_s = req_str(m, "amount", &what)?;
                    let amount =
                        parse_amount_for_date(&ctx, book, amount_s, supplied_date.or(target_date))
                            .map_err(|e| {
                                usage(
                                    format!("{what}: amount `{amount_s}`: {e:?}"),
                                    "amount: \"300.00 USD\" (exact, at the unit's scale, positive)",
                                )
                            })?;
                    let from_vid = account_vid(ctx.book_id, from);
                    let sources: Vec<&LegPayload> = target
                        .proposal
                        .legs
                        .iter()
                        .filter(|l| l.account_ref == from_vid && l.amount.unit == amount.unit)
                        .collect();
                    let Some(source) = sources.first() else {
                        return Err(usage(
                            format!("{what}: the target has no leg on account {from} in that unit"),
                            "fa entry show <vid> lists the target's legs; move out of one of them",
                        ));
                    };
                    if sources
                        .iter()
                        .any(|l| l.side != source.side || l.dimension_set != source.dimension_set)
                    {
                        return Err(usage(
                            format!(
                                "{what}: the target's legs on {from} differ in side or dimensions"
                            ),
                            "name each moved leg explicitly in the intent's `legs`",
                        ));
                    }
                    let opposite = if source.side == Side::Debit {
                        Side::Credit
                    } else {
                        Side::Debit
                    };
                    let mut out_of = LegPayload::simple(opposite, from_vid, amount);
                    out_of.dimension_set.clone_from(&source.dimension_set);
                    let mut into =
                        LegPayload::simple(source.side, account_vid(ctx.book_id, to), amount);
                    into.dimension_set.clone_from(&source.dimension_set);
                    legs.push(out_of);
                    legs.push(into);
                }
                legs
            }
            (None, Some(_)) => {
                let parsed = parse_legs(
                    doc,
                    &ctx,
                    book,
                    &capability,
                    earlier,
                    carrying_draft,
                    supplied_date.or(target_date),
                )?;
                if let Some(i) = parsed.iter().position(|(_, o)| o.is_some()) {
                    return Err(usage(
                        format!("legs[{i}]: `source_ordinal` belongs to a Resolution(Posts) only"),
                        "remove it",
                    ));
                }
                parsed.into_iter().map(|(l, _)| l).collect()
            }
            _ => {
                return Err(usage(
                    "a Reclassification carries either `moves` ([{\"from\", \"to\", \"amount\"}], at least one) or explicit `legs`",
                    FIX,
                ));
            }
        }
    } else if let Some((field, kind)) = match class {
        EntryClass::REVISION => Some(("revises", fa_model::SupersessionKind::Revises)),
        EntryClass::RESTATEMENT => Some(("restates", fa_model::SupersessionKind::Restates)),
        _ => None,
    } {
        // A Revision names the posting it revises, and a Restatement the
        // posting it restates, with delta legs (plan §8.2 Revises/Restates,
        // §8.3; beads fa-75j4, fa-651f). Each is planned in its case's
        // scenario and reaches trunk only in the case's own Post. The
        // date, period and evidence default to the target's.
        let name = class.name().unwrap_or("?");
        let fix = format!(
            "an intent with class \"{name}\", \"{field}\": \"<vid>\", \"reason\": \"<name>\" and the delta \"legs\", run in the case's scenario: fa scenario run <name> --intent <file>"
        );
        if doc.get("reverses").is_some()
            || doc.get("resolves").is_some()
            || doc.get("moves").is_some()
        {
            return Err(usage(
                format!(
                    "a {name} names its target with `{field}` and carries explicit delta `legs`"
                ),
                fix,
            ));
        }
        let target_s = doc.get(field).and_then(Json::as_str).ok_or_else(|| {
            usage(
                format!("a {name} names the posting it corrects: `{field}` (vid)"),
                fix.clone(),
            )
        })?;
        let reason = reversal_reason(doc.get("reason"))?;
        if reason.name == "Other" && description.trim().is_empty() {
            return Err(Refusal::new(
                fa_journal::refusal::code::SUPERSESSION_REASON,
                exit::REFUSAL,
                format!(
                    "the {} reason Other requires a description",
                    name.to_lowercase()
                ),
                "plan §8.2 (Other(text)); registries/reason_codes.toml",
                "state the reason in the intent's description",
            )
            .into());
        }
        let vid = parse_vid(target_s, field)?;
        let Some(target) = batch_plan::target_entry(book, &capability, earlier, vid)? else {
            return Err(usage(
                format!("{field}: no entry {target_s} in this book"),
                "fa entry show <vid> to check the identity",
            ));
        };
        supersession.push(fa_model::Supersession {
            target: target.entry_ref(vid),
            kind,
            reason_code: reason.code,
        });
        target_date = Some(target.proposal.effective_date);
        target_period = target.proposal.effective_period.clone();
        target_evidence.clone_from(&target.proposal.evidence);
        let parsed = parse_legs(
            doc,
            &ctx,
            book,
            &capability,
            earlier,
            carrying_draft,
            supplied_date.or(target_date),
        )?;
        if let Some(i) = parsed.iter().position(|(_, o)| o.is_some()) {
            return Err(usage(
                format!("legs[{i}]: `source_ordinal` belongs to a Resolution(Posts) only"),
                "remove it",
            ));
        }
        parsed.into_iter().map(|(l, _)| l).collect()
    } else if let Some(target_s) = doc.get("reverses").and_then(Json::as_str) {
        if doc.get("fx").is_some() {
            return Err(usage(
                "a Reversal derives its exact valuation from the target; do not supply fx",
                "remove fx; use a paired Replacement to post corrected legs with new Rate evidence",
            ));
        }
        // Earlier raw-post clients recorded zero when no reason was supplied.
        // Let the kernel compare that complete historical request with the
        // recorded outcome. It refuses every fresh zero-reason correction
        // before publication; this path never invents a registered reason or
        // guesses that two requests are equivalent. Typed reverse remains strict.
        let legacy_reason = !typed_reversal
            && class == EntryClass::REVERSAL
            && match doc.get("reason") {
                None | Some(Json::Int(0)) => true,
                Some(Json::Str(reason)) => reason == "0",
                _ => false,
            };
        let reason = if legacy_reason {
            None
        } else {
            Some(reversal_reason(doc.get("reason"))?)
        };
        if reason.as_ref().is_some_and(|r| r.name == "Other") && description.trim().is_empty() {
            return Err(Refusal::new(
                fa_journal::refusal::code::SUPERSESSION_REASON,
                exit::REFUSAL,
                "the reversal reason Other requires a description",
                "plan §8.2 (Other(text)); registries/reason_codes.toml",
                "state the reason in the intent's description or use `fa reverse <vid> --reason Other --description <explanation>`",
            ).into());
        }
        let vid = parse_vid(target_s, "reverses")?;
        let target = if let Some(name) = draft.filter(|_| capability.branch().is_some()) {
            // A retained member is already private to this admitted owner.
            // Published sources require their entire mirrored footprint and
            // generated reversal effects to be admitted before payload access.
            // The purpose-specific preflight returns no source payload and
            // grants no reusable Read authority to this Post-only capability.
            if let Some(target) = earlier.get(&vid) {
                Some(target.clone())
            } else {
                book.read_draft_reversal_source(
                    &capability,
                    name,
                    vid,
                    supplied_date,
                    period_code,
                )??
            }
        } else {
            batch_plan::target_entry(book, &capability, earlier, vid)?
        };
        let Some(target) = target else {
            return Err(usage(
                format!("reverses: no admitted entry {target_s} in this book"),
                "use an existing target whose complete footprint is admitted by this capability",
            ));
        };
        supersession.push(fa_model::Supersession {
            target: target.entry_ref(vid),
            kind: fa_model::SupersessionKind::Reverses,
            reason_code: reason.as_ref().map_or(0, |r| r.code),
        });
        target_date = Some(target.proposal.effective_date);
        target_period = target.proposal.effective_period.clone();
        reversal_base_totals = target.proposal.base_totals.clone();
        for (tag, bytes) in &target.proposal.extensions {
            if let Some((_, minor)) = KEPT_BY_REVERSAL.iter().find(|(kept, _)| kept == tag) {
                kept_by_reversal.push(((*tag, bytes.clone()), *minor));
            }
        }
        put_back = document_claim::put_back(book, &capability, earlier, &target, vid)?;
        if let Some(totals) = &mut reversal_base_totals {
            std::mem::swap(&mut totals.debits, &mut totals.credits);
            reversal_rate_evidence = target
                .proposal
                .evidence
                .iter()
                .filter(|evidence| evidence.role == fa_journal::fx::RATE_EVIDENCE_ROLE)
                .copied()
                .collect();
        }
        reversal_detail = reason.map(|reason| (format!("{:032x}", vid.0), reason));
        if doc.get("legs").is_some() {
            return Err(usage(
                "a Reversal's legs are derived from the target; do not supply `legs`",
                "remove `legs`; a Reversal derives its exact opposite legs from the target. To post corrected legs, add them as the paired Replacement: --replace-with <file>",
            ));
        }
        target
            .proposal
            .legs
            .iter()
            .map(|l| {
                // Every field survives except the applications: the undo of
                // a reversed entry's applications is derived by the kernel,
                // never re-entered (plan §5.7).
                let mut swapped = l.clone();
                swapped.side = if l.side == Side::Debit {
                    Side::Credit
                } else {
                    Side::Debit
                };
                swapped.settles = Vec::new();
                swapped
            })
            .collect()
    } else if class == EntryClass::RESOLUTION {
        let target_s = doc.get("resolves").and_then(Json::as_str).ok_or_else(|| {
            usage(
                "a Resolution names the hold it resolves: `resolves` (vid)",
                "resolves: the `vid` from the reserve event; disposition: \"posts\" with legs, or \"voids\"",
            )
        })?;
        let vid = parse_vid(target_s, "resolves")?;
        let Some(hold) = batch_plan::target_entry(book, &capability, earlier, vid)? else {
            return Err(usage(
                format!("resolves: no entry {target_s} in this book"),
                "fa entry show <vid> to check the identity",
            ));
        };
        let resolution_of = Some(hold.entry_ref(vid));
        let disposition = optional_str(doc, "disposition", "intent")?.unwrap_or(
            if doc.get("legs").is_some()
                || doc.get("amount").is_some()
                || doc.get("proportion").is_some()
            {
                "posts"
            } else {
                "voids"
            },
        );
        match disposition {
            "voids" | "void" | "release" => {
                if doc.get("legs").is_some()
                    || doc.get("amount").is_some()
                    || doc.get("proportion").is_some()
                {
                    return Err(usage(
                        "a Voids resolution carries no legs, amount or proportion",
                        "remove the posting inputs, or set disposition to \"posts\"",
                    ));
                }
                // A void releases the hold for good (verbs.toml [[dangerous]]).
                gate(out, args, "resolve", None, &crate::verbs::Condition::Voids)?;
                control = Some(ControlPayload::ReservationRelease);
                pending = Some(Pending {
                    timeout_ns: None,
                    resolution_of,
                    disposition: Some(Disposition::Voids),
                });
                Vec::new()
            }
            "posts" | "post" => {
                let forms = ["legs", "amount", "proportion"]
                    .iter()
                    .filter(|field| doc.get(field).is_some())
                    .count();
                if forms != 1 {
                    return Err(usage(
                        "a Posts resolution requires exactly one of legs, amount or proportion",
                        "supply explicit legs, a two-leg amount, or proportion: {law: \"BalancedLargestRemainder\", rate: \"0.37\"}",
                    ));
                }
                let mut pairs: Vec<(u16, LegPayload)> = Vec::new();
                if let Some(proportion) = doc.get("proportion") {
                    let Json::Obj(fields) = proportion else {
                        return Err(usage(
                            "proportion must be an object with law and an exact rate string",
                            "proportion: {law: \"BalancedLargestRemainder\", rate: \"0.37\"}",
                        ));
                    };
                    if fields.iter().any(|(key, _)| key != "law" && key != "rate") {
                        return Err(usage(
                            "proportion accepts only law and rate",
                            "proportion: {law: \"BalancedLargestRemainder\", rate: \"0.37\"}",
                        ));
                    }
                    let law = req_str(proportion, "law", "proportion")?;
                    let rate = req_str(proportion, "rate", "proportion")?;
                    let prepared =
                        book.prepare_proportional_post(&capability, &hold.proposal, law, rate)??;
                    proportional_extension = Some(prepared.extension_bytes);
                    pairs.extend(prepared.source_ordinals.into_iter().zip(prepared.legs));
                } else if let Some(text) = doc.get("amount") {
                    // Appendix B PostReserve `amount`: sugar for a two-leg,
                    // single-unit hold, each leg posting `amount` on its
                    // own account, side and dimensions; the kernel bounds it
                    // by what each leg reserved.
                    if doc.get("legs").is_some() {
                        return Err(usage(
                            "a Posts resolution names `legs` or `amount`, not both",
                            "remove `amount`, or remove `legs` to post the same amount on both legs of a two-leg hold",
                        ));
                    }
                    let text = text
                        .as_str()
                        .ok_or_else(|| usage("amount must be a string", "amount: \"60.00 USD\""))?;
                    let [first, second] = hold.proposal.legs.as_slice() else {
                        return Err(usage(
                            format!(
                                "`amount` posts a two-leg hold; this hold has {} legs",
                                hold.proposal.legs.len()
                            ),
                            "name each posted leg in `legs` (with source_ordinal where an account repeats)",
                        ));
                    };
                    if first.base_amount.is_some() || second.base_amount.is_some() {
                        return Err(usage(
                            "`amount` cannot post part of a hold in foreign money: the part takes its value from the rate of the day it is posted",
                            fa_journal::proportional::VALUED_HOLD_FIX,
                        ));
                    }
                    if first.amount.unit != second.amount.unit {
                        return Err(usage(
                            "`amount` posts a single-unit hold",
                            "name each posted leg in `legs`",
                        ));
                    }
                    let amount =
                        parse_amount_for_date(&ctx, book, text, Some(hold.proposal.effective_date))
                            .map_err(|e| usage(format!("amount: {e}"), "amount: \"60.00 USD\""))?;
                    if amount.unit != first.amount.unit {
                        return Err(usage(
                            "amount is not in the hold's unit",
                            "write the amount in the unit the hold reserved",
                        ));
                    }
                    for (ordinal, held) in [(0u16, first), (1, second)] {
                        let mut leg = held.clone();
                        leg.amount = amount;
                        leg.settles = Vec::new();
                        pairs.push((ordinal, leg));
                    }
                }
                let listed = if pairs.is_empty() {
                    parse_legs(
                        doc,
                        &ctx,
                        book,
                        &capability,
                        earlier,
                        carrying_draft,
                        Some(hold.proposal.effective_date),
                    )?
                } else {
                    Vec::new()
                };
                for (i, (leg, explicit)) in listed.into_iter().enumerate() {
                    let ordinal = match explicit {
                        Some(o) => o,
                        None => {
                            let candidates: Vec<usize> = hold
                                .proposal
                                .legs
                                .iter()
                                .enumerate()
                                .filter(|(_, t)| {
                                    t.account_ref == leg.account_ref && t.side == leg.side
                                })
                                .map(|(o, _)| o)
                                .collect();
                            match candidates.as_slice() {
                                [one] => u16::try_from(*one).map_err(|_| {
                                    usage("the hold has more than u16 legs", "fa entry show <vid>")
                                })?,
                                [] => {
                                    return Err(usage(
                                        format!(
                                            "legs[{i}]: the hold has no {} leg on that account",
                                            if leg.side == Side::Debit {
                                                "debit"
                                            } else {
                                                "credit"
                                            }
                                        ),
                                        "post only accounts and sides the hold reserved (fa entry show <hold vid>); anything else is a Voids plus a new Original",
                                    ));
                                }
                                many => {
                                    return Err(usage(
                                        format!(
                                            "legs[{i}]: the hold has several matching legs (ordinals {many:?})"
                                        ),
                                        "add \"source_ordinal\" to the leg",
                                    ));
                                }
                            }
                        }
                    };
                    if pairs.iter().any(|(o, _)| *o == ordinal) {
                        return Err(usage(
                            format!("legs[{i}]: source_ordinal {ordinal} is used twice"),
                            "one posted leg per hold leg",
                        ));
                    }
                    pairs.push((ordinal, leg));
                }
                pairs.sort_by_key(|(o, _)| *o);
                pending = Some(Pending {
                    timeout_ns: None,
                    resolution_of,
                    disposition: Some(Disposition::Posts {
                        source_ordinals: pairs.iter().map(|(o, _)| *o).collect(),
                    }),
                });
                pairs.into_iter().map(|(_, l)| l).collect()
            }
            other => {
                return Err(usage(
                    format!("disposition `{other}`"),
                    "disposition: posts|voids",
                ));
            }
        }
    } else if doc.get("external_subledger").is_some() {
        if doc.get("legs").is_some() {
            return Err(usage(
                "external_subledger derives all summary legs from its reviewed detail document",
                "omit legs and supply external_subledger: D:<reviewed detail document oid>",
            ));
        }
        // The feed law admits no other record beside the feed's own.
        if doc.get("document").is_some_and(|d| *d != Json::Null)
            || duplicate_reason(args, doc)?.is_some()
        {
            return Err(usage(
                "an entry of external_subledger is known by the reviewed document it posts, which is posted once; it takes no `document` and no reason for a duplicate",
                "omit `document`, `allow_duplicate` and --allow-duplicate; an entry that looks like another one is posted with a warning",
            ));
        }
        Vec::new()
    } else {
        if class == EntryClass::PENDING {
            pending = Some(Pending {
                timeout_ns,
                resolution_of: None,
                disposition: None,
            });
        }
        let parsed = parse_legs(
            doc,
            &ctx,
            book,
            &capability,
            earlier,
            carrying_draft,
            supplied_date,
        )?;
        if let Some(i) = parsed.iter().position(|(_, o)| o.is_some()) {
            return Err(usage(
                format!("legs[{i}]: `source_ordinal` belongs to a Resolution(Posts) only"),
                "remove it, or set resolves/disposition to post a sub-vector of a hold",
            ));
        }
        parsed.into_iter().map(|(l, _)| l).collect()
    };
    let unit_totals = EntryPayload::fold_unit_totals(&legs)
        .map_err(fa_journal::KernelError::Model)
        .map_err(BookError::Kernel)?;
    let effective_date = supplied_date.or(target_date).ok_or_else(|| {
        usage(
            "a reversal, reclassification or revision needs its target's effective date",
            "fa entry show <vid> --json",
        )
    })?;
    let effective_period = period_code
        .map(|c| PeriodRef {
            calendar: ctx.calendar.id.clone(),
            code: c.to_string(),
        })
        .or_else(|| {
            if supplied_date.is_none() {
                target_period
            } else {
                None
            }
        });
    if args.flag_all("--event").len() > 1 {
        return Err(usage(
            "--event may be supplied at most once",
            "--event <code|vid>",
        ));
    }
    let doc_event = match doc.get("event") {
        None | Some(Json::Null) => None,
        Some(Json::Str(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(usage(
                "intent: `event` must be a string (event code or 32-hex vid)",
                "\"event\": \"EV-1001\"",
            ));
        }
    };
    let flag_event = args.flag("--event");
    if let (Some(a), Some(b)) = (doc_event, flag_event)
        && a != b
    {
        return Err(usage(
            "intent `event` and `--event` disagree",
            "supply the event once via `--event <code|vid>` or `\"event\": \"<code|vid>\"`",
        ));
    }
    let event_arg = flag_event.or(doc_event);
    let mut proposal = EntryPayload {
        schema_minor: if proportional_extension.is_some() {
            fa_model::entry::PROPORTIONAL_POST_SCHEMA_MINOR
        } else {
            0
        },
        book_id: ctx.book_id,
        branch_id: Id128::TRUNK,
        class,
        effective_date,
        document_date,
        description: book.seal_text(description)?,
        effective_period,
        legs,
        control,
        unit_totals,
        base_totals: reversal_base_totals,
        idempotency_key: key.as_bytes().to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid(fa_model::domain_digest(
                b"fa:intent:v1",
                &[&ctx.book_id.0, &who.0.to_le_bytes(), key.as_bytes()],
            )),
            intent_kind: 1,
        },
        principal_ref: who,
        session_ref: None,
        evidence: document::parse_evidence(doc, args, book)?,
        supersession,
        pending,
        external_ids: Vec::new(),
        extensions: proportional_extension
            .map(|bytes| vec![(fa_model::entry::PROPORTIONAL_POST_EXTENSION, bytes)])
            .unwrap_or_default(),
        tags: Vec::new(),
    };
    for (extension, minor) in kept_by_reversal {
        proposal.schema_minor = proposal.schema_minor.max(minor);
        proposal.extensions.push(extension);
    }
    // An item revaluation's law is carried at schema minor 4 or later, on its
    // exact Reversal as on the revaluation, which keeps no extension of it
    // (fa-pen1).
    if proposal.base_totals.as_ref().is_some_and(|totals| {
        fa_journal::fx::FxLawId::from_oid(&totals.fx_law_oid)
            == Some(fa_journal::fx::FxLawId::PeriodEndItemRevaluation)
    }) {
        proposal.schema_minor = proposal
            .schema_minor
            .max(fa_model::entry::FX_ITEM_CARRYING_SCHEMA_MINOR);
    }
    proposal.extensions.sort_by_key(|(tag, _)| *tag);
    if let Some(claim) = put_back {
        proposal
            .set_document_claim(&claim)
            .map_err(|error| Fail::Internal(error.to_string()))?;
    }
    for evidence in reversal_rate_evidence {
        if !proposal.evidence.contains(&evidence) {
            proposal.evidence.push(evidence);
        }
    }
    // A Reclassification rests on its target's documents unless the intent
    // names its own (fa-xvba).
    if proposal.evidence.is_empty() {
        proposal.evidence = target_evidence;
    }
    proposal.evidence.sort_unstable();
    if let Some(ev_arg) = event_arg {
        let embedded_reader;
        let reader = if out.is_bound() {
            &capability
        } else {
            embedded_reader = Capability::embedded(capability.holder(), &["read"])
                .map_err(|e| Fail::Internal(format!("the embedded read capability: {e}")))?;
            &embedded_reader
        };
        let rea = book.rea_snapshot(reader, None)??;
        let stripped = ev_arg.strip_prefix("EV:").unwrap_or(ev_arg);
        let matched = if stripped.len() == 32
            && stripped.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(raw) = u128::from_str_radix(stripped, 16)
        {
            rea.events
                .get(&VId(raw))
                .or_else(|| rea.events.values().find(|e| e.spec.code == ev_arg))
        } else {
            let derived = fa_model::event_vid(ctx.book_id, stripped);
            rea.events
                .get(&derived)
                .or_else(|| rea.events.values().find(|e| e.spec.code == stripped))
        };
        match matched {
            Some(ev_row) => {
                proposal.with_event_ref(ev_row.vid, ev_row.event_digest);
                for ev_ref in &ev_row.spec.evidence {
                    if !proposal.evidence.contains(ev_ref) {
                        proposal.evidence.push(*ev_ref);
                    }
                }
                proposal.evidence.sort_unstable();
            }
            None => {
                let missing_vid = if stripped.len() == 32
                    && stripped.bytes().all(|b| b.is_ascii_hexdigit())
                    && let Ok(raw) = u128::from_str_radix(stripped, 16)
                {
                    VId(raw)
                } else {
                    fa_model::event_vid(ctx.book_id, stripped)
                };
                proposal.with_event_ref(missing_vid, [0u8; 32]);
            }
        }
    }
    attach_intercompany_pairs(doc, &mut proposal)?;
    document_claim::attach(
        book,
        &capability,
        earlier,
        doc,
        duplicate_reason(args, doc)?,
        &mut proposal,
    )?;
    let proposal =
        crate::external_subledger::value_intent(book, &capability, doc, proposal, draft)?;
    let proposal = crate::fx::value_intent(book, &capability, doc, proposal, draft)?;
    let proposal = match reverse_on {
        Some(day) => fa_journal::with_auto_reverse(proposal, day),
        None => proposal,
    };
    let proposal = match prior_period_error {
        Some(code) => fa_journal::with_prior_period_error(
            proposal,
            &PeriodRef {
                calendar: ctx.calendar.id.clone(),
                code,
            },
        )
        .map_err(BookError::Kernel)?,
        None => proposal,
    };
    let mut proposal = proposal;
    if let Some(code) = relates_to {
        proposal
            .with_prior_period_adjustment(&PeriodRef {
                calendar: ctx.calendar.id.clone(),
                code,
            })
            .map_err(|error| Fail::Internal(error.to_string()))?;
    }
    let proposal = apply_valuation_adjustments(doc, &ctx, book, proposal)?;
    let proposal = crate::obligation::declare_terms(book, doc, proposal)?;
    let proposal = crate::application::declare_terms(doc, proposal)?;
    Ok(BuiltPost {
        request: PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability,
        },
        class_name: class_name.to_string(),
        typed_reversal,
        reversal_detail,
    })
}

/// The intent's `valuation_adjustments`, if any, as the proposal's extension
/// 34 (plan §11.6, fa-8j3g): explicit dated valuation inputs, each naming its
/// basis law and its applicability. The kernel validates the terms before the
/// entry posts; `solvency.balance_sheet_test` applies and cites them.
fn apply_valuation_adjustments(
    doc: &Json,
    ctx: &fa_journal::BookContext,
    book: &Book,
    mut proposal: EntryPayload,
) -> Result<EntryPayload, Fail> {
    use fa_model::valuation::{
        InlineValuationTerms, ValuationApplicabilityLaw, ValuationBasisLaw, ValuationSubject,
    };
    const EXAMPLE: &str = "\"valuation_adjustments\": [{\"valuation_id\": \"VAL-1\", \"account\": \"1510\", \"basis_law\": \"signed_delta\", \"effective_date\": \"2026-04-30\", \"amount\": \"22.00 USD\"}]";

    if let Some(raw_val) = doc.get("valuation_adjustments") {
        let items = raw_val
            .as_arr()
            .ok_or_else(|| usage("intent: `valuation_adjustments` must be an array", EXAMPLE))?;
        let mut terms = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let where_s = format!("valuation_adjustments[{i}]");
            strict_object(
                item,
                &[
                    "valuation_id",
                    "account",
                    "instrument",
                    "carrying_account",
                    "entity",
                    "basis_law",
                    "effective_date",
                    "effective_from",
                    "effective_through",
                    "amount",
                    "supersedes",
                ],
                &where_s,
                EXAMPLE,
            )?;
            let text = |field: &str| optional_str(item, field, &where_s);
            let valuation_id = req_str(item, "valuation_id", &where_s)?.to_string();
            let subject = match (
                text("account")?,
                text("instrument")?,
                text("carrying_account")?,
            ) {
                (Some(code), None, None) => {
                    ValuationSubject::Account(account_vid(ctx.book_id, code))
                }
                (None, Some(inst_s), Some(carrying_code)) => {
                    let instrument =
                        if inst_s.len() == 32 && inst_s.bytes().all(|b| b.is_ascii_hexdigit()) {
                            parse_vid(inst_s, "instrument")?
                        } else {
                            fa_model::instrument_vid(ctx.book_id, inst_s)
                        };
                    ValuationSubject::Instrument {
                        instrument,
                        carrying_account: account_vid(ctx.book_id, carrying_code),
                    }
                }
                _ => {
                    return Err(usage(
                        format!(
                            "{where_s}: name either `account`, or `instrument` with its `carrying_account`"
                        ),
                        EXAMPLE,
                    ));
                }
            };
            let entity = match text("entity")? {
                Some(e_code) => Some(
                    if e_code.len() == 32 && e_code.bytes().all(|b| b.is_ascii_hexdigit()) {
                        parse_vid(e_code, "entity")?
                    } else {
                        fa_model::legal_entity_vid(ctx.book_id, e_code)
                    },
                ),
                None => None,
            };
            // A valuation names its law; none is assumed.
            let basis_s = req_str(item, "basis_law", &where_s)?;
            let basis_law = match basis_s {
                "signed_delta" | "SignedDelta" => ValuationBasisLaw::SignedDelta,
                "absolute_signed_basis" | "AbsoluteSignedBasis" => {
                    ValuationBasisLaw::AbsoluteSignedBasis
                }
                other => {
                    return Err(usage(
                        format!("{where_s}: unknown basis_law `{other}`"),
                        "\"basis_law\": \"signed_delta\" | \"absolute_signed_basis\"",
                    ));
                }
            };
            let day = |field: &str, text: &str| {
                DateDay::parse(text).map_err(|e| {
                    usage(
                        format!("{where_s}.{field} `{text}`: {e:?}"),
                        format!("{field}: \"YYYY-MM-DD\""),
                    )
                })
            };
            let applicability = match (
                text("effective_date")?,
                text("effective_from")?,
                text("effective_through")?,
            ) {
                (Some(on), None, None) => ValuationApplicabilityLaw::ExactAsOf {
                    effective_date: day("effective_date", on)?,
                },
                (None, Some(from), Some(through)) => ValuationApplicabilityLaw::EffectiveWindow {
                    effective_from: day("effective_from", from)?,
                    effective_through: day("effective_through", through)?,
                },
                _ => {
                    return Err(usage(
                        format!(
                            "{where_s}: name either `effective_date`, or `effective_from` with `effective_through`"
                        ),
                        EXAMPLE,
                    ));
                }
            };
            let amt_s = req_str(item, "amount", &where_s)?;
            let adj_date = match applicability {
                ValuationApplicabilityLaw::EffectiveWindow { effective_from, .. } => effective_from,
                ValuationApplicabilityLaw::ExactAsOf { effective_date } => effective_date,
            };
            let amt = parse_amount_for_date(ctx, book, amt_s, Some(adj_date)).map_err(|e| {
                usage(
                    format!("{where_s}.amount `{amt_s}`: {e:?}"),
                    "amount: \"22.00 USD\" (or \"-10.00 USD\")",
                )
            })?;
            let supersedes = text("supersedes")?.map(str::to_string);
            terms.push(InlineValuationTerms {
                valuation_id,
                subject,
                entity,
                unit: amt.unit,
                basis_law,
                applicability,
                signed_amount: amt.mantissa,
                supersedes,
            });
        }
        // Canonical order is by valuation_id; the kernel refuses a repeat.
        terms.sort_by(|a, b| a.valuation_id.cmp(&b.valuation_id));
        let ext = InlineValuationTerms::to_extension(&terms).map_err(|e| {
            usage(
                format!("valuation_adjustments: {e}"),
                "check valuation_adjustments fields",
            )
        })?;
        fa_model::valuation::validate_terms(&ext.1).map_err(|(field, why)| {
            usage(format!("valuation_adjustments: {field} {why}"), EXAMPLE)
        })?;
        proposal.schema_minor = proposal.schema_minor.max(fa_model::entry::EXTENSIONS_MINOR);
        proposal.extensions.retain(|(t, _)| *t != ext.0);
        proposal.extensions.push(ext);
        proposal.extensions.sort_by_key(|(t, _)| *t);
    }

    Ok(proposal)
}

const MAX_ALLOW_DUPLICATE_REASON_BYTES: usize = 512;

/// Why an entry that looks like another one is separate (plan §10.4; beads
/// fa-d5un and fa-r8zg.38): `--allow-duplicate <reason>`, or the field
/// `allow_duplicate` of the entry's own intent. A batch has only the field,
/// because a reason speaks for one entry.
pub(crate) fn duplicate_reason(args: &Args, doc: &Json) -> Result<Option<String>, Fail> {
    const FIX: &str = "say why this entry is separate: --allow-duplicate \"<reason>\", or \"allow_duplicate\": \"<reason>\" in its intent";
    let stated = match doc.get("allow_duplicate") {
        None | Some(Json::Null) => None,
        Some(Json::Str(reason)) => Some(reason.as_str()),
        Some(_) => return Err(usage("intent: allow_duplicate must be a string", FIX)),
    };
    let given: Vec<&str> = args
        .flag_all("--allow-duplicate")
        .into_iter()
        .chain(stated)
        .collect();
    let raw = match given.as_slice() {
        [] => return Ok(None),
        [raw] => *raw,
        _ => return Err(usage("state the --allow-duplicate reason once", FIX)),
    };
    if args.flag("--scenario").is_some() {
        return Err(usage(
            "--allow-duplicate answers a warning about recorded entries; a scenario run checks none",
            "omit --allow-duplicate, and allow_duplicate in the intent, for scenario runs",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(usage(
            "--allow-duplicate requires a non-empty reason explaining why this posting is distinct",
            FIX,
        ));
    }
    if trimmed.len() > MAX_ALLOW_DUPLICATE_REASON_BYTES {
        return Err(usage(
            format!("--allow-duplicate reason exceeds {MAX_ALLOW_DUPLICATE_REASON_BYTES} bytes"),
            "provide a concise reason under 512 bytes",
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(usage(
            "--allow-duplicate reason must not contain control characters",
            "pass a single-line plain-text reason",
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Whether whoever posts needs a reason for every similar entry.
fn posts_as_agent(out: &Out, capability: &Capability) -> bool {
    out.is_bound_agent()
        || capability.profile() == fa_policy::Profile::Agent
        || capability.operator_kind() == fa_policy::OperatorKind::Agent
}

/// Whether an Agent makes plans that it may commit itself, such as an MCP
/// Preparer. Such a plan is asked for the reason, because it is fixed once it
/// is made. A plan under the Agent profile commits for no one: it warns, and
/// the draft that keeps the entry asks.
fn agent_commits_its_plans(out: &Out, capability: &Capability) -> bool {
    posts_as_agent(out, capability)
        && !out.is_bound_agent()
        && capability.profile() != fa_policy::Profile::Agent
}

/// Whether an entry that looks like another one is posted only with a reason:
/// by an Agent always, by a person where a document number cannot tell the
/// two apart. Never one that has no room for a reason, because its poster
/// could not go on; those are only pointed out.
fn needs_an_answer(out: &Out, capability: &Capability, similar: &fa::SimilarMember) -> bool {
    similar.can_give_a_reason && (similar.needs_reason || posts_as_agent(out, capability))
}

/// The caller may post but not read the book, so nothing was compared.
const NOT_COMPARED: &str = "PossibleDuplicate not checked: the capability does not read the whole book now, so other entries are not read";

fn warn_of_similar_entry(out: &Out, similar: &fa::SimilarMember) {
    out.warn(format!(
        "{}; if this records the same event, do not post it again (fa entry show <vid>)",
        similar.message
    ));
}

/// Say that a similar entry already stands (plan §10.4; beads fa-d5un and
/// fa-r8zg.38). An Agent needs a `reason` ([`duplicate_reason`]) to go on. A
/// person is told and goes on, unless a document number cannot tell the two
/// entries apart because one of them has none: then the reason is needed too.
/// Whoever gives the reason is still told, because it may have been given for
/// another entry. `staged` is what the draft the entry goes to holds. A
/// `rehearsal` asks only an Agent that may commit the plan it makes.
pub(crate) fn check_similar_entries(
    out: &Out,
    book: &Book,
    reason: Option<&str>,
    proposal: &EntryPayload,
    capability: &Capability,
    staged: &[(VId, &EntryPayload)],
    rehearsal: bool,
) -> Result<(), Fail> {
    if let Some(reason) = reason.filter(|_| !rehearsal) {
        out.warn(format!(
            "PossibleDuplicate opt-in recorded (--allow-duplicate): {reason}"
        ));
    }
    let unasked = rehearsal && !agent_commits_its_plans(out, capability);
    let answered = reason.is_some() || unasked;
    match similar_entry(out, book, answered, proposal, capability, staged)? {
        Some((_, refusal)) => Err(Fail::Refusal(refusal)),
        None => Ok(()),
    }
}

/// `FA-REF-213` for a single entry.
fn asks_for_a_reason(similar: &fa::SimilarMember) -> Refusal {
    let mut refusal = fa::possible_duplicate_refusal(similar);
    if similar.needs_reason {
        refusal.message.push_str(NO_NUMBER);
    }
    refusal
}

/// The entries that an Agent plans, may commit itself, and has to explain
/// first: they look like another one, have room for the reason, and give
/// none. Empty for everyone else, whom the plan itself warns.
fn unexplained_plans(
    out: &Out,
    book: &Book,
    planned: &[&EntryPayload],
    capability: &Capability,
) -> Result<Vec<fa::SimilarMember>, Fail> {
    let mut unexplained = Vec::new();
    if !agent_commits_its_plans(out, capability) {
        return Ok(unexplained);
    }
    for found in book
        .similar_members(planned, capability, &[])?
        .unwrap_or_default()
    {
        if let Some(entry) = planned.get(found.member)
            && found.can_give_a_reason
            && !states_a_reason(entry)?
        {
            unexplained.push(found);
        }
    }
    Ok(unexplained)
}

/// The refusal that takes the place of a fresh plan, when the plan was
/// overtaken by an entry that the planned one looks like. Its caller could
/// commit the fresh plan unread. Only recorded entries count here: what a
/// batch repeats itself was known when it was planned. Whatever made the plan
/// can make it again: it asks for the reason, or warns where there is no room
/// for one.
pub(super) fn similar_to_replanned(
    out: &Out,
    book: &Book,
    planned: &[&EntryPayload],
    capability: &Capability,
) -> Result<Option<Refusal>, Fail> {
    for similar in unexplained_plans(out, book, planned, capability)? {
        let Some(entry) = similar.nearest else {
            continue;
        };
        let mut refusal = asks_for_a_reason(&similar);
        if planned.len() > 1 {
            refusal
                .message
                .push_str(&format!(" (member {} of the batch)", similar.member));
        }
        refusal.fix = format!(
            "inspect the cited entry with `fa entry show {:032x}`; if this records the same event, do not commit the plan; if it is a distinct event, repeat the command that made the plan, which asks for the reason where it takes one: `--allow-duplicate <reason>`, or in a batch the member's own field `allow_duplicate`",
            entry.0
        );
        return Ok(Some(refusal));
    }
    Ok(None)
}

/// The entry `proposal` looks like and the refusal it meets, when its poster
/// needs a reason and it is not `answered`. Otherwise a warning at most.
fn similar_entry(
    out: &Out,
    book: &Book,
    answered: bool,
    proposal: &EntryPayload,
    capability: &Capability,
    staged: &[(VId, &EntryPayload)],
) -> Result<Option<(fa::SimilarMember, Refusal)>, Fail> {
    let Some(similar) = book.similar_members(&[proposal], capability, staged)? else {
        out.warn(NOT_COMPARED);
        return Ok(None);
    };
    let Some(similar) = similar.into_iter().next() else {
        return Ok(None);
    };
    if answered || !needs_an_answer(out, capability, &similar) {
        warn_of_similar_entry(out, &similar);
        return Ok(None);
    }
    let refusal = asks_for_a_reason(&similar);
    Ok(Some((similar, refusal)))
}

/// [`check_similar_entries`] for a restored review. Its reason was sealed with
/// it, so a missing one needs a new review.
pub(crate) fn check_similar_to_review(
    out: &Out,
    book: &Book,
    proposal: &EntryPayload,
    capability: &Capability,
    rehearsal: bool,
) -> Result<(), Fail> {
    let found = if rehearsal {
        // The plan it makes warns by itself.
        unexplained_plans(out, book, &[proposal], capability)?
            .into_iter()
            .next()
            .map(|similar| {
                let refusal = asks_for_a_reason(&similar);
                (similar, refusal)
            })
    } else {
        let answered = states_a_reason(proposal)?;
        similar_entry(out, book, answered, proposal, capability, &[])?
    };
    let Some((similar, mut refusal)) = found else {
        return Ok(());
    };
    if let Some(entry) = similar.nearest {
        refusal.fix = format!(
            "inspect the cited entry with `fa entry show {:032x}`; if this records the same event, do not post the review; if it is a distinct event, seal a new review of its intent with `--allow-duplicate <reason>` and have that one approved",
            entry.0
        );
    }
    Err(Fail::Refusal(refusal))
}

/// Why a person needs a reason too.
const NO_NUMBER: &str =
    "; one of the entries has no document number, so nothing else tells them apart";

/// How many similar members of a batch are warned about one by one.
const NAMED_SIMILAR_MEMBERS: usize = 20;

/// [`check_similar_entries`] for the members of a batch. Each member answers
/// for itself, with the reason its own entry records; one refusal names every
/// member that needs a reason and gives none. A `rehearsal` asks only an Agent
/// that may commit the plan it makes. A member that was reviewed as a whole
/// (`reviewed`) is only pointed out: what it holds is fixed, and someone has
/// looked at it.
fn check_similar_members(
    out: &Out,
    book: &Book,
    batch: &fa::PostBatch,
    reviewed: &[bool],
    capability: &Capability,
    staged: &[(VId, &EntryPayload)],
    rehearsal: bool,
) -> Result<(), Fail> {
    let members: Vec<&EntryPayload> = batch.members().iter().map(PostIntent::proposal).collect();
    let mut stated = std::collections::BTreeSet::new();
    for (index, member) in members.iter().enumerate() {
        if states_a_reason(member)? {
            stated.insert(index);
        }
    }
    let similar = book.similar_members(&members, capability, staged)?;
    if similar.is_none() {
        out.warn(NOT_COMPARED);
    }
    let similar = similar.unwrap_or_default();
    let asked = !rehearsal || agent_commits_its_plans(out, capability);
    let unanswered: Vec<_> = similar
        .iter()
        .filter(|found| {
            let answered =
                stated.contains(&found.member) || reviewed.get(found.member) == Some(&true);
            asked && !answered && needs_an_answer(out, capability, found)
        })
        .collect();
    if let Some((first, others)) = unanswered.split_first() {
        let mut refusal = fa::similar_members_refusal(first, others);
        if first.needs_reason {
            refusal.message.push_str(NO_NUMBER);
        }
        return Err(Fail::Refusal(refusal));
    }
    if !rehearsal && !stated.is_empty() {
        out.warn(format!(
            "PossibleDuplicate opt-in recorded (allow_duplicate) for member {}",
            fa::member_ranges(stated.iter().copied())
        ));
    }
    warn_of_similar_members(out, &similar);
    Ok(())
}

/// Say what entries look like that are fixed before they get here: those of a
/// saved plan that is committed, and those that a rule derives. `staged` is
/// what the draft they go to holds.
/// Never a refusal: a reason belongs into the entry a plan was made from, and
/// a derived entry has no room for one. An Agent that commits its own plans
/// was asked when it made this one, and any posting since then makes the plan
/// out of date, so it is asked again before it gets a fresh one
/// ([`similar_to_replanned`]).
pub(crate) fn warn_of_similar_planned(
    out: &Out,
    book: &Book,
    planned: &[&EntryPayload],
    capability: &Capability,
    staged: &[(VId, &EntryPayload)],
) -> Result<(), Fail> {
    match book.similar_members(planned, capability, staged)? {
        None => out.warn(NOT_COMPARED),
        Some(similar) if planned.len() == 1 => {
            for entry in &similar {
                warn_of_similar_entry(out, entry);
            }
        }
        Some(similar) => warn_of_similar_members(out, &similar),
    }
    Ok(())
}

fn warn_of_similar_members(out: &Out, similar: &[fa::SimilarMember]) {
    for found in similar.iter().take(NAMED_SIMILAR_MEMBERS) {
        out.warn(format!(
            "member {} may enter again what is already there: {}",
            found.member, found.message
        ));
    }
    if let Some(more) = similar.len().checked_sub(NAMED_SIMILAR_MEMBERS + 1) {
        out.warn(format!(
            "{} more members may enter again what is already there",
            more + 1
        ));
    }
}

/// Whether the entry records why it is separate from the one it looks like.
fn states_a_reason(proposal: &EntryPayload) -> Result<bool, Fail> {
    let claim = proposal
        .document_claim()
        .map_err(|error| Fail::Internal(format!("planned document: {error}")))?;
    Ok(claim.is_some_and(|claim| claim.duplicate_reason.is_some()))
}

/// What a capability without `witness` or `read` can do instead of
/// recording this host's clock before a timed hold.
const NO_CLOCK_FIX: &str = "post the hold through fad serve --bootstrap-system, which keeps the book's clock; or use a capability that also holds witness and read";

/// How to get past FA-REF-144 for a hold posted directly on a book, with or
/// without `--no-tick`: a new corroborated reading becomes the anchor.
const ANCHOR_FIX_DIRECT: &str = "check this host's clock: a reading the kernel does not corroborate against the book's earlier records is kept, but counts for nothing; once the clock is right, run the same command again without --no-tick, which records a new reading";

/// How to get past FA-REF-144 for a hold posted through a daemon with timed
/// work, which records the clock itself.
const ANCHOR_FIX_DAEMON: &str = "wait for the daemon's next corroborated clock observation, then retry the same command; if its ticks stay uncorroborated, the host clock was stepped (an NTP correction or a suspend) away from the daemon's startup baseline: restart fad to take a new one";

/// How to get past FA-REF-144 for a hold committed from a saved plan, which
/// keeps the clock record it was made against.
pub(super) const ANCHOR_FIX_PLAN: &str = "post the intent itself with fa reserve or fa post instead of the saved plan: without a daemon the command records a new reading first, and through a daemon it counts from the daemon's next corroborated observation";

/// The same, for a hold that came through fad: that daemon recorded no
/// current clock reading for it (fa-jve5), so posting through fad is no way
/// out.
const DAEMON_NO_CLOCK_FIX: &str = "this fad has no current corroborated clock record for the hold: it was started without --bootstrap-system, or its timed loop has stopped, or has not corroborated a reading since it started or last failed (fad status shows last_tick_utc_ns, last_tick_monotonic_ok and timed_work_error); restart fad with --bootstrap-system or retry once its loop corroborates a reading; use a capability that also holds witness and read; or pass --no-tick to count the deadline from the book's latest clock record, which may be weeks old";

/// fa-o9b7 (plan §5.4): a timed hold's deadline counts from the book's
/// latest corroborated clock record. A host without a daemon that keeps the
/// clock records it here, just before the hold is posted, so that the
/// deadline counts from now and not from the last `fa sweep now`, which may
/// be weeks old. A daemon with timed work records its clock every `tick_ns`
/// (registries/verbs.toml, `[daemon]`) while its timed loop runs, and the
/// hold counts from its latest record. Under `--no-tick` it counts from the
/// latest record whatever its age, and the result warns which record that
/// is. Nothing is recorded for proposals without a timeout or for an exact
/// retry, which writes nothing.
///
/// Whichever record the hold counts from, [`check_unrecorded_holds`] refuses
/// it before anything more is written in a book whose clock is in a gap
/// (fa-r8zg.56, FA-REF-217), and when the book's latest record is not
/// corroborated, because the kernel would then count from an older one
/// (FA-REF-144). Those checks read the book's clock records, which takes
/// whole-book `read`: without it the hold is posted unchecked, as before
/// fa-o9b7, and the result warns so. Recording the clock takes `witness` and
/// `read`. `rehearse` plans the posting first, writing nothing, so a hold the
/// kernel refuses leaves no clock record either: a book with no record yet
/// is the exception the new record answers, and under `--record-refusal` the
/// refusal is recorded instead, which needs no clock. It can still refuse
/// after the record only where the later reading changes the verdict (a
/// timeout that overflows from the new record, a reading that opens a gap or
/// is not corroborated); the reading stays recorded, as after `fa sweep now`.
#[allow(clippy::too_many_arguments)]
fn record_clock_for_holds(
    book: &mut Book,
    out: &Out,
    args: &Args,
    time_recorded: bool,
    through_daemon: bool,
    clock: &Capability,
    proposals: &[&EntryPayload],
    rehearse: impl FnOnce(&mut Book) -> Result<(), Fail>,
) -> Result<Option<fa_journal::Ticked>, Fail> {
    let timed: Vec<&EntryPayload> = proposals
        .iter()
        .copied()
        .filter(|proposal| timeout_of(proposal).is_some())
        .collect();
    if timed.is_empty() || already_posted(book, clock, &timed)? {
        return Ok(None);
    }
    if time_recorded || args.switch("--no-tick") {
        let fix = if time_recorded {
            ANCHOR_FIX_DAEMON
        } else {
            ANCHOR_FIX_DIRECT
        };
        check_unrecorded_holds(book, out, time_recorded, clock, fix)?;
        return Ok(None);
    }
    for op in [fa_policy::Op::Witness, fa_policy::Op::Read] {
        if !clock.holds(op) {
            let mut refusal = fa_journal::policy::refusal(&fa_policy::Denial::MissingOp {
                op,
                what: "recording this host's clock before a timed hold".into(),
            });
            refusal.fix = if through_daemon {
                DAEMON_NO_CLOCK_FIX
            } else {
                NO_CLOCK_FIX
            }
            .into();
            return Err(Fail::Refusal(refusal));
        }
    }
    if let Some(gap) = book.clock_gap(clock)?? {
        return Err(Fail::Refusal(gap.refusal()));
    }
    match rehearse(book) {
        Ok(()) => {}
        // The record about to be made is the missing anchor.
        Err(Fail::Refusal(refusal)) if refusal.code == fa_journal::refusal::code::TICK_MISSING => {}
        // The refusal is recorded instead; it counts from no clock.
        Err(Fail::Refusal(_)) if args.switch("--record-refusal") => return Ok(None),
        Err(fail) => return Err(fail),
    }
    let ticked = book.record_command_tick(clock)??;
    hold_anchor(book, clock, ANCHOR_FIX_DIRECT)?.map_err(Fail::Refusal)?;
    Ok(Some(ticked))
}

/// An exact retry of a timed hold writes nothing, whatever the clock says.
/// A batch's members are posted together, so one found is all of them.
pub(super) fn already_posted(
    book: &mut Book,
    clock: &Capability,
    timed: &[&EntryPayload],
) -> Result<bool, Fail> {
    for proposal in timed {
        // A lookup this reader may not make proves nothing either way.
        if let Ok(Some(_)) = book.lookup_posted_entry_at_head(
            clock.holder(),
            clock,
            proposal.principal_ref,
            &proposal.idempotency_key,
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// fa-o9b7: a timed hold this command records no clock for (through a
/// daemon with timed work, under `--no-tick`, or from a saved plan) counts
/// from the book's latest clock record. Refuse it where that cannot be right
/// (see [`hold_anchor`]); `fix` is how to get past FA-REF-144 on this path.
/// When no daemon keeps the clock, warn which record the deadline counts
/// from: it may be weeks old. A capability that may not read the whole book
/// cannot see the clock records, and its hold is posted unchecked, with a
/// warning that says so.
pub(super) fn check_unrecorded_holds(
    book: &Book,
    out: &Out,
    time_recorded: bool,
    clock: &Capability,
    fix: &'static str,
) -> Result<(), Fail> {
    match hold_anchor(book, clock, fix)? {
        Err(_) => out.warn(
            "the clock record a timed hold in this command counts from was not checked: the check reads the book's clock records, which takes a capability that reads the whole book",
        ),
        Ok(Some(anchor)) if !time_recorded => out.warn(format!(
            "a timed hold this command posts counts from the clock record of {} (entry {:032x}); this command made no newer clock record",
            fa_time::UtcInstant::from_unix_ns(anchor.observed_utc_ns),
            anchor.entry.0,
        )),
        Ok(_) => {}
    }
    Ok(())
}

/// The clock record a timed hold posted now counts from (plan §5.4): the
/// latest corroborated one, or the latest in a book with none corroborated.
/// Refused when the book's clock is in a gap (FA-REF-217), and when its
/// latest record is not corroborated but an older one is (FA-REF-144, with
/// `fix`): the hold would then count from that older record, and could be
/// due the moment it is posted. `Ok(None)` before the book's first record,
/// which the kernel refuses itself (FA-REF-095). The inner `Err` is the
/// refusal to read the clock records at all, made before any is read.
fn hold_anchor(
    book: &Book,
    clock: &Capability,
    fix: &'static str,
) -> Result<Result<Option<fa_journal::Tick>, Refusal>, Fail> {
    if !clock.holds(fa_policy::Op::Read) {
        return Ok(Err(fa_journal::policy::refusal(
            &fa_policy::Denial::MissingOp {
                op: fa_policy::Op::Read,
                what: "checking the clock record a timed hold counts from".into(),
            },
        )));
    }
    let gap = match book.clock_gap(clock)? {
        Ok(gap) => gap,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Some(gap) = gap {
        return Err(Fail::Refusal(gap.refusal()));
    }
    let Some(latest) = book.latest_tick(clock)?? else {
        return Ok(Ok(None));
    };
    let head = book.head(clock)??;
    let anchor = book.hold_anchor(clock, fgdb_types::CommitSeq(head.0.saturating_add(1)))??;
    match anchor {
        Some(anchor) if anchor.entry != latest.entry => Err(Fail::Refusal(Refusal::new(
            fa_journal::refusal::code::TICK_UNCORROBORATED,
            exit::REFUSAL,
            format!(
                "the book's latest clock record ({}, entry {:032x}) is not corroborated, so a timed hold would count from the older record of {}; nothing was posted",
                fa_time::UtcInstant::from_unix_ns(latest.observed_utc_ns),
                latest.entry.0,
                fa_time::UtcInstant::from_unix_ns(anchor.observed_utc_ns),
            ),
            "plan §5.4 (a timed hold counts from the latest corroborated tick), §7.1a",
            fix,
        ))),
        _ => Ok(Ok(Some(latest))),
    }
}

pub(crate) fn post_document(
    ctx: &mut Ctx<'_>,
    args: &Args,
    forced: Option<EntryClass>,
    doc: Json,
) -> Result<(), Fail> {
    let doc = std::rc::Rc::new(doc);
    ctx.typed = Some(std::rc::Rc::clone(&doc));
    let review_mode = args.switch("--review-only") || args.flag("--review-out").is_some();
    if review_mode && (args.flag("--draft").is_some() || args.flag("--scenario").is_some()) {
        return Err(usage(
            "a review seals the entry for an approval and records nothing; --draft and --scenario record it there: choose one; nothing was written",
            "drop --review-only/--review-out to plan the entry into the draft or scenario, or drop --draft/--scenario to seal it",
        ));
    }
    if let Some(name) = args.flag("--scenario") {
        let name = name.to_string();
        return plan_document_into_scenario(ctx, args, &name, forced, &doc);
    }
    if let Some(name) = args.flag("--draft") {
        let name = name.to_string();
        return plan_document_into_draft(ctx, args, &name, forced, &doc);
    }
    if review_mode && (args.switch("--dry-run") || doc.get("intents").is_some()) {
        return Err(usage(
            "a review seals one entry proposal for approval: no --dry-run or batch; nothing was posted",
            "leave out --dry-run and give one entry: fa post --intent entry.json --review-out review.bin (then fa approve --review review.bin --digest <review_digest> --sign-key <key file> --as <approver>)",
        ));
    }
    if forced.is_none() && doc.get("intents").is_some() {
        if args.switch("--record-refusal") {
            return Err(usage(
                "--record-refusal cannot record a batch or its members",
                "omit --record-refusal to submit the atomic batch",
            ));
        }
        return post_batch_document(ctx, args, &doc, None);
    }
    check_post_planning_options(args)?;
    let who = ctx.principal(args);
    let capability = ctx.capability(args, crate::fx::request_ops(args, &doc))?;
    let with_read = ctx.capability(args, &["read", "post"])?;
    // Records this host's clock before a timed hold (fa-o9b7).
    let clock = ctx.capability(args, &["post", "read", "witness"])?;
    let time_recorded = ctx.time_already_recorded();
    let through_daemon = ctx.routed_through_daemon();
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::fx::admit_intent_sources(book, &capability, &doc)
    })?;
    let capability = if crate::fx::transfers_carrying_value(&book, &doc) {
        with_read.clone()
    } else {
        capability
    };
    let BuiltPost {
        request: req,
        class_name,
        typed_reversal,
        reversal_detail,
    } = build_post_request(out, &mut book, args, forced, &doc, who, capability)?;
    if review_mode {
        if !req.approvals.is_empty() {
            return Err(usage(
                "a review is the unapproved proposal; approvals attach when it is restored",
                POST_REVIEW_EXAMPLE,
            ));
        }
        let reason = duplicate_reason(args, &doc)?;
        check_similar_entries(
            out,
            &book,
            reason.as_deref(),
            &req.proposal,
            &with_read,
            &[],
            false,
        )?;
        let req = prepare_balancing_request(args, req)?;
        let proposal = if balancing_leg(args)?.is_some() {
            book.review_balancing(req.proposal, &req.capability)??
        } else {
            req.proposal
        };
        let intent = PostIntent::new(proposal, Vec::new()).map_err(|e| {
            usage(
                format!("cannot seal this entry for review: {e}"),
                "check the entry intent",
            )
        })?;
        return emit_post_review(out, &book, &ctx.files, args, &intent, &class_name);
    }
    if args.switch("--dry-run") {
        // The plan warns everyone by itself.
        if let Some(similar) = unexplained_plans(out, &book, &[&req.proposal], &with_read)?.first()
        {
            return Err(Fail::Refusal(asks_for_a_reason(similar)));
        }
        let req = prepare_balancing_request(args, req)?;
        let intent = PostIntent::new(req.proposal, req.approvals).map_err(|e| {
            usage(
                format!("cannot plan this entry: {e}"),
                "check the entry intent",
            )
        })?;
        let plan = book
            .plan(intent.clone(), &req.capability)?
            .map_err(|refusal| {
                document_claim::explained(out, &req.capability, refusal, |reader| {
                    book.plan(intent, reader)
                })
            })?;
        return emit_post_plan(out, &book, &ctx.files, args, &plan, &req.capability);
    }
    let reason = duplicate_reason(args, &doc)?;
    check_similar_entries(
        out,
        &book,
        reason.as_deref(),
        &req.proposal,
        &with_read,
        &[],
        false,
    )?;
    let capability = req.capability.clone();
    let timeout = timeout_of(&req.proposal);
    let clock_record = record_clock_for_holds(
        &mut book,
        out,
        args,
        time_recorded,
        through_daemon,
        &clock,
        &[&req.proposal],
        |book| {
            let rehearsal = prepare_balancing_request(args, req.clone())?;
            let intent = PostIntent::new(rehearsal.proposal, rehearsal.approvals).map_err(|e| {
                usage(
                    format!("cannot plan this entry: {e}"),
                    "check the entry intent",
                )
            })?;
            let _ = book.plan(intent, &rehearsal.capability)??;
            Ok(())
        },
    )?;
    // `--balancing <leg>` (post and reserve): the leg moves at most what its
    // account's limit admits, decided inside the posting transaction; the
    // event names what was asked and what moved.
    let balancing = balancing_leg(args)?;
    let (posted, amounts) = match balancing {
        None if args.switch("--record-refusal") => match book.post_recording_refusal(req)?? {
            fa_journal::PostOutcome::Committed(posted) => (posted, None),
            fa_journal::PostOutcome::Refused {
                mut refusal,
                outcome,
                recorded_at,
                already_recorded,
            } => {
                // A retained refusal is still an error. Expose its receipt
                // without emitting a successful posting or inventing an entry.
                refusal
                    .fix
                    .push_str(" Use a fresh idempotency key for corrected content.");
                refusal.message.push_str(&format!(
                    " Refusal recorded at sequence {} under outcome {:032x}.",
                    recorded_at.0, outcome.0
                ));
                return Err(Fail::RefusalDetail(Box::new((
                    refusal,
                    obj(vec![
                        ("outcome_vid", s(format!("{:032x}", outcome.0))),
                        ("recorded_at", Json::Int(i128::from(recorded_at.0))),
                        ("already_recorded", Json::Bool(already_recorded)),
                    ]),
                ))));
            }
        },
        None => (book.post(req)??, None),
        Some(leg) => {
            let unit = req
                .proposal
                .legs
                .get(usize::from(leg))
                .map(|l| l.amount.unit);
            let balanced = book.post_balancing(req, leg)??;
            let unit = unit.ok_or_else(|| {
                Fail::Internal(format!(
                    "balancing leg {leg} was admitted but does not exist"
                ))
            })?;
            let units = &book.context().units;
            (
                balanced.posted,
                Some((
                    render_amount(Amount::new(unit, balanced.requested), units)?,
                    render_amount(Amount::new(unit, balanced.moved), units)?,
                )),
            )
        }
    };
    out.at_write(
        &book,
        posted.recorded_at(),
        matches!(posted, fa_journal::Posted::AlreadyRecorded { .. }),
    )?;
    document_claim::note_repeat(out, &book, &capability, &posted)?;
    let timing = HoldTiming::of(&book, &with_read, timeout, &posted, clock_record.as_ref())?;
    emit_posted_timed(
        out,
        posted,
        &class_name,
        typed_reversal,
        reversal_detail,
        amounts,
        timing,
    )
}

const POST_REVIEW_EXAMPLE: &str = "fa post --review <file|hex|-> --digest <review_digest> --approval <vid> [--dry-run [--plan-out <new-file>]] --json";

/// `fa post --intent <file> --review-only | --review-out <new-file>` (fa-6f3g,
/// the case-studies plan's A0): the entry proposal sealed once, as the
/// portable canonical bytes of an unapproved PostIntent. Re-parsing the intent
/// would seal its description afresh and change its digest, so an approval
/// is recorded from the unchanged review and its independently retained
/// review_digest (`fa approve --review --digest`). The approval binds the
/// proposal_digest; posting restores the same review with `--review`.
/// Nothing is published.
fn emit_post_review(
    out: &Out,
    book: &Book,
    files: &Files,
    args: &Args,
    intent: &PostIntent,
    class_name: &str,
) -> Result<(), Fail> {
    crate::fx::admit_reviewed(book, intent.proposal())?;
    let bytes = intent
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("post review bytes: {e}")))?;
    let review_digest = intent
        .digest()
        .map_err(|e| Fail::Internal(format!("post review digest: {e}")))?;
    let proposal_digest = intent
        .proposal()
        .proposal_digest()
        .map_err(|e| Fail::Internal(format!("post proposal digest: {e}")))?;
    let amounts = balancing_review_amounts(book, intent.proposal())?;
    if let Some(path) = args.flag("--review-out") {
        write_review_file(files, path, &bytes)?;
    }
    let steps = Completion {
        record: "fa post",
        options: "",
        approval: ApprovalNeed::IfAsked,
    }
    .steps(args, &hex(&review_digest));
    out.event_with_actions(
        "post_reviewed",
        vec![
            ("class", s(class_name)),
            (
                "effective_date",
                s(intent.proposal().effective_date.render()),
            ),
            ("legs", Json::Int(intent.proposal().legs.len() as i128)),
            ("review_digest", s(hex(&review_digest))),
            ("proposal_digest", s(hex(&proposal_digest))),
            (
                "requested",
                amounts
                    .as_ref()
                    .map_or(Json::Null, |(requested, _)| s(requested)),
            ),
            (
                "moved",
                amounts.as_ref().map_or(Json::Null, |(_, moved)| s(moved)),
            ),
            ("bytes", s(hex(&bytes))),
            ("file", args.flag("--review-out").map_or(Json::Null, s)),
        ],
        &format!(
            "review {class_name} proposal {}{}; nothing was published{}",
            hex(&proposal_digest),
            amounts
                .as_ref()
                .map_or(String::new(), |(requested, moved)| format!(
                    " (requested {requested}, reviewed movement {moved})"
                )),
            steps_text(&steps)
        ),
        &steps,
    );
    Ok(())
}

/// A balancing review carries the original request extension and the resolved
/// legs the approver sees. No amount is recomputed in the surface.
fn balancing_review_amounts(
    book: &Book,
    proposal: &EntryPayload,
) -> Result<Option<(String, String)>, Fail> {
    fa_journal::limit::balancing_request(proposal)
        .map_err(|error| {
            usage(
                format!("invalid balancing review: {error}"),
                POST_REVIEW_EXAMPLE,
            )
        })?
        .map(|(ordinal, requested)| {
            let leg = proposal.legs.get(usize::from(ordinal)).ok_or_else(|| {
                usage(
                    "balancing review lost its selected leg",
                    POST_REVIEW_EXAMPLE,
                )
            })?;
            Ok((
                render_amount(
                    Amount::new(leg.amount.unit, requested),
                    &book.context().units,
                )?,
                render_amount(leg.amount, &book.context().units)?,
            ))
        })
        .transpose()
}

/// `fa post --review <file|hex|-> --digest <review_digest> [--approval
/// <vid>]... [--dry-run [--plan-out <new-file>]]` (fa-6f3g): restore an
/// unchanged `fa post` review, attach the recorded approvals of its
/// proposal_digest, and plan or post it under the ordinary posting laws. A
/// closing review is restored by `fa close year-end --review`.
fn post_review(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    for flag in [
        "--intent",
        "--evidence",
        "--event",
        "--balancing",
        "--timeout-ns",
        "--reverse-on",
        "--prior-period-error",
        "--relates-to",
        "--draft",
        "--scenario",
        "--review-out",
        "--allow-duplicate",
    ] {
        if !args.flag_all(flag).is_empty() {
            return Err(usage(
                format!(
                    "a restored review supplies the complete unchanged proposal; it takes no {flag}"
                ),
                POST_REVIEW_EXAMPLE,
            ));
        }
    }
    if args.switch("--review-only") {
        return Err(usage(
            "--review-only seals a new review from --intent; --review restores one",
            POST_REVIEW_EXAMPLE,
        ));
    }
    let dry_run = args.switch("--dry-run");
    // The capability `fa commit --plan` acts under, so a plan made here
    // commits unchanged. Admit static authority and current token status
    // before reading `--review` or opening the book (doctrine 8).
    let capability = ctx.capability(args, &["post"])?;
    fa_policy::require(
        &capability,
        fa_policy::Op::Post,
        "posting a restored review",
    )
    .and_then(|()| {
        if dry_run {
            Ok(())
        } else {
            fa_policy::admit_direct_write(&capability)
        }
    })
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if !dry_run && capability.profile() == fa_policy::Profile::Agent {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::AgentOnTrunk,
        )));
    }
    ctx.books.admit_current_before_input(args, &capability)?;
    let review = restore_post_review(ctx, args)?;
    let capability = review_capability(ctx, args, &review, capability)?;
    let digest = review
        .proposal()
        .proposal_digest()
        .map_err(|e| Fail::Internal(format!("post proposal digest: {e}")))?;
    let approvals = args
        .flag_all("--approval")
        .iter()
        .map(|value| {
            Ok(fa_model::ApprovalRef {
                approval_vid: parse_vid(value, "--approval")?,
                approved_digest: digest,
            })
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let class_name = review
        .proposal()
        .class
        .name()
        .unwrap_or("Entry")
        .to_string();
    // The sealed review retains the admitted amount; the kernel always receives
    // the original request so idempotency still binds R and the selected leg.
    // Approval references above bind the retained resolved digest, never R.
    let request = fa_journal::limit::request_form(review.proposal()).map_err(|error| {
        usage(
            format!("invalid balancing review request: {error}"),
            POST_REVIEW_EXAMPLE,
        )
    })?;
    let balancing = request.is_some();
    let intent = PostIntent::new(
        request.unwrap_or_else(|| review.proposal().clone()),
        approvals,
    )
    .map_err(|e| usage(format!("post review approvals: {e}"), POST_REVIEW_EXAMPLE))?;
    // Similar entries are looked for by whoever may read the book.
    let with_read = ctx.capability(args, &["read", "post"])?;
    // Records this host's clock before a timed hold (fa-o9b7).
    let clock = ctx.capability(args, &["post", "read", "witness"])?;
    let time_recorded = ctx.time_already_recorded();
    let through_daemon = ctx.routed_through_daemon();
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| {
        let explicit: Vec<_> = intent
            .proposal()
            .legs
            .iter()
            .map(|leg| (leg.amount.unit, leg.amount.mantissa))
            .collect();
        let policy_intent = fa_policy::Intent {
            principal: intent.proposal().principal_ref,
            trunk: intent.proposal().branch_id == Id128::TRUNK,
            op: fa_policy::Op::Post,
            book: book.context().book_id,
            legs: &explicit,
        };
        let base = if dry_run {
            fa_policy::admit_base_for_plan(&capability, &policy_intent)
        } else {
            fa_policy::admit_base(&capability, &policy_intent)
        };
        base.and_then(|()| {
            fa_policy::reach_class(
                &capability,
                &fa_policy::Reach::whole_book(true),
                None,
                intent.proposal().class,
            )
        })
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal_in(book.context(), &denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    check_similar_to_review(out, &book, intent.proposal(), &with_read, dry_run)?;
    // Before planning: the plan then witnesses the new clock record.
    let timeout = timeout_of(intent.proposal());
    let clock_record = if dry_run {
        None
    } else {
        record_clock_for_holds(
            &mut book,
            out,
            args,
            time_recorded,
            through_daemon,
            &clock,
            &[intent.proposal()],
            |book| {
                let _ = book.plan(intent.clone(), &capability)??;
                Ok(())
            },
        )?
    };
    let plan = book.plan(intent.clone(), &capability)?.map_err(|refusal| {
        document_claim::explained(out, &capability, refusal, |reader| {
            book.plan(intent, reader)
        })
    })?;
    if balancing && plan.certificate().proposal_digest != digest {
        return Err(Fail::Refusal(fa_journal::refusal::Refusal::new(
            fa_journal::refusal::code::PLAN_INVALIDATED,
            fa_journal::refusal::exit::CONFLICT,
            "available balance changed the movement retained in this review; nothing was posted",
            "plan §5.5 / §4.6 (approval and review bind the resolved effects)",
            "create a fresh --balancing review, inspect its requested and moved amounts, then obtain approvals for its new proposal_digest",
        )));
    }
    if dry_run {
        return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
    }
    let posted = book.commit_plan(plan, &capability)??;
    out.at_write(
        &book,
        posted.recorded_at(),
        matches!(posted, fa_journal::Posted::AlreadyRecorded { .. }),
    )?;
    document_claim::note_repeat(out, &book, &capability, &posted)?;
    let amounts = balancing_review_amounts(&book, review.proposal())?;
    let reader = display_reader(out, &capability)?;
    let timing = HoldTiming::of(&book, &reader, timeout, &posted, clock_record.as_ref())?;
    emit_posted_timed(out, posted, &class_name, false, None, amounts, timing)
}

/// Restores an unchanged `fa post` review from `--review <file|hex|->` and
/// `--digest <review_digest>`: its bytes decode, hash to the digest, carry
/// no approvals, and are not a closing review (fa-6f3g). `fa post --review`
/// plans or posts it; `fa document attest manual --review` records a
/// ManualAssertion over its proposal_digest (fa-kokk).
pub(crate) fn restore_post_review(ctx: &Ctx<'_>, args: &Args) -> Result<PostIntent, Fail> {
    let expected = parse_digest(
        args.require("--digest", "<review_digest>")?,
        "review digest",
    )?;
    let path = args.require("--review", "<file|hex|->")?;
    let bytes = read_review_bytes(&ctx.files, path, ctx.authority().is_some())?;
    let review = PostIntent::decode_review(&bytes).map_err(|e| {
        usage(
            format!("invalid post review: {e}"),
            "use the unchanged bytes of fa post --review-only or --review-out",
        )
    })?;
    if review
        .digest()
        .map_err(|e| Fail::Internal(format!("post review digest: {e}")))?
        != expected
        || !review.approvals().is_empty()
        || review.proposal().class == EntryClass::CLOSING
    {
        return Err(usage(
            "post review digest or type does not match",
            "use the review's independently retained review_digest; a closing review is restored by fa close year-end --review",
        ));
    }
    Ok(review)
}

/// The operations a restored review is judged under: an embedded owner takes
/// the read that this entry's own intent took when it was sealed, and a token
/// keeps what it holds.
pub(crate) fn review_capability(
    ctx: &Ctx<'_>,
    args: &Args,
    review: &PostIntent,
    capability: Capability,
) -> Result<Capability, Fail> {
    if fa_journal::carrying::needs_book_read(review.proposal()) {
        ctx.capability(args, &["read", "post"])
    } else {
        Ok(capability)
    }
}

pub(crate) fn build_proposal_from_intent(
    out: &Out,
    book: &mut Book,
    args: &Args,
    doc: &Json,
    who: VId,
    capability: Capability,
) -> Result<EntryPayload, Fail> {
    Ok(
        build_post_request(out, book, args, None, doc, who, capability)?
            .request
            .proposal,
    )
}
