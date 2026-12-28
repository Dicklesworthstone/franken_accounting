//! Evidence-backed FX intake, intent valuation, and functional stock/activity.
//!
//! Input rates are exact rational assertions retained as Rate documents. Their
//! source and retrieval metadata do not authenticate a provider or a clock.
//! Monetary proposals always use the ordinary independently verifying kernel.

mod commodity;
mod purchase;
mod settlement_differences;

pub(crate) use settlement_differences::review as settlement_difference_review;

use std::collections::BTreeSet;

use fa::{Book, FxLawId, FxRateDocument, FxRatePurpose, FxRateTerms};
use fa_journal::{Capability, KernelError};
use fa_model::{EntryClass, EntryPayload, Oid};
use fa_money::{Amount, RoundingLaw, UnitRegistry};
use fa_time::DateDay;

use crate::args::{Args, nearest};
use crate::cli::{
    Ctx, Fail, Out, hex, known_at_read_flag, parse_json, registered_unit_code,
    registered_unit_spelling, render_amount, resolve_unit_on, usage,
};
use crate::json::{Json, obj, s};
use crate::notary;

const RATE_USAGE: &str = "fa fx rate add --from-json rate.json (or - for stdin); rate_num and rate_den are positive decimal integer strings, base_unit is the book's functional currency, quote_unit is the foreign currency";
const ACTIVITY_USAGE: &str = "fa tb --functional --activity ((--period <code>)... | --fiscal-year N) [--as-known-at HEAD|<seq>|<RFC3339> | --as-currently-stated] [--certify | --certificate-out <new-file>]; one --period also accepts --as-originally-reported, --as-issued-to <audience> or --as-reported-in C:<oid>; --branch draft:<name>|scenario:<name> supports non-certified head reads only";
const STOCK_USAGE: &str = "fa tb --functional ((--period <code>)... | --fiscal-year N | --as-of YYYY-MM-DD) [--as-known-at HEAD|<seq>|<RFC3339>] [--certify | --certificate-out <new-file>]; one --period also accepts --as-originally-reported, --as-issued-to <audience> or --as-reported-in C:<oid>; add --activity for selected-period movement; --branch draft:<name>|scenario:<name> supports non-certified head reads only";
const INTENT_USAGE: &str = r#""fx":{"law":"SpotClose","rates":["D:<retained Rate document oid>"]}; SpotClose, PeriodAverage and SettlementSpotCarrying require HalfEven. SpotClose and SettlementSpotCarrying as_of equal effective_date; PeriodAverage as_of is the posting period's last included day. SettlementSpotCarrying uses Settlement quotes, permits no absorbed residual, and requires exact agreement with each foreign application's remaining carrying relief. Base amounts are calculated from retained evidence"#;

const IMPORT_FX: &str = r#""fx":{"law":"SpotClose","rates":["D:<oid>"]}, one rate for each currency and effective date"#;

/// Embedded owners acquire the read operation needed to resolve retained source
/// bytes, including the source history named by a disposal review.
/// Ctx::capability never adds these implied operations to a bound token.
pub(crate) fn posting_ops(doc: &Json) -> &'static [&'static str] {
    if needs_source_read(doc) {
        &["read", "post"]
    } else {
        &["post"]
    }
}

/// [`posting_ops`], and for an entry that enters a document or takes one back
/// the read with which a refusal says which entry holds it. Neither needs that
/// read, and a plan binds its operations: a dry run goes without it, so that a
/// plain `fa commit --plan` commits what it planned
/// (`document_claim::explained` then asks for the reason).
pub(crate) fn request_ops(args: &Args, doc: &Json) -> &'static [&'static str] {
    if !args.switch("--dry-run") && touches_document(doc) {
        &["read", "post"]
    } else {
        posting_ops(doc)
    }
}

fn touches_document(doc: &Json) -> bool {
    doc.get("document").is_some()
        || doc.get("reverses").is_some()
        || doc
            .get("intents")
            .and_then(Json::as_arr)
            .is_some_and(|members| members.iter().any(touches_document))
}

fn needs_source_read(doc: &Json) -> bool {
    doc.get("fx").is_some()
        || doc.get("external_subledger").is_some()
        || crate::disposal::is_batch_review(doc)
        || doc
            .get("intents")
            .and_then(Json::as_arr)
            .is_some_and(|members| members.iter().any(needs_source_read))
}

/// Whether `doc`, or a member of the batch it holds, reclassifies a currency
/// other than the book's own. That moves the source leg's carrying value, which
/// is read from the item's history, so an embedded owner acquires Read for it.
/// Which currency is foreign is known only once the book is open, unlike the
/// sources [`posting_ops`] sees. A domestic Reclassification keeps Post alone:
/// its dry-run plan binds the operations it was made under.
pub(crate) fn transfers_carrying_value(book: &Book, doc: &Json) -> bool {
    if let Some(members) = doc.get("intents").and_then(Json::as_arr) {
        return members
            .iter()
            .any(|member| transfers_carrying_value(book, member));
    }
    doc.get("reclassifies").is_some()
        && ["moves", "legs"]
            .into_iter()
            .filter_map(|field| doc.get(field).and_then(Json::as_arr))
            .flatten()
            .filter_map(|leg| leg.get("amount").and_then(Json::as_str))
            .filter_map(|amount| amount.split_whitespace().last())
            .filter_map(|code| book.context().units.lookup(code))
            .any(|unit| is_foreign_currency(book, unit))
}

fn is_foreign_currency(book: &Book, unit: fa_money::UnitId) -> bool {
    unit != book.base_unit()
        && book
            .context()
            .units
            .get(unit)
            .is_some_and(|unit| matches!(unit.kind, fa_money::UnitKind::Currency { .. }))
}

/// Refuse foreign money without its value before a person reviews `proposal`.
pub(crate) fn admit_reviewed(book: &Book, proposal: &EntryPayload) -> Result<(), Fail> {
    fa_journal::fx::admit_reviewed_unvalued(proposal, book.base_unit(), &book.context().units)
        .map_err(Fail::Refusal)
}

/// An evidence-backed intent observes retained sources. Admit that read before
/// even the book coordinate is stamped, including draft and batch routes.
pub(crate) fn admit_intent_sources(
    book: &Book,
    capability: &Capability,
    doc: &Json,
) -> Result<(), Fail> {
    if needs_source_read(doc) {
        fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Post,
                    "preparing an evidence-backed posting",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.read_scope(capability.holder(), capability)??;
    } else {
        book.admit_current(capability)??;
    }
    Ok(())
}

/// A source-derived draft act uses its own typed write admission only when
/// the capability is explicitly branch-confined. Unconfined callers retain
/// the ordinary source-read contract, including all direct posting routes.
pub(crate) fn admit_draft_intent_sources(
    book: &Book,
    capability: &Capability,
    doc: &Json,
    name: &str,
) -> Result<(), Fail> {
    // Judge every caveat even when there is no branch caveat: delegating this
    // command's reach must not let account/period/class restrictions observe
    // a draft or its coordinate before the native planner refuses them.
    // Retained ordinary retries remain possible after closure; only new
    // source derivation below requires an open draft.
    fa_policy::admit_draft_container(
        capability,
        capability.holder(),
        fa_policy::Op::Post,
        book.context().book_id,
        fa_model::draft_branch(book.context().book_id, name),
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if capability.branch().is_some() {
        if needs_source_read(doc) {
            book.admit_draft_sources(capability, name)??;
        } else {
            book.admit_current(capability)??;
        }
        Ok(())
    } else {
        admit_intent_sources(book, capability, doc)
    }
}

pub(crate) fn fx_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args
        .positional
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["fx", "routes", "set"] => return crate::fx_revaluation::set_routes(ctx, args),
        ["fx", "routes", "show"] => return crate::fx_revaluation::show_routes(ctx, args),
        ["fx", "revalue"] => return crate::fx_revaluation::revalue(ctx, args),
        ["fx", "translate"] => return crate::fx_translation::translate(ctx, args),
        ["fx", "remeasure"] => return crate::fx_translation::remeasure(ctx, args),
        ["fx", "customs-basis"] => return purchase::customs_basis(ctx, args),
        ["fx", "purchase"] => return purchase::purchase(ctx, args),
        ["fx", "commodity", "rate", "add"] => return commodity::add(ctx, args),
        ["fx", "commodity", "remeasure"] => return commodity::remeasure(ctx, args),
        ["fx", "rate", "add"] => {}
        _ => {
            return Err(usage(
                "FX operations are rate add, routes set, routes show, revalue, translate, remeasure, customs-basis, purchase, commodity rate add and commodity remeasure",
                RATE_USAGE,
            ));
        }
    }
    crate::fx_revaluation::options(args, &["--from-json"], &[])?;
    if args.flag_all("--from-json").len() != 1 {
        return Err(usage("supply exactly one --from-json source", RATE_USAGE));
    }
    let path = args.require("--from-json", "rate.json (or - for stdin)")?;
    let capability = ctx.capability(args, &["post"])?;
    // The authenticated capability determines the upload grade. Preflight
    // precedes opening even the caller's file, and parsing precedes committing
    // an AccessEvent.
    let mut rate = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.preflight_intake(&capability, fa::IntakeAction::Upload)??;
        let source = ctx.files.read_text(path)?;
        let doc = parse_json(path, &source)?;
        rate = Some(parse_rate(&doc, book)?);
        Ok(())
    })?;
    let rate = rate.ok_or_else(|| Fail::Internal("FX rate missing after admission".into()))?;
    let added = book.upload_fx_rate(&capability, &rate)??;
    let policy = fa_registry::evidence_policy::EvidencePolicy::embedded()
        .map_err(|error| Fail::Internal(format!("embedded evidence policy: {error}")))?;
    let grade = policy
        .grade_by_tag(added.grade)
        .ok_or_else(|| Fail::Internal(format!("unregistered intake grade {}", added.grade)))?;
    let base = registered_unit_spelling(rate.base_unit, &book.context().units)?;
    let quote = registered_unit_spelling(rate.quote_unit, &book.context().units)?;
    let oid = hex(&added.oid.0);
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "fx_rate_added",
        vec![
            ("oid", s(&oid)),
            ("doc_commit", s(hex(&added.doc_commit))),
            ("kind", s("Rate")),
            ("grade", s(&grade.name)),
            ("size", Json::Int(i128::from(added.size))),
            ("recorded_at", Json::Int(i128::from(added.recorded_at.0))),
            ("already_recorded", Json::Bool(added.already_recorded)),
            ("base_unit", s(&base)),
            ("quote_unit", s(&quote)),
            ("rate_num", s(rate.rate_num.to_string())),
            ("rate_den", s(rate.rate_den.to_string())),
            ("rounding", s(rate.rounding.name())),
            ("as_of", s(rate.as_of.render())),
            ("retrieved_at_ns", Json::Int(i128::from(rate.retrieved_at_ns))),
            ("purpose", s(rate.purpose.as_str())),
        ],
        &format!(
            "{} Rate D:{oid}: {}/{} {base} per {quote}, {} as of {}, {} ({})\nSource and retrieval metadata are uploaded assertions.",
            if added.already_recorded { "already recorded" } else { "recorded" },
            rate.rate_num,
            rate.rate_den,
            rate.rounding.name(),
            rate.as_of.render(),
            rate.purpose.as_str(),
            grade.name,
        ),
    );
    Ok(())
}

/// Refuses a JSON document that is not an object or that carries a field
/// outside `fields` (or one field twice), so a misspelled key is a usage
/// error instead of a silently dropped value.
pub(crate) fn strict_object(
    doc: &Json,
    fields: &[&str],
    what: &str,
    fix: &str,
) -> Result<(), Fail> {
    let Json::Obj(supplied) = doc else {
        return Err(usage(format!("{what} must be an object"), fix));
    };
    let mut seen = BTreeSet::new();
    for (key, _) in supplied {
        let known = fields.contains(&key.as_str());
        if !known || !seen.insert(key) {
            let meant = if known { None } else { nearest(key, fields) };
            let hint = meant.map_or_else(String::new, |name| format!("; did you mean `{name}`?"));
            return Err(usage(
                format!("{what}: unknown or repeated field `{key}`{hint}"),
                fix,
            ));
        }
    }
    Ok(())
}

fn required_string<'a>(doc: &'a Json, name: &str, what: &str, fix: &str) -> Result<&'a str, Fail> {
    doc.get(name)
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| usage(format!("{what}: {name} must be a non-empty string"), fix))
}

fn parse_rate(doc: &Json, book: &Book) -> Result<FxRateDocument, Fail> {
    strict_object(
        doc,
        &[
            "base_unit",
            "quote_unit",
            "rate_num",
            "rate_den",
            "rounding",
            "as_of",
            "retrieved_at_ns",
            "purpose",
            "source",
        ],
        "rate",
        RATE_USAGE,
    )?;
    let string = |field| required_string(doc, field, "rate", RATE_USAGE);
    let unknown = |code: &str| usage(format!("rate: unknown unit `{code}`"), RATE_USAGE);
    let rational_term = |field| {
        let value = string(field)?;
        if !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(usage(
                format!("rate: {field} must be a positive decimal integer string"),
                RATE_USAGE,
            ));
        }
        value
            .parse::<u128>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                usage(
                    format!("rate: {field} must be from 1 through {}", u128::MAX),
                    RATE_USAGE,
                )
            })
    };
    let rounding = RoundingLaw::from_name(string("rounding")?).ok_or_else(|| {
        usage(
            "rate: unknown rounding law; use its exact registered name such as HalfEven or HalfUp",
            RATE_USAGE,
        )
    })?;
    let as_of = DateDay::parse(string("as_of")?)
        .map_err(|error| usage(format!("rate: as_of: {error}"), RATE_USAGE))?;
    let retrieved_at_ns = match doc.get("retrieved_at_ns") {
        Some(Json::Int(value)) => u64::try_from(*value).ok(),
        _ => None,
    }
    .ok_or_else(|| {
        usage(
            "rate: retrieved_at_ns must be a non-negative u64 integer",
            RATE_USAGE,
        )
    })?;
    let purpose = match string("purpose")? {
        "spot_close" => FxRatePurpose::SpotClose,
        "period_close" => FxRatePurpose::PeriodClose,
        "period_average" => FxRatePurpose::PeriodAverage,
        "settlement" => FxRatePurpose::Settlement,
        _ => {
            return Err(usage(
                "rate: purpose must be spot_close, period_close, period_average, or settlement",
                RATE_USAGE,
            ));
        }
    };
    // An amount in a bare currency code means the version in force on its day,
    // so that day's rate has to mean the same one. The base unit is the book's
    // own, which has one version, or the currency a report is translated into,
    // which `--reporting-unit` names by its newest version.
    let base = string("base_unit")?;
    let quote = string("quote_unit")?;
    let quote_unit = resolve_unit_on(book, quote, as_of).ok_or_else(|| unknown(quote))?;
    // A price of shares, hours or goods is not an exchange rate: an entry
    // that moves them values its money and leaves them without a value
    // (fa-grdf).
    if quote_unit != book.base_unit() && !is_foreign_currency(book, quote_unit) {
        return Err(usage(
            format!(
                "rate: quote_unit {quote} is not a currency; a price of shares, hours or goods is not an exchange rate, and an entry that moves them needs the rate of its money only"
            ),
            RATE_USAGE,
        ));
    }
    Ok(FxRateDocument::new(
        FxRateTerms {
            base_unit: book
                .context()
                .units
                .lookup(base)
                .ok_or_else(|| unknown(base))?,
            quote_unit,
            rate_num: rational_term("rate_num")?,
            rate_den: rational_term("rate_den")?,
            rounding,
        },
        as_of,
        retrieved_at_ns,
        purpose,
        string("source")?.to_string(),
    )?)
}

/// Whether the entry moves a currency other than the book's own. Shares,
/// commodities and time move by their lot laws, not by a carrying transfer.
fn moves_foreign_currency(book: &Book, proposal: &EntryPayload) -> bool {
    proposal
        .legs
        .iter()
        .any(|leg| is_foreign_currency(book, leg.amount.unit))
}

/// The Rate documents that an intent's `fx.rates` names, each once.
fn rate_oids(fx: &Json) -> Result<BTreeSet<Oid>, Fail> {
    let rates = fx
        .get("rates")
        .and_then(Json::as_arr)
        .filter(|rates| !rates.is_empty())
        .ok_or_else(|| {
            usage(
                "intent.fx.rates must be a non-empty array of retained Rate document OIDs",
                INTENT_USAGE,
            )
        })?;
    let mut oids = BTreeSet::new();
    for rate in rates {
        let text = rate.as_str().ok_or_else(|| {
            usage(
                "intent.fx.rates entries must be document OID strings",
                INTENT_USAGE,
            )
        })?;
        let oid = Oid(crate::document::hex32(text, "intent.fx.rates")?);
        if !oids.insert(oid) {
            return Err(usage(
                "intent.fx.rates repeats a document OID",
                INTENT_USAGE,
            ));
        }
    }
    Ok(oids)
}

/// The Rate documents of a legacy import's `fx`. The registry admits one law
/// for a Migration, the rate of the entry's own day.
pub(crate) fn import_rates(fx: &Json) -> Result<BTreeSet<Oid>, Fail> {
    strict_object(fx, &["law", "rates"], "intent.fx", INTENT_USAGE)?;
    if required_string(fx, "law", "intent.fx", INTENT_USAGE)? != "SpotClose" {
        return Err(usage(
            "an import values each entry with a rate of its own date: intent.fx.law must be SpotClose",
            IMPORT_FX,
        ));
    }
    rate_oids(fx)
}

/// The currencies other than the book's own in which `proposal` moves money
/// and gives it no value. Foreign money is valued in a whole entry or not at
/// all.
pub(crate) fn unvalued_currencies(
    book: &Book,
    proposal: &EntryPayload,
) -> BTreeSet<fa_money::UnitId> {
    if proposal.base_totals.is_some() {
        return BTreeSet::new();
    }
    proposal
        .legs
        .iter()
        .map(|leg| leg.amount.unit)
        .filter(|unit| is_foreign_currency(book, *unit))
        .collect()
}

/// Tell the people who approve imported entries which of them come without the
/// value of their foreign money, while the import can still be made with it: a
/// finished one takes no more entries, and no report in the book's own currency
/// covers such an entry. Each chunk comes with the name its reader knows;
/// `again` says how this import starts over.
pub(crate) fn warn_unvalued_import<'a>(
    book: &Book,
    out: &Out,
    chunks: impl Iterator<Item = (String, &'a EntryPayload)>,
    again: &str,
) {
    let units = &book.context().units;
    let mut unvalued = chunks.filter_map(|(name, proposal)| {
        let currency = units.get(unvalued_currencies(book, proposal).pop_first()?)?;
        Some((name, currency, proposal))
    });
    let Some((name, currency, proposal)) = unvalued.next() else {
        return;
    };
    let others = match unvalued.count() {
        0 => String::new(),
        1 => ", and so does 1 more".into(),
        more => format!(", and so do {more} more"),
    };
    let own = units
        .get(book.base_unit())
        .map_or_else(|| "its own currency".into(), fa_money::Unit::spelling);
    let foreign = currency.spelling();
    // The rate values the money of the entry; shares or hours in it carry no
    // value and stay in the same chunk (fa-grdf).
    out.warn(format!(
        "{name} of {} holds {foreign} without its value in {own}, the book's currency{others}: once the run is finalized, no report in {own} can cover such an entry. If the rate is known, retain it with `fa fx rate add --from-json <rate.json>`, then {again} with {IMPORT_FX}",
        proposal.effective_date.render(),
    ));
}

/// Add only source-derived valuation. A reversal retains the target's exact
/// valuation and rate citations; a caller cannot select a replacement rate. A
/// foreign Reclassification takes its source leg's carrying value.
pub(crate) fn value_intent(
    book: &mut Book,
    capability: &Capability,
    doc: &Json,
    proposal: EntryPayload,
    draft: Option<&str>,
) -> Result<EntryPayload, Fail> {
    if proposal.class == EntryClass::RECLASSIFICATION && moves_foreign_currency(book, &proposal) {
        if doc.get("fx").is_some() {
            return Err(usage(
                "a foreign Reclassification moves its source leg's carrying value and reads no rate; do not supply fx",
                "fa reclass <vid> --from <account> --to <account> --amount \"<foreign amount>\" --reason <name>",
            ));
        }
        return Ok(book.prepare_foreign_reclassification(capability, draft, proposal)??);
    }
    let Some(fx) = doc.get("fx") else {
        return Ok(proposal);
    };
    if proposal.class == EntryClass::REVERSAL || doc.get("reverses").is_some() {
        return Err(usage(
            "a Reversal retains the target's valuation; do not supply fx",
            INTENT_USAGE,
        ));
    }
    if matches!(
        fx.get("law").and_then(Json::as_str),
        Some("SettlementCarryingBasis" | "SettlementAllocatedCarrying")
    ) {
        return settlement_intent(book, capability, fx, proposal, draft);
    }
    strict_object(fx, &["law", "rates"], "intent.fx", INTENT_USAGE)?;
    let law = match required_string(fx, "law", "intent.fx", INTENT_USAGE)? {
        "SpotClose" => FxLawId::SpotClose,
        "PeriodAverage" => FxLawId::PeriodAverage,
        "SettlementSpotCarrying" => FxLawId::SettlementSpotCarrying,
        _ => {
            return Err(usage(
                "intent.fx.law must be SpotClose, PeriodAverage or SettlementSpotCarrying",
                INTENT_USAGE,
            ));
        }
    };
    let oids = rate_oids(fx)?.into_iter().collect::<Vec<_>>();
    if let Some(name) = draft.filter(|_| capability.branch().is_some()) {
        Ok(book.value_fx_proposal_in_draft(capability, name, proposal, law, &oids)??)
    } else {
        Ok(book.value_fx_proposal(capability, proposal, law, &oids)??)
    }
}

/// Group allocation must supply the targets before carrying-value expansion.
/// All other intent paths keep their existing valuation order.
pub(crate) fn is_carrying_group(doc: &Json) -> bool {
    doc.get("payments")
        .or_else(|| doc.get("applications"))
        .is_some()
        && is_carrying_settlement(doc)
}

/// Source-derived carrying settlements need only authenticated target handles
/// while parsing a confined draft, never the source entry's private payload.
pub(crate) fn is_carrying_settlement(doc: &Json) -> bool {
    matches!(
        doc.get("fx")
            .and_then(|fx| fx.get("law"))
            .and_then(Json::as_str),
        Some("SettlementCarryingBasis" | "SettlementAllocatedCarrying")
    )
}

/// Retain the original native allocation observations while deriving the full
/// FX entry. Rebind the expanded ordinals through the ordinary group preparer,
/// including every unused eligible target, at exactly the same prefix.
pub(crate) fn prepare_group_intent(
    book: &mut Book,
    capability: &Capability,
    doc: &Json,
    request: fa::SettlementGroupRequest,
) -> Result<fa::PreparedSettlementGroup, Fail> {
    let prepared = book.prepare_settlement_group(request, capability)??;
    if !is_carrying_group(doc) {
        return Ok(prepared);
    }
    let basis = prepared.known_at();
    let observations = prepared.allocations().to_vec();
    let mut proposal = value_intent(book, capability, doc, prepared.into_proposal(), None)?;
    let expected = proposal.clone();
    let invalidated = || {
        Fail::Refusal(fa_journal::Refusal::new(
            fa_journal::refusal::code::PLAN_INVALIDATED,
            fa_journal::exit::CONFLICT,
            "the FX expansion changed the complete group or its allocation observations",
            "plan §5.2 / §5.7 (one carrying prefix and exact reviewed effects)",
            "prepare a fresh complete group; retain every eligible target and review the expanded FX effects before approval",
        ))
    };
    let mut payments = Vec::with_capacity(observations.len());
    for (ordinal, leg) in proposal.legs.iter_mut().enumerate() {
        if leg.settles.is_empty() {
            continue;
        }
        let old = observations.get(payments.len()).ok_or_else(invalidated)?;
        payments.push(fa::SettlementLegSelection {
            payment_leg: u16::try_from(ordinal).map_err(|_| invalidated())?,
            targets: old.allocation.request.targets.clone(),
        });
        leg.settles.clear();
    }
    if payments.len() != observations.len() {
        return Err(invalidated());
    }
    let expanded = book.prepare_settlement_group(
        fa::SettlementGroupRequest { proposal, payments },
        capability,
    )??;
    if expanded.known_at() != basis
        || expanded.proposal() != &expected
        || expanded.allocations().len() != observations.len()
        || expanded
            .allocations()
            .iter()
            .zip(&observations)
            .any(|(new, old)| new.allocation != old.allocation)
    {
        return Err(invalidated());
    }
    Ok(expanded)
}

/// Two declared economic legs are expanded into the explicitly requested FX
/// route. Their cash/native amounts, target, sides and dimensions are checked;
/// the carrying valuation comes exclusively from the journal.
fn settlement_intent(
    book: &mut Book,
    capability: &Capability,
    fx: &Json,
    mut proposal: EntryPayload,
    draft: Option<&str>,
) -> Result<EntryPayload, Fail> {
    const FIX: &str = "supply pairs of functional-currency cash and one fully applied foreign control leg, with distinct target legs, and fx:{law: SettlementCarryingBasis | SettlementAllocatedCarrying, rates:[D:oid], conversion_account:<code>, realized_fx_account:<code>}; receipt/payment accept --fx-rate, --fx-law, --conversion and --realized-fx with exactly one --applies <vid>:<leg>=<foreign amount>";
    strict_object(
        fx,
        &[
            "law",
            "rates",
            "conversion_account",
            "realized_fx_account",
            "differences",
        ],
        "intent.fx",
        FIX,
    )?;
    let requested_law = match required_string(fx, "law", "intent.fx", FIX)? {
        "SettlementCarryingBasis" => FxLawId::SettlementCarryingBasis,
        "SettlementAllocatedCarrying" => FxLawId::SettlementAllocatedCarrying,
        _ => return Err(usage("unsupported settlement carrying law", FIX)),
    };
    let rates = fx.get("rates").and_then(Json::as_arr).ok_or_else(|| {
        usage(
            "FX settlement requires one retained Settlement Rate document",
            FIX,
        )
    })?;
    let [rate] = rates else {
        return Err(usage(
            "FX settlement requires exactly one Rate document",
            FIX,
        ));
    };
    let rate = rate
        .as_str()
        .ok_or_else(|| usage("Rate must be a D:oid string", FIX))?;
    let rate_document = Oid(crate::document::hex32(rate, "intent.fx.rates")?);
    let (pairs, remainder) = proposal.legs.as_chunks::<2>();
    if pairs.is_empty() || !remainder.is_empty() || pairs.len() > fa::MAX_FX_SETTLEMENT_ITEMS {
        return Err(usage(
            "FX settlement requires a bounded nonempty list of cash/application leg pairs",
            FIX,
        ));
    }
    let base_unit = book.base_unit();
    let differences =
        settlement_differences::parse(fx, pairs.len(), book, base_unit, proposal.effective_date)?;
    let route = |field| {
        required_string(fx, field, "intent.fx", FIX)
            .map(|code| fa_model::account_vid(book.context().book_id, code))
    };
    let conversion_account = route("conversion_account")?;
    let realized_fx_account = route("realized_fx_account")?;
    let mut requests = Vec::new();
    let mut declared = Vec::new();
    for (pair, differences) in pairs.iter().zip(differences) {
        let applying_index = pair
            .iter()
            .position(|leg| !leg.settles.is_empty())
            .ok_or_else(|| {
                usage(
                    "each FX pair must name the invoice or bill it applies to",
                    FIX,
                )
            })?;
        let applying = pair[applying_index].clone();
        let cash = pair[1 - applying_index].clone();
        let [application] = applying.settles.as_slice() else {
            return Err(usage(
                "FX settlement supports one target per applying leg",
                FIX,
            ));
        };
        if !cash.settles.is_empty()
            || application.amount != applying.amount
            || applying.side == cash.side
            || cash.amount.unit != base_unit
            || applying.amount.unit == cash.amount.unit
        {
            return Err(usage(
                "FX settlement requires opposite cash/control sides, base-currency cash and a fully applied foreign leg",
                FIX,
            ));
        }
        requests.push(fa::FxSettlementWithDifferencesRequest {
            settlement: fa::FxSettlementRequest {
                target: application.target,
                target_ordinal: application.ordinal,
                amount: applying.amount,
                settlement_amount: cash.amount,
                settlement_account: cash.account_ref,
                conversion_account,
                realized_fx_account,
                rate_document,
            },
            differences,
        });
        declared.push((applying, cash));
    }
    proposal.legs.clear();
    proposal.unit_totals.clear();
    // A confined draft derives only the declared effects. In particular, it
    // must not obtain the prepared group's original/open item balances as a
    // side effect of planning a payment. Ordinary callers keep their existing
    // Read-based source preparation.
    let mut result = if let Some(name) = draft.filter(|_| capability.branch().is_some()) {
        book.prepare_fx_settlement_group_with_differences_in_draft(
            capability, name, &requests, proposal,
        )??
    } else {
        book.prepare_fx_settlement_group_with_differences(capability, &requests, proposal)??
            .into_proposal()
    };
    if result
        .base_totals
        .as_ref()
        .is_none_or(|totals| totals.fx_law_oid != requested_law.oid())
    {
        return Err(usage(
            "the named settlement law does not match the retained item's carrying basis",
            "use SettlementAllocatedCarrying for an item with a retained --allocate-open-items revaluation; otherwise use SettlementCarryingBasis",
        ));
    }
    // Each component starts with its only applying leg. These ranges derive
    // entirely from the reviewed proposal, so the draft path needs no source
    // history or general item-read result to preserve declared memos.
    let mut starts: Vec<_> = result
        .legs
        .iter()
        .enumerate()
        .filter_map(|(ordinal, leg)| (!leg.settles.is_empty()).then_some(ordinal))
        .collect();
    if starts.len() != declared.len() || starts.first() != Some(&0) {
        return Err(Fail::Internal(
            "derived FX settlement lost its ordered application components".into(),
        ));
    }
    starts.push(result.legs.len());
    for ((applying, cash), pair) in declared.iter().zip(starts.windows(2)) {
        let derived = &result.legs[pair[0]];
        if applying.account_ref != derived.account_ref
            || applying.side != derived.side
            || applying.amount != derived.amount
            || applying.dimension_set != derived.dimension_set
            || applying.settles != derived.settles
        {
            return Err(usage(
                "the declared applying account, side, party or dimensions disagree with the retained open item",
                "name the item's own values: --party and --dimension <dimension>=<value> on receipt and payment, \"party\" and \"dimensions\" in an entry file (fa entry show <vid> shows them on the item's leg)",
            ));
        }
        for leg in &mut result.legs[pair[0]..pair[1]] {
            if !leg.settles.is_empty() {
                leg.memo = applying.memo.clone();
            }
            if leg.account_ref == cash.account_ref && leg.amount.unit == cash.amount.unit {
                leg.memo = cash.memo.clone();
                leg.dimension_set = cash.dimension_set.clone();
            }
        }
    }
    Ok(result)
}

pub(crate) fn functional_tb(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let usage_example = if args.switch("--activity") {
        ACTIVITY_USAGE
    } else {
        STOCK_USAGE
    };
    if args.positional.len() != 1 {
        return Err(usage(
            "unexpected functional trial-balance argument",
            usage_example,
        ));
    }
    if args.flag("--root").is_some() {
        return Err(usage(
            "--root is not supported by functional trial balances",
            usage_example,
        ));
    }
    if args.switch("--summary") {
        return Err(usage(
            "--summary is not supported by functional trial balances",
            usage_example,
        ));
    }
    for flag in ["--as-of", "--certificate-out"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                usage_example,
            ));
        }
    }
    if args.flag("--as-of").is_some()
        && (args.flag("--period").is_some()
            || args.flag("--fiscal-year").is_some()
            || args.switch("--activity"))
    {
        return Err(usage(
            "--as-of cannot be combined with --period, --fiscal-year or --activity",
            usage_example,
        ));
    }
    let selection = args
        .flag("--as-of")
        .map(|date| {
            DateDay::parse(date)
                .map(fa::TrialBalanceSelection::AsOf)
                .map_err(|error| {
                    usage(
                        format!("--as-of must be a civil date: {error}"),
                        STOCK_USAGE,
                    )
                })
        })
        .transpose()?;
    functional_selected(ctx, args, selection)
}

fn functional_selected(
    ctx: &mut Ctx<'_>,
    args: &Args,
    selection: Option<fa::TrialBalanceSelection>,
) -> Result<(), Fail> {
    let view = crate::issuance::reported_view(args, STOCK_USAGE)?;
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let capability = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let mut requested = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if certify {
            crate::cli::admit_direct_certification(
                book,
                &capability,
                "certifying a functional trial balance",
            )?;
        }
        let scope = book.read_scope(capability.holder(), &capability)??;
        let resolved = known_at_read_flag(args, book, out, &capability)?;
        scope.admit_whole_book(if certify { None } else { resolved.0 })??;
        crate::cli::reject_future_functional_prefix(book, &capability, resolved.0)?;
        requested = Some(resolved);
        Ok(())
    })?;
    let (mut known_at, requested_utc_ns) = requested
        .ok_or_else(|| Fail::Internal("functional known-at selector is missing".into()))?;
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    }
    // Fiscal-year expansion observes the calendar, so it follows the same
    // current authority check as the fold. Reuse native selector handling to
    // sort and deduplicate explicit periods and reject mixed year/period input.
    let selection = match selection {
        Some(selection) => selection,
        None => {
            if args.flag("--fiscal-year").is_some() {
                // Preserve the current source authority of a scenario whose
                // reader was issued after its fork. Calendar expansion still
                // reaches the complete replay, never a narrowed report scope.
                book.read_scope(capability.holder(), &capability)??;
                fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            }
            let periods = crate::cli::selected_periods(args, &book, &capability)?;
            if args.switch("--activity") {
                fa::TrialBalanceSelection::Activity(periods)
            } else {
                fa::TrialBalanceSelection::Periods(periods)
            }
        }
    };
    let reported_period = if view.is_some() {
        match &selection {
            fa::TrialBalanceSelection::Periods(periods)
            | fa::TrialBalanceSelection::Activity(periods)
                if periods.len() == 1 =>
            {
                Some(periods[0].clone())
            }
            _ => {
                return Err(usage(
                    "a functional restatement view reads one period as it was reported; select exactly one --period",
                    STOCK_USAGE,
                ));
            }
        }
    } else {
        None
    };
    if let (Some(view), Some(period)) = (&view, &reported_period) {
        // A reported coordinate comes from the same issuance/first-Lock law
        // used by native reports. Admit the period before observing its
        // issuance history, then let the functional reader independently
        // verify the historical carrying-value and Rate-document closure.
        book.read_scope(capability.holder(), &capability)??
            .admit_report(
                &fa::ReportSelection::FunctionalTrialBalance(selection.clone()),
                known_at,
            )??;
        let reported_at = crate::issuance::reported_known_at(&book, &capability, view, period)?;
        ctx.out.at_prefix(&book, reported_at);
        known_at = Some(reported_at);
    }
    let (report, certificate) = if certify {
        let certified = match requested_utc_ns {
            Some(instant) => {
                book.certify_functional_trial_balance_at_instant(&capability, selection, instant)??
            }
            None => book.certify_functional_trial_balance(&capability, selection, known_at)??,
        };
        ctx.out
            .time_selection(certified.certificate.time_selection.as_ref());
        let fa::ReportOutput::FunctionalTrialBalance(report) = certified.report else {
            return Err(Fail::Internal(
                "functional trial-balance certification returned another report kind".into(),
            ));
        };
        (*report, Some(certified.certificate))
    } else {
        (
            book.functional_trial_balance(&capability, selection, known_at)??,
            None,
        )
    };
    // Validate every displayed cell and amount before publishing retention or
    // emitting success. Replay uses the same presentation and historical names.
    let render_units = crate::cli::units_at_known_at(&book, report.known_at);
    let presentation = functional_presentation(&report, &render_units)?;
    let retained = certificate
        .as_ref()
        .map(|certificate| {
            notary::retain_report_certificate(&mut book, &ctx.files, args, certificate, &capability)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    ctx.out.at_prefix(&book, report.known_at);
    emit_functional_trial_balance(&ctx.out, &report, presentation, digest.as_deref());
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        notary::emit_report_certificate(&ctx.out, args, certificate, &bytes, &retained);
    }
    Ok(())
}

pub(crate) struct FunctionalPresentation {
    event: &'static str,
    effective: String,
    fields: Vec<(&'static str, Json)>,
    human: String,
}

fn functional_presentation(
    report: &fa::FunctionalTrialBalance,
    units: &UnitRegistry,
) -> Result<FunctionalPresentation, Fail> {
    let render = |amount| render_amount(Amount::new(report.base_unit, amount), units);
    let corrupt = || {
        Fail::Book(fa::BookError::Kernel(KernelError::Corrupt(
            "functional trial balance has an invalid selector, account, unit or total".into(),
        )))
    };
    let base = registered_unit_code(report.base_unit, units)?;
    let (event, effective, mut fields, heading) = match &report.selection {
        fa::TrialBalanceSelection::Activity(periods)
            if periods.len() == 1 && report.effective_through.is_none() =>
        {
            (
                "functional_trial_balance",
                format!("period:{}", periods[0]),
                vec![
                    ("scope", s("period_activity")),
                    ("period", s(&periods[0])),
                    ("periods", Json::Null),
                ],
                format!("functional period activity · {}", periods[0]),
            )
        }
        fa::TrialBalanceSelection::Activity(periods)
            if periods.len() > 1 && report.effective_through.is_none() =>
        {
            (
                "functional_trial_balance",
                format!("periods:{}", periods.join(",")),
                vec![
                    ("scope", s("selected_period_activity")),
                    ("period", Json::Null),
                    ("periods", Json::Arr(periods.iter().map(s).collect())),
                ],
                format!(
                    "functional selected-period activity · {}",
                    periods.join(", ")
                ),
            )
        }
        fa::TrialBalanceSelection::Periods(periods) if !periods.is_empty() => {
            let through = report.effective_through.ok_or_else(corrupt)?;
            (
                "functional_stock_balance",
                format!("through:{}", through.render()),
                vec![
                    ("scope", s("stock")),
                    ("effective_through", s(through.render())),
                ],
                format!("functional stock through {}", through.render()),
            )
        }
        fa::TrialBalanceSelection::AsOf(through) if report.effective_through == Some(*through) => (
            "functional_stock_balance",
            format!("through:{}", through.render()),
            vec![
                ("scope", s("stock")),
                ("effective_through", s(through.render())),
            ],
            format!("functional stock through {}", through.render()),
        ),
        _ => return Err(corrupt()),
    };
    let mut human = vec![format!(
        "{heading} · {base} · known at {}",
        report.known_at.0
    )];
    let mut column = |label: &str,
                      cells: &[fa::FunctionalTrialBalanceCell]|
     -> Result<(Json, Json, bool), Fail> {
        let mut rows = Vec::with_capacity(cells.len());
        let mut lines = Vec::with_capacity(cells.len());
        let (mut debits, mut credits) = (0i128, 0i128);
        for cell in cells {
            if cell.unit_id != report.base_unit.0 {
                return Err(corrupt());
            }
            let row = report.accounts.get(&cell.account).ok_or_else(corrupt)?;
            let account = &row.code;
            let net = cell.debits.checked_sub(cell.credits).ok_or_else(corrupt)?;
            debits = debits.checked_add(cell.debits).ok_or_else(corrupt)?;
            credits = credits.checked_add(cell.credits).ok_or_else(corrupt)?;
            rows.push(obj(vec![
                ("account", s(account)),
                ("account_ref", s(format!("{:032x}", cell.account.0))),
                ("entity", cell.entity.as_ref().map_or(Json::Null, s)),
                ("debits", s(render(cell.debits)?)),
                ("credits", s(render(cell.credits)?)),
                ("net", s(render(net)?)),
                ("entry_count", Json::Int(i128::from(cell.entry_count))),
            ]));
            let line = format!(
                "{label} {account}{} {}  debit {}  credit {}  net {}",
                cell.entity
                    .as_ref()
                    .map_or(String::new(), |entity| format!(" [{entity}]")),
                row.name,
                render(cell.debits)?,
                render(cell.credits)?,
                render(net)?
            );
            lines.push((account, &cell.entity, line));
        }
        // The cells stand in the order of account identities, which means
        // nothing to a reader.
        lines.sort();
        human.extend(lines.into_iter().map(|(_, _, line)| line));
        let totals = obj(vec![
            ("debits", s(render(debits)?)),
            ("credits", s(render(credits)?)),
            (
                "net",
                s(render(debits.checked_sub(credits).ok_or_else(corrupt)?)?),
            ),
        ]);
        Ok((Json::Arr(rows), totals, debits == credits))
    };
    let (rows, totals, balanced) = column("posted", &report.cells)?;
    let (pending_rows, pending_totals, pending_balanced) = column("pending", &report.pending)?;
    let quantities: Vec<_> = report
        .excluded_quantity_units
        .iter()
        .map(|(unit, legs)| (None, unit.as_str(), *legs))
        .collect();
    human.extend(crate::cli::excluded_quantities_note(&quantities, &base));
    fields.extend([
        (
            crate::cli::EXCLUDED_QUANTITY_UNITS,
            crate::cli::excluded_quantities_json(&quantities),
        ),
        ("base_unit", s(base)),
        ("known_at", Json::Int(i128::from(report.known_at.0))),
        (
            "watermark",
            report
                .watermark
                .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
        ),
        ("entries", Json::Int(i128::from(report.entries))),
        ("fold_digest", s(hex(&report.fold_digest))),
        ("rows", rows),
        ("pending_rows", pending_rows),
        ("totals", totals),
        ("pending_totals", pending_totals),
        ("balanced", Json::Bool(balanced)),
        ("pending_balanced", Json::Bool(pending_balanced)),
    ]);
    Ok(FunctionalPresentation {
        event,
        effective,
        fields,
        human: human.join("\n"),
    })
}

pub(crate) fn emit_functional_trial_balance(
    out: &Out,
    report: &fa::FunctionalTrialBalance,
    presentation: FunctionalPresentation,
    certificate: Option<&str>,
) {
    out.known_at(report.known_at);
    out.effective(presentation.effective);
    out.event_with_certificate(
        presentation.event,
        presentation.fields,
        &presentation.human,
        certificate,
    );
}

pub(crate) fn render_functional_trial_balance(
    out: &Out,
    book: &Book,
    report: &fa::FunctionalTrialBalance,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let units = crate::cli::units_at_known_at(book, report.known_at);
    let presentation = functional_presentation(report, &units)?;
    emit_functional_trial_balance(out, report, presentation, certificate);
    Ok(())
}

pub(crate) fn functional_dimension_presentation(
    report: &fa::FunctionalDimensionTrialBalance,
    units: &UnitRegistry,
) -> Result<FunctionalPresentation, Fail> {
    let mut presentation = functional_presentation(&report.trial_balance, units)?;
    presentation.event = "functional_dimension_trial_balance";
    match &report.trial_balance.selection {
        fa::TrialBalanceSelection::Activity(_) => {
            presentation.fields.push(("effective_through", Json::Null));
        }
        fa::TrialBalanceSelection::Periods(periods) if periods.len() == 1 => {
            presentation.fields.push(("period", s(&periods[0])));
            presentation.fields.push(("periods", Json::Null));
        }
        fa::TrialBalanceSelection::Periods(periods) => {
            presentation.fields.push(("period", Json::Null));
            presentation
                .fields
                .push(("periods", Json::Arr(periods.iter().map(s).collect())));
        }
        fa::TrialBalanceSelection::AsOf(_) => {
            presentation.fields.push(("period", Json::Null));
            presentation.fields.push(("periods", Json::Null));
        }
    }
    presentation.fields.push((
        "dimension",
        obj(vec![
            ("dimension", s(&report.dimension)),
            ("value", s(&report.value)),
            ("values", Json::Arr(report.values.iter().map(s).collect())),
        ]),
    ));
    presentation.human.push_str(&format!(
        "\ndimension {}={} (values: {}); only tagged legs are included",
        report.dimension,
        report.value,
        report.values.join(", "),
    ));
    Ok(presentation)
}

pub(crate) fn render_functional_dimension_trial_balance(
    out: &Out,
    book: &Book,
    report: &fa::FunctionalDimensionTrialBalance,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let units = crate::cli::units_at_known_at(book, report.trial_balance.known_at);
    let presentation = functional_dimension_presentation(report, &units)?;
    emit_functional_trial_balance(out, &report.trial_balance, presentation, certificate);
    Ok(())
}
