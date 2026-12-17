//! Retained commodity quotes and native acquisition-lot remeasurement.
use std::num::NonZeroU128;

use fa_model::commodity::{CommodityRate, LOT_MARK_LAW, RATE_MIME};
use fa_model::{Oid, account_vid};
use fa_money::{Side, SignedRate, UnitRegistry};

use super::{required_string, strict_object};
use crate::args::Args;
use crate::cli::{
    Ctx, Fail, hex, parse_digest, parse_json, parse_vid, registered_unit_code, render_amount, usage,
};
use crate::fx_revaluation::options;
use crate::json::{Json, s};

const ADD: &str = "fa fx commodity rate add --from-json <quote.json|->";
const MARK: &str = "fa fx commodity remeasure --rate D:<commodity Rate oid>";

fn rate_input(doc: &Json, units: &UnitRegistry) -> Result<CommodityRate, Fail> {
    strict_object(
        doc,
        &[
            "account",
            "acquisition",
            "quantity_ordinal",
            "quantity_unit",
            "currency",
            "rate_num",
            "rate_den",
            "as_of",
            "retrieved_at_ns",
            "source",
        ],
        "commodity rate",
        ADD,
    )?;
    let field = |key| required_string(doc, key, "commodity rate", ADD);
    let number = |key| match doc.get(key) {
        Some(Json::Int(value)) => Ok(*value),
        _ => Err(usage(format!("commodity rate needs integer {key}"), ADD)),
    };
    let unit = |key| {
        let spelling = field(key)?;
        units
            .lookup(spelling)
            .ok_or_else(|| usage(format!("unknown {key} {spelling}"), ADD))
    };
    let numerator = field("rate_num")?
        .parse::<i128>()
        .map_err(|_| usage("rate_num must be a signed i128 decimal string", ADD))?;
    let denominator = field("rate_den")?
        .parse::<NonZeroU128>()
        .map_err(|_| usage("rate_den must be a positive u128 decimal string", ADD))?;
    let acquisition = field("acquisition")?;
    if acquisition.len() != 32 || !acquisition.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(usage("acquisition must be a 32-hex entry VID", ADD));
    }
    let rate = CommodityRate {
        account: field("account")?.to_owned(),
        acquisition: parse_vid(acquisition, "acquisition")?,
        quantity_ordinal: u16::try_from(number("quantity_ordinal")?)
            .map_err(|_| usage("invalid quantity_ordinal", ADD))?,
        quantity_unit: unit("quantity_unit")?,
        currency: unit("currency")?,
        price: SignedRate::new(numerator, denominator),
        as_of: fa_time::DateDay::parse(field("as_of")?).map_err(|e| usage(e.to_string(), ADD))?,
        retrieved_at_ns: u64::try_from(number("retrieved_at_ns")?)
            .map_err(|_| usage("invalid retrieved_at_ns", ADD))?,
        source: field("source")?.to_owned(),
    };
    rate.validate(units)
        .map_err(|e| usage(e.to_string(), ADD))?;
    Ok(rate)
}

pub(super) fn add(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(args, &["--from-json"], &[])?;
    let path = args.require("--from-json", "<quote.json|->")?;
    let cap = ctx.capability(args, &["post"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.preflight_intake(&cap, fa::IntakeAction::Upload)??;
        Ok(())
    })?;
    let rate = rate_input(
        &parse_json(path, &ctx.files.read_text(path)?)?,
        &book.context().units,
    )?;
    let added = book.upload_document(
        &cap,
        fa_journal::UploadRequest {
            kind: fa_journal::fx::RATE_DOCUMENT_KIND,
            mime: RATE_MIME.to_owned(),
            asserted_grade: None,
            bytes: rate.encode().map_err(|e| usage(e.to_string(), ADD))?,
        },
    )??;
    let oid = hex(&added.oid.0);
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "commodity_rate_added",
        vec![
            ("oid", s(&oid)),
            ("doc_commit", s(hex(&added.doc_commit))),
            ("recorded_at", Json::Int(i128::from(added.recorded_at.0))),
            ("already_recorded", Json::Bool(added.already_recorded)),
            ("rate_num", s(rate.price.numerator().to_string())),
            ("rate_den", s(rate.price.denominator().to_string())),
            ("as_of", s(rate.as_of.render())),
            (
                "currency",
                s(registered_unit_code(rate.currency, &book.context().units)?),
            ),
            (
                "quantity_unit",
                s(registered_unit_code(
                    rate.quantity_unit,
                    &book.context().units,
                )?),
            ),
        ],
        &format!(
            "Commodity Rate D:{oid} for lot {:032x}:{} as of {}",
            rate.acquisition.0, rate.quantity_ordinal, rate.as_of
        ),
    );
    Ok(())
}

pub(super) fn remeasure(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(args, &["--rate"], &[])?;
    let id = args
        .require("--rate", "D:<commodity Rate oid>")?
        .strip_prefix("D:")
        .ok_or_else(|| usage("--rate requires D:<commodity Rate oid>", MARK))?;
    let oid = Oid(parse_digest(id, "--rate")?);
    let cap = ctx.capability(args, &["read"])?;
    let who = cap.holder();
    let mut book = ctx.books.open_admitted(args, |book| {
        book.read_scope(who, &cap)??.admit_whole_book(None)??;
        Ok(())
    })?;
    let document = match book.read_document_for(&cap, &oid)?? {
        fa_journal::DocumentRead::Full(doc) => doc,
        fa_journal::DocumentRead::Redacted(_) => {
            return Err(Fail::Refusal(fa_journal::Refusal::new(
                fa_journal::refusal::code::CAPABILITY,
                fa_journal::refusal::exit::SAFETY,
                "commodity remeasurement requires the complete quote",
                "plan §9.6 (governed evidence)",
                "use authority permitted to read the complete commodity Rate",
            )));
        }
    };
    if document.kind != fa_journal::fx::RATE_DOCUMENT_KIND
        || document.mime != RATE_MIME
        || document.book_id != book.context().book_id
        || document.oid() != oid
    {
        return Err(usage(
            "the document must be this book's typed commodity Rate",
            MARK,
        ));
    }
    let rate = CommodityRate::decode(&document.bytes).map_err(|e| usage(e.to_string(), MARK))?;
    rate.validate(&book.context().units)
        .map_err(|e| usage(e.to_string(), MARK))?;
    book.prepare_report_history(who, &cap, None)??;
    let report = book.lots(
        &cap,
        account_vid(book.context().book_id, &rate.account),
        Some(rate.as_of),
        None,
    )??;
    if report.base_unit != rate.currency {
        return Err(usage(
            "quote currency differs from the book's functional currency",
            MARK,
        ));
    }
    let lot = report
        .lots
        .iter()
        .find(|lot| lot.entry == rate.acquisition && lot.qty_ordinal == rate.quantity_ordinal)
        .ok_or_else(|| {
            usage(
                "quoted acquisition lot is absent at the effective date",
                MARK,
            )
        })?;
    if lot.side != Side::Debit {
        return Err(usage(
            "commodity remeasurement needs a long acquisition lot",
            MARK,
        ));
    }
    let units = &book.context().units;
    let (value, delta) = rate
        .measure(lot.open_quantity, lot.open_cost, units)
        .map_err(|e| usage(e.to_string(), MARK))?;
    let render = |amount| render_amount(amount, units);
    let market = render(value)?;
    let difference = render(delta)?;
    ctx.out.at_book(&book)?;
    ctx.out.known_at(report.known_at);
    ctx.out.effective(format!("as-of:{}", rate.as_of));
    ctx.out.event(
        "commodity_lot_remeasured",
        vec![
            ("law", s(LOT_MARK_LAW)),
            ("law_version", Json::Int(1)),
            ("rate_oid", s(hex(&oid.0))),
            ("rate_commit", s(hex(&document.doc_commit()))),
            ("as_of", s(rate.as_of.render())),
            ("known_at", Json::Int(i128::from(report.known_at.0))),
            ("account", s(&rate.account)),
            ("acquisition", s(format!("{:032x}", lot.entry.0))),
            ("entry_digest", s(hex(&lot.entry_digest))),
            ("quantity_ordinal", Json::Int(i128::from(lot.qty_ordinal))),
            ("open_quantity", s(render(lot.open_quantity)?)),
            ("open_cost", s(render(lot.open_cost)?)),
            ("market_value", s(&market)),
            ("difference_from_cost", s(&difference)),
            ("rate_num", s(rate.price.numerator().to_string())),
            ("rate_den", s(rate.price.denominator().to_string())),
        ],
        &format!(
            "Lot {:032x}:{} market value {market}, difference from remaining cost {difference}",
            lot.entry.0, lot.qty_ordinal
        ),
    );
    Ok(())
}
