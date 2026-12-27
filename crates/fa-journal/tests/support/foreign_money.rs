//! Foreign money in test entries, valued at par. Included by path.
//!
//! A new entry in foreign money carries its value in the book's currency
//! (plan §5.2, FA-REF-222, fa-r8zg.32). A fixture whose subject is something
//! else states the day's quote here: the smallest unit of the foreign currency
//! is worth the smallest unit of the book's (a yen is a cent), so every amount
//! has an exact value. A test about rates names its own.

// Each including target uses the entry points it needs.
#![allow(dead_code)]

use std::collections::BTreeSet;

use asupersync::Cx;
use asupersync::cx::cap;
use asupersync::fs::Vfs;
use fa_journal::evidence::add_document;
use fa_journal::fx::{FxLawId, FxRateDocument, FxRatePurpose, FxRateTerms, value_proposal};
use fa_journal::genesis::read_book_spec;
use fa_journal::{BookContext, PostRequest, Posted};
use fa_model::{EntryClass, EntryPayload};
use fa_money::{ArithmeticBudget, BudgetLimits, RoundingLaw, UnitId, UnitKind, UnitRegistry};
use fgdb::Database;
use fgdb_types::context::PurposeContexts;

/// The registered grade of a document a person uploaded.
const HUMAN_UPLOAD: u8 = 3;

/// The day's quotes that value `proposal` at par under `SpotClose`. None when
/// it needs no value: it names no foreign money, already carries one, or
/// belongs to a class that is recorded without.
pub(crate) fn par_quotes(
    proposal: &EntryPayload,
    base_unit: UnitId,
    units: &UnitRegistry,
) -> Vec<FxRateDocument> {
    if proposal.base_totals.is_some()
        || matches!(
            proposal.class,
            EntryClass::REVERSAL | EntryClass::MIGRATION | EntryClass::RECLASSIFICATION
        )
    {
        return Vec::new();
    }
    let smallest = |id: UnitId| {
        let unit = units.get(id).expect("a registered unit");
        10_u128.pow(u32::from(unit.scale))
    };
    let foreign: BTreeSet<UnitId> = proposal
        .legs
        .iter()
        .map(|leg| leg.amount.unit)
        .filter(|id| {
            *id != base_unit
                && units
                    .get(*id)
                    .is_some_and(|unit| matches!(unit.kind, UnitKind::Currency { .. }))
        })
        .collect();
    foreign
        .into_iter()
        .map(|quote_unit| {
            FxRateDocument::new(
                FxRateTerms {
                    base_unit,
                    quote_unit,
                    rate_num: smallest(quote_unit),
                    rate_den: smallest(base_unit),
                    rounding: RoundingLaw::HalfEven,
                },
                proposal.effective_date,
                1_767_571_200_000_000_000,
                FxRatePurpose::SpotClose,
                "fixture quote at par",
            )
            .expect("a quote at par is a rate document")
        })
        .collect()
}

/// `units` with every currency but `own` as a quantity, which needs no value.
pub(crate) fn as_quantities(units: &UnitRegistry, own: UnitId) -> UnitRegistry {
    let mut quantities = UnitRegistry::empty();
    for (id, unit) in units.iter() {
        let mut unit = unit.clone();
        if id != own && matches!(unit.kind, UnitKind::Currency { .. }) {
            unit.kind = UnitKind::Commodity;
        }
        let kept = quantities.register(unit).expect("a registered unit");
        assert_eq!(kept, id, "every unit keeps its number");
    }
    quantities
}

/// Post foreign money without its value, which an older book may hold and the
/// kernel no longer records (FA-REF-222): for this one post the foreign
/// currencies are quantities. An account open to any currency admits no
/// quantity, so the fixture's accounts name the currency or admit any unit.
pub(crate) async fn post_unvalued<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    request: PostRequest,
) -> Posted {
    let own = read_book_spec(db)
        .expect("the book answers")
        .expect("a created book has its spec")
        .base_unit;
    let mut older = book.clone();
    older.units = as_quantities(&book.units, own);
    fa_journal::post(db, cx, &older, request)
        .await
        .expect("the book answers")
        .expect("an entry in quantities is admitted")
}

/// `proposal` with its foreign legs valued at par, the quotes retained in the
/// book as its evidence. Every other proposal comes back unchanged.
pub(crate) async fn at_par<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposal: EntryPayload,
) -> EntryPayload {
    let spec = read_book_spec(db)
        .expect("the book answers")
        .expect("a created book has its spec");
    let quotes = par_quotes(&proposal, spec.base_unit, &book.units);
    if quotes.is_empty() {
        return proposal;
    }
    for quote in &quotes {
        let document = quote
            .document(book.book_id, proposal.principal_ref, HUMAN_UPLOAD)
            .expect("the quote encodes");
        add_document(db, cx, book, &document)
            .await
            .expect("the book answers")
            .expect("the quote is retained");
    }
    let arithmetic = cx.query().with_restriction(|| {
        Cx::current()
            .expect("the query context is installed")
            .restrict::<cap::None>()
    });
    let mut budget = ArithmeticBudget::new(&arithmetic, BudgetLimits::uniform(1_000_000, 0), 4096);
    value_proposal(
        &mut budget,
        proposal,
        &spec,
        &book.units,
        FxLawId::SpotClose,
        &quotes,
    )
    .expect("a proposal at par is valued")
}
