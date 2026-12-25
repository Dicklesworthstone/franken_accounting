//! Legal entities as the book's balancing dimension (plan §4.1 `LegalEntity`
//! / `Dimension`, §5.2, FA-INV-01 clause `per-entity`).
//!
//! A book declares its entities at genesis (`BookSpec.entities`). A leg names
//! its entity in its `dimension_set`, as the value of the book's legal-entity
//! dimension (`LEGAL_ENTITY_DIMENSION`, value `entity_value_vid(book, code)`)
//! — no separate entity field ("derive its entity from the leg's
//! authenticated dimensions", §5.2). With more than one declared entity the
//! dimension is mandatory on every leg; with one, a leg may omit it (it is
//! that entity); with none, no leg may name one. The balance law then holds
//! per `(unit, legal_entity)`: an entry balanced per unit but not per entity
//! is refused naming every unbalanced pair, and no leg is ever invented
//! across entities — cross-entity entries balance each entity through its
//! intercompany due-to/due-from accounts.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{EventSpec, LEGAL_ENTITY_DIMENSION, LegPayload, entity_value_vid, legal_entity_vid};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fgdb_types::VId;

use crate::genesis::BookSpec;
use crate::refusal::{KernelError, Refusal, Why, code, exit};

/// Why a leg's entity is not admissible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LegEntityError {
    /// A dimension that is neither the legal entity, the party nor a
    /// registered kind (`fa_model::DIMENSION_KINDS`).
    OtherDimension,
    Refused(Refusal),
}

/// The legal entity leg `leg` names, judged against `spec`: `Ok(None)` when
/// it names none (admissible only when the book declares at most one).
pub fn leg_entity(spec: &BookSpec, leg: &LegPayload) -> Option<String> {
    leg.dimension_set
        .iter()
        .find(|(d, _)| *d == LEGAL_ENTITY_DIMENSION)
        .and_then(|(_, v)| spec.entity_of(*v).map(|e| e.code.clone()))
}

/// The entity every leg belongs to (plan §5.2): a declared entity's code,
/// the book's single entity when a leg names none and exactly one is
/// declared, or `None` in a book that declares none. Refused: a dimension
/// that is not the legal entity, the party or a registered kind (not
/// implemented), an entity value the book has not declared (FA-REF-104), a
/// leg without an entity in a book that declares more than one (FA-REF-005).
pub(crate) fn leg_entities(
    spec: &BookSpec,
    legs: &[LegPayload],
) -> Result<Vec<Option<String>>, LegEntityError> {
    let codes: Vec<&str> = spec.entities.iter().map(|e| e.code.as_str()).collect();
    let mut out = Vec::with_capacity(legs.len());
    for (i, leg) in legs.iter().enumerate() {
        if leg.dimension_set.iter().any(|(d, _)| {
            *d != LEGAL_ENTITY_DIMENSION
                && *d != fa_model::PARTY_DIMENSION
                && fa_model::dimension_kind_of(*d).is_none()
        }) {
            return Err(LegEntityError::OtherDimension);
        }
        let named = leg
            .dimension_set
            .iter()
            .find(|(d, _)| *d == LEGAL_ENTITY_DIMENSION)
            .map(|(_, v)| *v);
        let entity = match named {
            Some(value) => match spec.entity_of(value) {
                Some(e) => Some(e.code.clone()),
                None => {
                    return Err(LegEntityError::Refused(Refusal::new(
                        code::ENTITY_UNDECLARED,
                        exit::REFUSAL,
                        if codes.is_empty() {
                            format!(
                                "leg {i} names a legal entity, but this book declares no legal entities"
                            )
                        } else {
                            format!(
                                "leg {i} names a legal entity, which is none of this book's entities ({})",
                                codes.join(", ")
                            )
                        },
                        "plan §4.1 (Book.entities: a leg posts for a declared legal entity)",
                        "name one of the book's declared entities (fa book info --json lists them); a new entity is declared at genesis",
                    )
                    .at("leg", i)
                    .at_missing("entity", value, "a legal entity")
                    .or_field_change(
                        format!("legs[{i}].entity"),
                        codes.iter().map(|c| (*c).to_string()).collect(),
                    )));
                }
            },
            None if codes.len() > 1 => {
                return Err(LegEntityError::Refused(Refusal::new(
                    code::DIMENSION_MISSING,
                    exit::REFUSAL,
                    format!(
                        "leg {i} names no legal entity; this book declares {} ({}), so every leg carries one",
                        codes.len(),
                        codes.join(", ")
                    ),
                    "plan §4.1, §5.2 (legal_entity is a mandatory balancing dimension in a multi-entity book; FA-INV-01 per-entity)",
                    format!(
                        "name the company in the intent's or the leg's `entity` field, or with --entity on a command that takes flags: one of {}",
                        codes.join(", ")
                    ),
                )
                .at("leg", i)
                .at("dimension", fa_model::LEGAL_ENTITY_DIMENSION_CODE)
                .because(Why::Law("FA-INV-01.dimensions".to_string()))
                .or_field_change(
                    format!("legs[{i}].entity"),
                    codes.iter().map(|c| (*c).to_string()).collect(),
                )));
            }
            None => codes.first().map(|c| (*c).to_string()),
        };
        out.push(entity);
    }
    Ok(out)
}

/// The legal entity a numbered document belongs to (bead fa-r8zg.38), so that
/// one document has one identity however it was typed: the entity its legs
/// name, or the book's only declared entity when they name none, or `None` in
/// a book that declares none. A document whose legs belong to several
/// entities has no single owner of its number, so the caller names it, and a
/// name that none of the legs carries is refused.
pub fn document_entity(
    spec: &BookSpec,
    legs: &[LegPayload],
    named: Option<&str>,
) -> Result<Option<String>, Refusal> {
    const LAW: &str = "plan §4.1 (LegalEntity); fa-r8zg.38 (a document number belongs to one legal entity, the one its legs post for)";
    let resolved = leg_entities(spec, legs).map_err(|error| match error {
        LegEntityError::Refused(refusal) => refusal,
        LegEntityError::OtherDimension => Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "a leg of this document carries a dimension that is not registered",
            LAW,
            "name only registered dimensions on the document's legs (fa dimension list)",
        ),
    })?;
    let carried: BTreeSet<Option<String>> = resolved.into_iter().collect();
    let codes: Vec<&str> = carried.iter().flatten().map(String::as_str).collect();
    match named {
        Some(code) if codes.contains(&code) => Ok(Some(code.to_string())),
        Some(code) => Err(Refusal::new(
            code::ENTITY_UNDECLARED,
            exit::REFUSAL,
            if codes.is_empty() {
                format!(
                    "the document names legal entity `{code}`, but this book declares no legal entities"
                )
            } else {
                format!(
                    "the document names legal entity `{code}`, but its legs post for {}",
                    codes.join(", ")
                )
            },
            LAW,
            "name the entity on every leg of the document, or leave it out of `document`: it is then taken from the legs",
        )),
        None if codes.len() > 1 => Err(Refusal::new(
            code::DIMENSION_MISSING,
            exit::REFUSAL,
            format!(
                "the legs of this document post for {} legal entities ({}), so its number has no single owner",
                codes.len(),
                codes.join(", ")
            ),
            LAW,
            format!(
                "name the entity whose document this is: `document.entity`, one of {}",
                codes.join(", ")
            ),
        )
        .or_field_change(
            "document.entity".to_string(),
            codes.iter().map(|code| (*code).to_string()).collect(),
        )),
        None => Ok(codes.first().map(|code| (*code).to_string())),
    }
}

const EVENT_LAW: &str = "plan §4.1 (LegalEntity; an Event names its agents), §10.3 (a rule's entry posts for the company its event names); FA-INV-01 per-entity";

/// The participant that says an event happened to the book's company `code`
/// (bead fa-ghl7): that legal entity itself, which the book declared.
pub fn event_participant(spec: &BookSpec, code: &str) -> Result<VId, Refusal> {
    let codes: Vec<&str> = spec.entities.iter().map(|e| e.code.as_str()).collect();
    if codes.contains(&code) {
        return Ok(legal_entity_vid(spec.book_id, code));
    }
    Err(if codes.is_empty() {
        Refusal::new(
            code::ENTITY_UNDECLARED,
            exit::REFUSAL,
            format!(
                "the event names legal entity `{code}`, but this book declares no legal entities"
            ),
            EVENT_LAW,
            "record the event without a legal entity: the whole book is one company",
        )
    } else {
        Refusal::new(
            code::ENTITY_UNDECLARED,
            exit::REFUSAL,
            format!(
                "the event names legal entity `{code}`, which is none of this book's entities ({})",
                codes.join(", ")
            ),
            EVENT_LAW,
            format!(
                "name the company the event happened to, one of {}",
                codes.join(", ")
            ),
        )
        .or_field_change(
            "entity",
            codes.iter().map(|code| (*code).to_string()).collect(),
        )
    })
}

/// The legal entity every leg of an entry derived from `event` posts for, as
/// a leg's dimension value (bead fa-ghl7): the one declared company the event
/// names. `None` in a book of at most one company, whose legs need not name
/// it. An event that names no company of the book, or several, is refused:
/// which one it happened to is a fact, and no rule may choose it.
pub fn event_posting_entity(spec: &BookSpec, event: &EventSpec) -> Result<Option<VId>, Refusal> {
    if spec.entities.len() < 2 {
        return Ok(None);
    }
    let named: Vec<&str> = spec
        .entities
        .iter()
        .map(|entity| entity.code.as_str())
        .filter(|code| {
            event
                .participants
                .contains(&legal_entity_vid(spec.book_id, code))
        })
        .collect();
    if let [only] = named[..] {
        return Ok(Some(entity_value_vid(spec.book_id, only)));
    }
    let codes: Vec<&str> = spec.entities.iter().map(|e| e.code.as_str()).collect();
    Err(Refusal::new(
        code::CANON_RULE,
        exit::REFUSAL,
        if named.is_empty() {
            format!(
                "event {} does not say which of this book's companies it happened to ({}), so no rule can post it",
                event.code,
                codes.join(", ")
            )
        } else {
            format!(
                "event {} names {} of this book's companies ({}), and a rule's entry posts for one",
                event.code,
                named.len(),
                named.join(", ")
            )
        },
        EVENT_LAW,
        format!(
            "record the event under a new code with the one company it happened to: `fa event record --code <new code> --kind {} --occurred-on {} --entity <{}> --evidence <oid>`; an entry between two companies is posted with `fa post --intent <file>`",
            event.kind.name(),
            event.occurred_on.render(),
            codes.join("|")
        ),
    ))
}

/// The per-`(unit, entity)` balance law (FA-INV-01 `per-entity`): `Ok(None)`
/// when every pair balances, else the refusal naming every unbalanced pair
/// at unit scale. Called after the per-unit law, so a refusal here is an
/// entry balanced per unit but not per entity.
pub(crate) fn per_entity_refusal(
    legs: &[LegPayload],
    entities: &[Option<String>],
    units: &UnitRegistry,
) -> Result<Option<Refusal>, KernelError> {
    let mut totals: BTreeMap<(u32, Option<&str>), (i128, i128)> = BTreeMap::new();
    for (leg, entity) in legs.iter().zip(entities) {
        let slot = totals
            .entry((leg.amount.unit.0, entity.as_deref()))
            .or_insert((0, 0));
        let side = match leg.side {
            Side::Debit => &mut slot.0,
            Side::Credit => &mut slot.1,
        };
        *side = side
            .checked_add(leg.amount.mantissa)
            .ok_or_else(|| KernelError::Corrupt("per-entity totals overflow".into()))?;
    }
    let show = |unit: u32, m: i128| {
        if units.get(UnitId(unit)).is_some() {
            Amount::new(UnitId(unit), m).render(units)
        } else {
            format!("{m} (mantissa of unregistered unit {unit})")
        }
    };
    let mut lines = Vec::new();
    let mut named = Vec::new();
    for ((unit, entity), (d, c)) in &totals {
        if d == c {
            continue;
        }
        let gap = d
            .checked_sub(*c)
            .map(i128::unsigned_abs)
            .and_then(|g| i128::try_from(g).ok())
            .ok_or_else(|| KernelError::Corrupt("per-entity gap overflow".into()))?;
        let who = entity.unwrap_or("(the book)");
        named.push(who.to_string());
        lines.push(format!(
            "entity `{who}`: debits {} ≠ credits {} (difference {})",
            show(*unit, *d),
            show(*unit, *c),
            show(*unit, gap)
        ));
    }
    if lines.is_empty() {
        return Ok(None);
    }
    named.dedup();
    Ok(Some(Refusal::new(
        code::UNBALANCED,
        exit::REFUSAL,
        format!(
            "the entry balances per unit but not per legal entity: {}",
            lines.join("; ")
        ),
        "FA-INV-01 per-entity balance law (plan §5.2)",
        format!(
            "balance each entity on its own through its intercompany due-to/due-from accounts between {}; the kernel never invents a leg across entities",
            named.join(" and ")
        ),
    )
    .at("entities", named.join(", "))
    .because(Why::Law("FA-INV-01.per-entity".to_string()))))
}
