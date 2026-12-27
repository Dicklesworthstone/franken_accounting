//! Dimension membership reconstructed from authenticated SchemaControl records.
//!
//! A declaration fixes a value's parent for its lifetime. Closing a value only
//! shortens its posting-validity window: closed and future-effective descendants
//! remain part of the historical rollup, matching the native tagged fold. The
//! caller applies controls only through the report's recorded-time frontier.
//!
//! This module reconstructs report selection; it does not prove that every
//! posting satisfied dimension requirements or effectivity at admission.

use std::collections::{BTreeMap, BTreeSet};

use super::{ReportError, failed, text};
use crate::blake3::hash_parts;
use crate::codec::{Reader, Reason, Writer};
use crate::envelope::{MAX_ENVELOPE_LIST, MAX_RECORD_BYTES, skip_erasable};

const VALUE_FORMAT: &[u8] = b"fa:dimension-value:v1";
const CLOSE_FORMAT: &[u8] = b"fa:dimension-close:v1";
const MAX_CODE_BYTES: usize = 64;
const MAX_NAME_BYTES: usize = 256;
const MAX_DIMENSIONS_PER_LEG: usize = 64;
const MAX_SETTLES_PER_LEG: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Selection {
    pub dimension: String,
    pub value: String,
}

/// The requested dimension and every selected value, independently rebuilt
/// from the complete authenticated control history at the report coordinate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDimensionSelection {
    pub dimension: String,
    pub value: String,
    /// The requested value and its descendants, in strictly ascending order.
    /// A closed value remains included so its historical postings are retained.
    pub values: Vec<String>,
}

struct Value {
    name: String,
    parent: Option<String>,
    valid_from: Option<i32>,
    valid_to: Option<i32>,
}

/// One authenticated registered dimension value as declared and closed through
/// a report or fork frontier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DeclaredValue<'a> {
    pub dimension_id: u32,
    pub dimension: &'a str,
    pub code: &'a str,
    pub name: &'a str,
    pub value_vid: u128,
    pub parent: Option<&'a str>,
    pub valid_from: Option<i32>,
    pub valid_to: Option<i32>,
}

#[derive(Default)]
pub(super) struct History {
    book: Option<[u8; 16]>,
    values: BTreeMap<String, BTreeMap<String, Value>>,
    identities: BTreeMap<u128, u32>,
}

/// How a leg dimension behaves when nominal (revenue/expense) accounts close
/// at year-end (plan §7.5, bead `fa-r8zg.31`).
///
/// Mirrors `fa_model::ids::DimensionClosingTreatment` without adding any
/// dependency to `fa-verify`. Every registered dimension explicitly declares
/// its treatment (no default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DimensionClosingTreatment {
    BalancingScope,
    ClosesWithAccount,
    PreservedFromVersion3,
    ClosesWithAccountFromVersion4,
}

impl DimensionClosingTreatment {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::BalancingScope => "balancing_scope",
            Self::ClosesWithAccount => "closes_with_account",
            Self::PreservedFromVersion3 => "preserved_from_v3",
            Self::ClosesWithAccountFromVersion4 => "closes_with_account_from_v4",
        }
    }
}

/// One row of the single registered dimension table for offline verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RegisteredDimension {
    pub id: u32,
    pub code: &'static str,
    pub closing_treatment: DimensionClosingTreatment,
}

/// Complete registered leg-dimension table, matching `fa_model::DIMENSION_KINDS`
/// plus `legal_entity` (id 1) and `party` (id 12), in strictly ascending id order.
pub(crate) const REGISTERED_DIMENSIONS: [RegisteredDimension; 15] = [
    RegisteredDimension {
        id: 1,
        code: "legal_entity",
        closing_treatment: DimensionClosingTreatment::BalancingScope,
    },
    RegisteredDimension {
        id: 2,
        code: "cost_center",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 3,
        code: "department",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 4,
        code: "project",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 5,
        code: "product",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 6,
        code: "region",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 7,
        code: "fund",
        closing_treatment: DimensionClosingTreatment::PreservedFromVersion3,
    },
    RegisteredDimension {
        id: 8,
        code: "grant",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 9,
        code: "segment",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 12,
        code: "party",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccountFromVersion4,
    },
    RegisteredDimension {
        id: 13,
        code: "site",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 14,
        code: "cell",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 15,
        code: "route",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 16,
        code: "contract",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
    RegisteredDimension {
        id: 17,
        code: "vintage",
        closing_treatment: DimensionClosingTreatment::ClosesWithAccount,
    },
];

pub(crate) const fn dimension_closing_treatment(id: u32) -> Option<DimensionClosingTreatment> {
    let mut index = 0;
    while index < REGISTERED_DIMENSIONS.len() {
        let row = REGISTERED_DIMENSIONS[index];
        if row.id == id {
            return Some(row.closing_treatment);
        }
        index += 1;
    }
    None
}

/// The registered dimension identifiers (`DIMENSION_KINDS`), independently
/// derived from `REGISTERED_DIMENSIONS`. Legal entity (1) and party (12) are
/// separate report selectors.
pub(super) fn dimension_id(code: &str) -> Option<u32> {
    REGISTERED_DIMENSIONS
        .iter()
        .find(|row| row.id != 1 && row.id != 12 && row.code == code)
        .map(|row| row.id)
}

pub(super) fn dimension_code(id: u32) -> Option<&'static str> {
    REGISTERED_DIMENSIONS
        .iter()
        .find(|row| row.id != 1 && row.id != 12 && row.id == id)
        .map(|row| row.code)
}

pub(super) fn selector_dimension_id(code: &str) -> Option<u32> {
    REGISTERED_DIMENSIONS
        .iter()
        .find(|row| row.id != 1 && row.code == code)
        .map(|row| row.id)
}

fn code<'a>(r: &mut Reader<'a>, field: &'static str) -> Result<&'a str, ReportError> {
    let value = text(r, MAX_CODE_BYTES, field)?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(failed(
            "dimension_history",
            format!("{field} must be nonempty printable ASCII without spaces"),
        ));
    }
    Ok(value)
}

impl History {
    /// Apply a journaled declaration (17), close (19), or party declaration (5).
    /// Other schema controls do not define hierarchy/party membership and are
    /// left to their own verifier.
    pub(super) fn apply(
        &mut self,
        kind: u16,
        body: &[u8],
        book: &[u8; 16],
    ) -> Result<(), ReportError> {
        if !matches!(kind, 5 | 17 | 19) {
            return Ok(());
        }
        if self.book.is_some_and(|known| known != *book) {
            return Err(failed(
                "dimension_history",
                "dimension controls cross book namespaces",
            ));
        }
        if kind == 5 {
            let party_code = super::native_subledger::party_code(body)?;
            let identity = value_vid(book, "party", &party_code);
            if self.identities.insert(identity, 12).is_some() {
                return Err(failed(
                    "dimension_history",
                    "party declarations share a derived dimension identity",
                ));
            }
            self.values.entry("party".to_string()).or_default().insert(
                party_code,
                Value {
                    name: String::new(),
                    parent: None,
                    valid_from: None,
                    valid_to: None,
                },
            );
            self.book = Some(*book);
            return Ok(());
        }
        let mut r = Reader::new(body);
        if kind == 17 {
            if r.fixed::<{ VALUE_FORMAT.len() }>("dimension.format")?
                .as_slice()
                != VALUE_FORMAT
            {
                return Err(failed(
                    "dimension_history",
                    "unknown value declaration format",
                ));
            }
            let dimension = code(&mut r, "dimension.kind")?.to_string();
            let value = code(&mut r, "dimension.code")?.to_string();
            let name = text(&mut r, MAX_NAME_BYTES, "dimension.name")?.to_string();
            if dimension_id(&dimension).is_none() || name.trim().is_empty() {
                return Err(failed(
                    "dimension_history",
                    "a value requires a registered dimension and a nonblank name",
                ));
            }
            let parent = if r.present("dimension.parent")? {
                Some(code(&mut r, "dimension.parent")?.to_string())
            } else {
                None
            };
            let valid_from = if r.present("dimension.valid_from")? {
                Some(r.i32("dimension.valid_from")?)
            } else {
                None
            };
            let valid_to = if r.present("dimension.valid_to")? {
                Some(r.i32("dimension.valid_to")?)
            } else {
                None
            };
            r.finish("dimension declaration")?;
            if parent.as_deref() == Some(value.as_str())
                || matches!((valid_from, valid_to), (Some(from), Some(to)) if from >= to)
            {
                return Err(failed(
                    "dimension_history",
                    "a value cannot parent itself or have an empty validity window",
                ));
            }
            let values = self.values.get(&dimension);
            if values.is_some_and(|known| known.contains_key(&value)) {
                return Err(failed(
                    "dimension_history",
                    "a dimension value is declared more than once",
                ));
            }
            if parent
                .as_ref()
                .is_some_and(|parent| values.is_none_or(|known| !known.contains_key(parent)))
            {
                return Err(failed(
                    "dimension_history",
                    "a parent must already be declared in the same dimension",
                ));
            }
            let id = dimension_id(&dimension)
                .ok_or_else(|| failed("dimension_history", "unknown declared dimension"))?;
            let identity = value_vid(book, &dimension, &value);
            if self.identities.insert(identity, id).is_some() {
                return Err(failed(
                    "dimension_history",
                    "dimension declarations share a derived identity",
                ));
            }
            self.values.entry(dimension).or_default().insert(
                value,
                Value {
                    name,
                    parent,
                    valid_from,
                    valid_to,
                },
            );
            self.book = Some(*book);
        } else {
            if r.fixed::<{ CLOSE_FORMAT.len() }>("dimension.close_format")?
                .as_slice()
                != CLOSE_FORMAT
            {
                return Err(failed(
                    "dimension_history",
                    "unknown dimension close format",
                ));
            }
            let dimension = code(&mut r, "dimension.close_kind")?;
            let value = code(&mut r, "dimension.close_code")?;
            let closed_on = r.i32("dimension.closed_on")?;
            r.finish("dimension close")?;
            let current = self
                .values
                .get_mut(dimension)
                .and_then(|values| values.get_mut(value))
                .ok_or_else(|| failed("dimension_history", "a close names an undeclared value"))?;
            if current.valid_from.is_some_and(|from| closed_on <= from)
                || current.valid_to.is_some_and(|to| closed_on > to)
            {
                return Err(failed(
                    "dimension_history",
                    "a close cannot empty or extend a value's validity window",
                ));
            }
            current.valid_to = Some(closed_on);
        }
        Ok(())
    }

    /// The selection a report folds. A company (fa-ci14) is declared by the
    /// book's genesis, which no journal control repeats. The verifier takes
    /// the companies from the certificate-bound Book parameters, which only
    /// the functional transport carries. It does not prove them against the
    /// genesis registration (`BOOK_PARAMETERS_SOURCE`); it refuses a leg
    /// that names a company they do not declare.
    pub(super) fn selection(
        &mut self,
        book: &[u8; 16],
        selection: &Selection,
        parameters: Option<&[u8]>,
    ) -> Result<VerifiedDimensionSelection, ReportError> {
        if selection.dimension == "legal_entity" {
            let parameters = parameters.ok_or_else(|| {
                failed(
                    "supported_report",
                    "a company selection is verified against the Book parameters, which only the functional report bundle carries",
                )
            })?;
            let parameters = super::functional::BookParameters::read(parameters, book)?;
            self.declare_companies(book, &parameters.entities)?;
        }
        self.select(selection)
    }

    /// A company selection needs at least two companies: with one, a leg
    /// may name none.
    fn declare_companies(
        &mut self,
        book: &[u8; 16],
        entities: &BTreeMap<u128, String>,
    ) -> Result<(), ReportError> {
        if entities.len() < 2 {
            return Err(failed(
                "dimension_history",
                "a company selection requires a book that declares several companies",
            ));
        }
        if self.book.is_some_and(|known| known != *book) {
            return Err(failed(
                "dimension_history",
                "dimension controls cross book namespaces",
            ));
        }
        for (identity, code) in entities {
            if *identity != value_vid(book, "legal_entity", code)
                || self.identities.insert(*identity, 1).is_some()
            {
                return Err(failed(
                    "dimension_history",
                    "a company's identity is not its derived dimension value, or another value holds it",
                ));
            }
            self.values
                .entry("legal_entity".to_string())
                .or_default()
                .insert(
                    code.clone(),
                    Value {
                        name: String::new(),
                        parent: None,
                        valid_from: None,
                        valid_to: None,
                    },
                );
        }
        self.book = Some(*book);
        Ok(())
    }

    fn select(&self, selection: &Selection) -> Result<VerifiedDimensionSelection, ReportError> {
        let values = self.values.get(&selection.dimension).ok_or_else(|| {
            failed(
                "dimension_history",
                "the requested dimension has no declared values",
            )
        })?;
        if !values.contains_key(&selection.value) {
            return Err(failed(
                "dimension_history",
                "the requested value is not declared at the report coordinate",
            ));
        }
        let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (value, declaration) in values {
            if let Some(parent) = &declaration.parent {
                children.entry(parent).or_default().push(value);
            }
        }
        let mut included = BTreeSet::new();
        let mut pending = vec![selection.value.as_str()];
        while let Some(value) = pending.pop() {
            if included.insert(value)
                && let Some(descendants) = children.get(value)
            {
                pending.extend(descendants.iter().copied());
            }
        }
        Ok(VerifiedDimensionSelection {
            dimension: selection.dimension.clone(),
            value: selection.value.clone(),
            values: included.into_iter().map(str::to_string).collect(),
        })
    }

    pub(super) fn has_dimension(&self, dimension: &str) -> bool {
        self.values
            .get(dimension)
            .is_some_and(|values| !values.is_empty())
    }

    pub(super) fn has_value(&self, dimension: &str, code: &str) -> bool {
        self.values
            .get(dimension)
            .is_some_and(|values| values.contains_key(code))
    }

    /// All declared registered values at this frontier, strictly ordered by
    /// `(dimension_id, code)`.
    pub(super) fn declared_values(&self, book: &[u8; 16]) -> Vec<DeclaredValue<'_>> {
        let mut out = Vec::new();
        for (dimension, values) in &self.values {
            let Some(id) = dimension_id(dimension) else {
                continue;
            };
            for (code, value) in values {
                out.push(DeclaredValue {
                    dimension_id: id,
                    dimension: dimension.as_str(),
                    code: code.as_str(),
                    name: value.name.as_str(),
                    value_vid: value_vid(book, dimension, code),
                    parent: value.parent.as_deref(),
                    valid_from: value.valid_from,
                    valid_to: value.valid_to,
                });
            }
        }
        out.sort_by(|a, b| (a.dimension_id, a.code).cmp(&(b.dimension_id, b.code)));
        out
    }
}

pub(super) fn value_vid(book: &[u8; 16], dimension: &str, value: &str) -> u128 {
    let mut framed = Writer::default();
    framed
        .bytes(book)
        .bytes(dimension.as_bytes())
        .bytes(value.as_bytes());
    let digest = hash_parts(b"fa:vid:dimension-value:v1", &[&framed.buf]);
    let mut low = [0; 16];
    low.copy_from_slice(&digest[..16]);
    u128::from_le_bytes(low)
}

/// Resolve the authenticated value hierarchy once per report. Reusing these
/// identities avoids deriving every descendant again for every journal entry.
pub(super) struct LegFilter<'a> {
    book: [u8; 16],
    dimension: u32,
    values: BTreeSet<u128>,
    declared: &'a BTreeMap<u128, u32>,
}

impl<'a> LegFilter<'a> {
    pub(super) fn new(
        book: &[u8; 16],
        selection: &VerifiedDimensionSelection,
        history: &'a History,
    ) -> Result<Self, ReportError> {
        // A report also selects a company (1), whose values the Book
        // parameters declare (`History::declare_companies`, fa-ci14).
        let dimension = if selection.dimension == "legal_entity" {
            Some(1)
        } else {
            selector_dimension_id(&selection.dimension)
        }
        .ok_or_else(|| failed("dimension_history", "unknown selected dimension"))?;
        let values = selection
            .values
            .iter()
            .map(|value| value_vid(book, &selection.dimension, value))
            .collect();
        Ok(Self {
            book: *book,
            dimension,
            values,
            declared: &history.identities,
        })
    }

    /// Bind a projected functional fold to the independently reconstructed
    /// dimension kind and complete descendant identity set. Code order and
    /// identity order are distinct; this commitment uses sorted identities.
    pub(super) fn functional_digest(&self, inner: &[u8; 32]) -> [u8; 32] {
        let mut w = Writer::default();
        w.fixed(inner).u32(self.dimension).count(self.values.len());
        for value in &self.values {
            w.u128(*value);
        }
        hash_parts(b"fa:register-functional-dimension:v1", &[&w.buf])
    }
}

/// A mask in canonical payload leg order. The caller has authenticated the
/// complete proposal and independently decoded its monetary legs; neither
/// projection mirrors nor the report's claimed output supplies these tags.
pub(super) fn selected_legs(
    proposal: &[u8],
    filter: &LegFilter<'_>,
) -> Result<Vec<bool>, ReportError> {
    let mut r = Reader::new(proposal);
    let major = r.u16("entry.schema_major")?;
    if !matches!(
        major,
        crate::envelope::ENTRY_SCHEMA_MAJOR_V1 | crate::envelope::ENTRY_SCHEMA_MAJOR_V2
    ) {
        return Err(failed("dimension_tags", "unsupported entry schema major"));
    }
    r.u16("entry.schema_minor")?;
    if r.fixed::<16>("entry.book")? != filter.book {
        return Err(failed(
            "dimension_tags",
            "entry tags belong to another book",
        ));
    }
    r.fixed::<16>("entry.branch")?;
    r.u16("entry.class")?;
    crate::envelope::read_entry_effective_date(&mut r, major, "entry.effective")?;
    if r.present("entry.document_date")? {
        r.i32("entry.document_date")?;
    }
    skip_erasable(&mut r, "entry.description")?;
    if r.present("entry.period")? {
        r.bytes(MAX_RECORD_BYTES, "entry.calendar")?;
        r.bytes(MAX_RECORD_BYTES, "entry.period")?;
    }
    let count = r.count(MAX_ENVELOPE_LIST, 47, "entry.legs")?;
    let mut mask = Vec::with_capacity(count);
    for _ in 0..count {
        let side = r.u8("leg.side")?;
        if side > 1 {
            return Err(r.error("leg.side", Reason::BadTag(side)).into());
        }
        r.u128("leg.account")?;
        r.fixed::<20>("leg.amount")?;
        if r.present("leg.base_amount")? {
            r.fixed::<20>("leg.base_amount")?;
        }
        let count = r.count(MAX_DIMENSIONS_PER_LEG, 20, "leg.dimension_set")?;
        let mut previous = None;
        let mut matches = false;
        for _ in 0..count {
            let kind = r.u32("dimension.id")?;
            let value = r.u128("dimension.value")?;
            if previous.is_some_and(|previous| previous >= kind) {
                return Err(r.error("leg.dimension_set", Reason::Unsorted).into());
            }
            previous = Some(kind);
            // A registered-kind tag must name a value declared in this
            // authenticated book and dimension, even when it is outside the
            // selected subtree. Otherwise a forged tag could disappear into
            // an apparently empty filtered report. Entity and party tags
            // belong to their separate metadata profiles.
            if matches!(kind, 2..=9 | 13..=17)
                || (kind == 12 && filter.dimension == 12)
                || (kind == 1 && filter.dimension == 1)
            {
                if filter.declared.get(&value) != Some(&kind) {
                    return Err(failed(
                        "dimension_tags",
                        "a dimension tag lacks a matching authenticated declaration",
                    ));
                }
            } else if !matches!(kind, 1 | 12) {
                return Err(failed("dimension_tags", "unsupported dimension identifier"));
            }
            matches |= kind == filter.dimension && filter.values.contains(&value);
        }
        mask.push(matches);
        if r.present("leg.memo")? {
            skip_erasable(&mut r, "leg.memo")?;
        }
        let count = r.count(MAX_SETTLES_PER_LEG, 70, "leg.settles")?;
        for _ in 0..count {
            r.fixed::<70>("leg.settles")?;
        }
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOK: [u8; 16] = [3; 16];

    fn declaration(
        dimension: &str,
        value: &str,
        parent: Option<&str>,
        from: Option<i32>,
        to: Option<i32>,
    ) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(VALUE_FORMAT)
            .bytes(dimension.as_bytes())
            .bytes(value.as_bytes())
            .bytes(value.as_bytes())
            .u8(u8::from(parent.is_some()));
        if let Some(parent) = parent {
            w.bytes(parent.as_bytes());
        }
        for day in [from, to] {
            w.u8(u8::from(day.is_some()));
            if let Some(day) = day {
                w.i32(day);
            }
        }
        w.buf
    }

    fn close(value: &str, day: i32) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(CLOSE_FORMAT)
            .bytes(b"cost_center")
            .bytes(value.as_bytes())
            .i32(day);
        w.buf
    }

    #[test]
    fn validity_windows_do_not_erase_historical_descendants() {
        let mut history = History::default();
        for (value, parent, from, to) in [
            ("root", None, None, None),
            ("future", Some("root"), Some(100), None),
            ("closed", Some("root"), Some(0), Some(20)),
            ("grandchild", Some("closed"), None, None),
        ] {
            history
                .apply(
                    17,
                    &declaration("cost_center", value, parent, from, to),
                    &BOOK,
                )
                .unwrap();
        }
        history.apply(19, &close("closed", 10), &BOOK).unwrap();
        let selected = history
            .select(&Selection {
                dimension: "cost_center".into(),
                value: "root".into(),
            })
            .unwrap();
        assert_eq!(selected.values, ["closed", "future", "grandchild", "root"]);
    }

    #[test]
    fn close_windows_are_nonempty_and_never_extend() {
        let mut history = History::default();
        history
            .apply(
                17,
                &declaration("cost_center", "root", None, Some(10), Some(30)),
                &BOOK,
            )
            .unwrap();
        for day in [10, 9, 31] {
            assert_eq!(
                history
                    .apply(19, &close("root", day), &BOOK)
                    .unwrap_err()
                    .predicate,
                "dimension_history",
            );
        }
        history.apply(19, &close("root", 20), &BOOK).unwrap();
        assert!(history.apply(19, &close("root", 21), &BOOK).is_err());
        history.apply(19, &close("root", 19), &BOOK).unwrap();
    }

    #[test]
    fn declarations_require_valid_identity_hierarchy_and_windows() {
        for body in [
            declaration("legal_entity", "root", None, None, None),
            declaration("cost_center", "has space", None, None, None),
            declaration("cost_center", "root", Some("root"), None, None),
            declaration("cost_center", "root", Some("missing"), None, None),
            declaration("cost_center", "root", None, Some(5), Some(5)),
            declaration("cost_center", "root", None, Some(6), Some(5)),
        ] {
            assert_eq!(
                History::default()
                    .apply(17, &body, &BOOK)
                    .unwrap_err()
                    .predicate,
                "dimension_history",
            );
        }
        let mut history = History::default();
        let root = declaration("cost_center", "root", None, None, None);
        history.apply(17, &root, &BOOK).unwrap();
        assert!(history.apply(17, &root, &BOOK).is_err());
        assert!(
            history
                .apply(
                    17,
                    &declaration("department", "child", Some("root"), None, None),
                    &BOOK,
                )
                .is_err()
        );
        assert!(history.apply(19, &close("root", 20), &[9; 16]).is_err());
    }

    #[test]
    fn every_registered_dimension_has_its_own_value_namespace() {
        let mut ids = BTreeSet::new();
        for (dimension, expected_id) in [
            ("cost_center", 2),
            ("department", 3),
            ("project", 4),
            ("product", 5),
            ("region", 6),
            ("fund", 7),
            ("grant", 8),
            ("segment", 9),
            ("site", 13),
            ("cell", 14),
            ("route", 15),
            ("contract", 16),
            ("vintage", 17),
        ] {
            assert_eq!(dimension_id(dimension), Some(expected_id));
            ids.insert(value_vid(&BOOK, dimension, "root"));
            let mut history = History::default();
            history
                .apply(17, &declaration(dimension, "root", None, None, None), &BOOK)
                .unwrap();
            assert_eq!(
                history
                    .select(&Selection {
                        dimension: dimension.into(),
                        value: "root".into(),
                    })
                    .unwrap()
                    .values,
                ["root"],
            );
        }
        assert_eq!(ids.len(), 13);
        assert_ne!(
            value_vid(&BOOK, "cost_center", "root"),
            value_vid(&[9; 16], "cost_center", "root"),
        );
    }
}
