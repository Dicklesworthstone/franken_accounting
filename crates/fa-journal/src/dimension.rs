//! Dimension values (plan §4.1 `Dimension` / `DimensionValue`, bead
//! fa-ficc): the cost centers, departments, projects and other registered
//! kinds (`fa_model::DIMENSION_KINDS`) a leg tags in its `dimension_set`,
//! beside its legal entity and its party.
//!
//! A value is created by an immutable schema control whose canonical body
//! is the value's whole declaration: its kind, code, name, parent within the
//! same dimension, and valid time `[valid_from, valid_to)`. The same
//! transaction materializes its `DimensionValue` vertex (and, for a kind's
//! first value, the `Dimension` vertex), carrying that body as its payload,
//! with a `CHILD_OF` edge to its parent. The posting kernel judges a leg's
//! value by one point read of that vertex, never a scan (plan §5.1): it must
//! be a value of the leg's dimension, effective on the entry's date.
//!
//! An account requires a dimension (plan §4.3 `dimension_requirements`) by
//! another schema control naming the dimension, the account and whether it
//! is now required. The same transaction keeps the dimension's Dimension
//! vertex payload equal to the sorted accounts that require it, so posting
//! reads each registered dimension once per entry, by point read, and a leg
//! on a requiring account that names no value of it is refused (FA-REF-005)
//! with the values it may name.
//!
//! Account-specific allowed and forbidden value sets use a separate schema
//! control and witnessed projection. They restrict exact value codes without
//! changing whether the dimension is required; their immutable controls remain
//! available at historical prefixes (see [`DimensionConstraintSpec`]).

mod constraint;

pub(crate) use constraint::admit_dimension_constraints;
pub use constraint::{
    DimensionConstraintRecorded, DimensionConstraintRow, DimensionConstraintSpec,
    MAX_DIMENSION_CONSTRAINT_BYTES, MAX_DIMENSION_CONSTRAINT_VALUES,
    SCHEMA_CHANGE_DIMENSION_CONSTRAINT, constraints_at, record_dimension_constraint,
};

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::rea::{MAX_REA_CODE_BYTES, MAX_REA_NAME_BYTES};
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlPayload, DIMENSION_KINDS, DimensionKind, Entry, EntryPayload, Erasable, LegPayload,
    PARTY_DIMENSION, PARTY_DIMENSION_CODE, Reader, Writer, dimension_kind, dimension_kind_of,
    dimension_value_vid, dimension_vid, entry_mirrors, entry_vid,
};
use fa_policy::Capability;
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::chart::{admit_schema_change, schema_control_proposal};
use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{
    AccountRow, ScalarReads, book_root, bytes, edge_id, prop, same_props, scalar_bytes, scalar_text,
};

pub const SCHEMA_CHANGE_DIMENSION_VALUE: u16 = 17;
pub const SCHEMA_CHANGE_DIMENSION_REQUIREMENT: u16 = 18;
pub const SCHEMA_CHANGE_DIMENSION_CLOSE: u16 = 19;
const FORMAT: &[u8] = b"fa:dimension-value:v1";
const REQUIREMENT_FORMAT: &[u8] = b"fa:dimension-requirement:v1";
const REQUIRED_FORMAT: &[u8] = b"fa:dimension-required-accounts:v1";
const CLOSE_FORMAT: &[u8] = b"fa:dimension-close:v1";

/// Party dimension descriptor for account-level `dimension_requirements`
/// (`fa dimension require party <account>`, `fa-r8zg.31`). Parties are still
/// created via `fa party add`, not `fa dimension add`.
const PARTY_REQUIREMENT_KIND: DimensionKind = DimensionKind {
    code: PARTY_DIMENSION_CODE,
    id: PARTY_DIMENSION,
    tag: 12,
    closing_treatment: fa_model::ids::DimensionClosingTreatment::ClosesWithAccountFromVersion4,
};

#[must_use]
fn requireable_dimension_kind(code: &str) -> Option<DimensionKind> {
    dimension_kind(code)
        .or_else(|| (code == PARTY_DIMENSION_CODE).then_some(PARTY_REQUIREMENT_KIND))
}

fn requireable_dimension_kinds() -> impl Iterator<Item = DimensionKind> {
    DIMENSION_KINDS
        .into_iter()
        .chain(core::iter::once(PARTY_REQUIREMENT_KIND))
}

/// One dimension value's declaration, the canonical body of its control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DimensionValueSpec {
    /// A registered kind's code (`cost_center`, `department`, ...).
    pub dimension: String,
    pub code: String,
    pub name: String,
    /// A value of the same dimension this one rolls up to.
    pub parent: Option<String>,
    /// Effective from this date (inclusive); always, when absent.
    pub valid_from: Option<DateDay>,
    /// Effective before this date (exclusive); always after, when absent.
    pub valid_to: Option<DateDay>,
}

impl DimensionValueSpec {
    pub fn encode(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut w = Writer::new();
        w.fixed(FORMAT)
            .str(&self.dimension)
            .str(&self.code)
            .str(&self.name)
            .opt(self.parent.as_ref(), |w, parent| {
                w.str(parent);
            })
            .opt(self.valid_from.as_ref(), |w, day| {
                w.i32(day.0);
            })
            .opt(self.valid_to.as_ref(), |w, day| {
                w.i32(day.0);
            });
        w.finish()
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        let bad = |error: fa_model::DecodeError| corrupt(error.to_string());
        if r.fixed::<{ FORMAT.len() }>("dimension value format")
            .map_err(bad)?
            .as_slice()
            != FORMAT
        {
            return Err(corrupt("unknown dimension value encoding"));
        }
        let dimension = r
            .str(MAX_REA_CODE_BYTES, "dimension")
            .map_err(bad)?
            .to_string();
        let code = r
            .str(MAX_REA_CODE_BYTES, "dimension value code")
            .map_err(bad)?
            .to_string();
        let name = r
            .str(MAX_REA_NAME_BYTES, "dimension value name")
            .map_err(bad)?
            .to_string();
        let parent = r
            .opt("dimension value parent", |r| {
                Ok(r.str(MAX_REA_CODE_BYTES, "dimension value parent")?
                    .to_string())
            })
            .map_err(bad)?;
        let valid_from = r
            .opt("dimension value valid_from", |r| {
                Ok(DateDay(r.i32("dimension value valid_from")?))
            })
            .map_err(bad)?;
        let valid_to = r
            .opt("dimension value valid_to", |r| {
                Ok(DateDay(r.i32("dimension value valid_to")?))
            })
            .map_err(bad)?;
        r.finish().map_err(bad)?;
        let spec = Self {
            dimension,
            code,
            name,
            parent,
            valid_from,
            valid_to,
        };
        if let Some(problem) = spec.problem() {
            return Err(corrupt(problem));
        }
        Ok(spec)
    }

    /// What makes this declaration inadmissible, if anything.
    #[must_use]
    pub fn problem(&self) -> Option<String> {
        let code_ok = |code: &str| {
            !code.is_empty()
                && code.len() <= MAX_REA_CODE_BYTES
                && code.chars().all(|c| c.is_ascii_graphic())
        };
        if dimension_kind(&self.dimension).is_none() {
            return Some(format!(
                "`{}` is not a registered dimension; the dimensions are {}",
                self.dimension,
                kinds_listing()
            ));
        }
        if !code_ok(&self.code) {
            return Some(format!(
                "dimension value code `{}` must be 1..={MAX_REA_CODE_BYTES} printable ASCII bytes without spaces",
                self.code
            ));
        }
        if self.name.trim().is_empty() || self.name.len() > MAX_REA_NAME_BYTES {
            return Some(format!(
                "dimension value name must be 1..={MAX_REA_NAME_BYTES} bytes and not blank"
            ));
        }
        if let Some(parent) = &self.parent {
            if !code_ok(parent) {
                return Some(format!("parent code `{parent}` is not a value code"));
            }
            if *parent == self.code {
                return Some(format!("value `{}` cannot be its own parent", self.code));
            }
        }
        if let (Some(from), Some(to)) = (self.valid_from, self.valid_to)
            && to <= from
        {
            return Some(format!(
                "valid_to {} must be after valid_from {}",
                to.render(),
                from.render()
            ));
        }
        None
    }

    /// Half-open `[valid_from, valid_to)` effectivity.
    #[must_use]
    pub fn is_effective_at(&self, day: DateDay) -> bool {
        self.valid_from.is_none_or(|from| day >= from) && self.valid_to.is_none_or(|to| day < to)
    }
}

/// A dimension value as the book holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DimensionValueRow {
    pub vid: VId,
    /// The dimension id legs carry it under.
    pub dimension_id: u32,
    pub spec: DimensionValueSpec,
    pub created_at: CommitSeq,
}

impl DimensionValueRow {
    /// Decode a registered kind's DimensionValue vertex; `None` for any other
    /// vertex, including the legal-entity and party values.
    pub fn decode(row: &VertexRow) -> Result<Option<Self>, KernelError> {
        if !row.labels.contains(&label::DIMENSION_VALUE) {
            return Ok(None);
        }
        let Some(CanonicalScalar::Int(id)) = prop(row, property::DIMENSION_ID) else {
            return Err(corrupt("a dimension value has no dimension id"));
        };
        let Some(kind) = u32::try_from(*id).ok().and_then(dimension_kind_of) else {
            return Ok(None);
        };
        let spec = DimensionValueSpec::decode(&bytes(
            row,
            property::FA_PAYLOAD,
            "dimension value payload",
        )?)?;
        if spec.dimension != kind.code {
            return Err(corrupt(format!(
                "value `{}` declares dimension `{}` but carries id {}",
                spec.code, spec.dimension, kind.id
            )));
        }
        Ok(Some(Self {
            vid: row.vid,
            dimension_id: kind.id,
            spec,
            created_at: row.created_at,
        }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DimensionValueRecorded {
    pub value: DimensionValueRow,
    pub control_entry: VId,
    /// True when nothing was written: an identical retry of the same key.
    pub already_recorded: bool,
}

fn corrupt(message: impl Into<String>) -> KernelError {
    KernelError::Corrupt(format!("dimension value: {}", message.into()))
}

/// The registered dimensions, for messages.
#[must_use]
pub fn kinds_listing() -> String {
    DIMENSION_KINDS
        .iter()
        .map(|kind| kind.code)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The dimensions in which two legs differ, the party among them. The legal
/// entity is judged apart: a leg may leave out a book's only entity.
pub(crate) fn differing(one: &LegPayload, other: &LegPayload) -> Vec<&'static str> {
    let (one, other) = (&one.dimension_set, &other.dimension_set);
    let differing: BTreeSet<u32> = one
        .iter()
        .filter(|named| !other.contains(named))
        .chain(other.iter().filter(|named| !one.contains(named)))
        .map(|(dimension, _)| *dimension)
        .filter(|dimension| *dimension != fa_model::LEGAL_ENTITY_DIMENSION)
        .collect();
    differing
        .into_iter()
        .map(|dimension| {
            if dimension == PARTY_DIMENSION {
                PARTY_DIMENSION_CODE
            } else {
                dimension_kind_of(dimension).map_or("dimensions", |kind| kind.code)
            }
        })
        .collect()
}

fn usage_refusal(message: String, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        message,
        "plan §4.1 (Dimension / DimensionValue)",
        fix,
    )
}

/// The sealed control `create_dimension_value` journals for `spec`: one
/// book-scoped SchemaControl with no legs, under the idempotency `key`.
pub fn dimension_value_control(
    book: &BookContext,
    spec: &DimensionValueSpec,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
) -> Result<(EntryPayload, Entry), KernelError> {
    let proposal = schema_control_proposal(
        book,
        SCHEMA_CHANGE_DIMENSION_VALUE,
        spec.encode()?,
        principal,
        DateDay(0),
        key,
        description,
    );
    let entry = proposal.clone().seal(Vec::new(), None)?;
    Ok((proposal, entry))
}

/// Every registered kind's value the book holds at `at`, by dimension id
/// then code. Reads the book's structure vertices, never its entries.
pub fn dimension_values_at<V: Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
) -> Result<Vec<DimensionValueRow>, KernelError> {
    if at > db.frontier()? {
        return Err(corrupt("known-at is beyond the book head"));
    }
    let mut values = Vec::new();
    for vid in db.in_neighbours_at(book_root(), relation::IN_BOOK, at)? {
        let Some(row) = db.vertex_at(vid, at)? else {
            continue;
        };
        if let Some(value) = DimensionValueRow::decode(&row)? {
            values.push(value);
        }
    }
    values.sort_by(|a, b| (a.dimension_id, &a.spec.code).cmp(&(b.dimension_id, &b.spec.code)));
    Ok(values)
}

/// Create one value of a registered dimension under current whole-book
/// SchemaChange authority (plan §4.1). Its code is unique in its dimension,
/// and a parent must already be a value of the same dimension. An identical
/// retry of the same key writes nothing.
#[allow(clippy::too_many_arguments)]
pub async fn create_dimension_value<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    spec: &DimensionValueSpec,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<DimensionValueRecorded> {
    if let Some(refusal) = admit_schema_change(db, book, principal, capability)? {
        return Ok(Err(refusal));
    }
    if let Some(problem) = spec.problem() {
        return Ok(Err(usage_refusal(
            problem,
            "fa dimension add <dimension> <code> --name <name> [--parent <code>] [--from YYYY-MM-DD] [--to YYYY-MM-DD]",
        )));
    }
    let Some(kind) = dimension_kind(&spec.dimension) else {
        return Err(corrupt("an admitted spec names no registered kind"));
    };
    let (proposal, entry) = dimension_value_control(book, spec, principal, key, description)?;
    let evid = entry_vid(book.book_id, &principal.0.to_le_bytes(), key);
    let dim_vid = dimension_vid(book.book_id, kind.code);
    let value_vid = dimension_value_vid(book.book_id, kind.code, &spec.code);
    if let Err(refusal) = crate::policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let mut txn = db.begin(&ctx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let _epoch = crate::policy::epoch_witness(&txn, db)?;
    if let Err(refusal) =
        crate::outcome::witness_named_key(&txn, db, book.book_id, principal, key, evid)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, proposal.class) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let stored = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
        if row.labels.as_slice() != [label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&stored)?)
            || !stored.approvals.is_empty()
            || stored.plan_certificate.is_some()
            || !crate::outcome::verify_control_recorded(db, &row, &stored)?
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let same = stored.proposal_digest == entry.proposal_digest
            || matches!(
                (
                    stored.proposal.semantic_digest(&book.seal_key),
                    proposal.semantic_digest(&book.seal_key),
                ),
                (Ok(a), Ok(b)) if a == b
            );
        if !same {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records different content",
                "FA-INV-09",
                "retry the original dimension value or use a new key",
            )));
        }
        let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_DIMENSION_VALUE,
            canonical_bytes,
        }) = &stored.proposal.control
        else {
            return Err(corrupt("the retried key records another control"));
        };
        return Ok(Ok(DimensionValueRecorded {
            value: DimensionValueRow {
                vid: value_vid,
                dimension_id: kind.id,
                spec: DimensionValueSpec::decode(canonical_bytes)?,
                created_at: row.created_at,
            },
            control_entry: evid,
            already_recorded: true,
        }));
    }
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if txn.vertex(db, value_vid)?.is_some() {
        txn.abort();
        return Ok(Err(usage_refusal(
            format!("{} `{}` already exists in this book", kind.code, spec.code),
            format!(
                "fa dimension list {} lists its values; use another code",
                kind.code
            ),
        )));
    }
    let parent_vid = match &spec.parent {
        None => None,
        Some(parent) => {
            let vid = dimension_value_vid(book.book_id, kind.code, parent);
            let row = txn.vertex(db, vid)?;
            if !row
                .as_ref()
                .and_then(|row| DimensionValueRow::decode(row).transpose())
                .transpose()?
                .is_some_and(|value| value.dimension_id == kind.id)
            {
                txn.abort();
                return Ok(Err(usage_refusal(
                    format!(
                        "parent {} `{parent}` does not exist in this book",
                        kind.code
                    ),
                    format!(
                        "create the parent first (fa dimension add {} {parent} --name <name>)",
                        kind.code
                    ),
                )));
            }
            Some(vid)
        }
    };
    let need_dimension = txn.vertex(db, dim_vid)?.is_none();
    let root = book_root();
    let book_id = scalar_bytes("book_id", book.book_id.0.to_vec())?;
    let dimension_id = CanonicalScalar::Int(i64::from(kind.id));
    let mut in_book = WriteBatch::new(relation::IN_BOOK);
    in_book.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut in_book, &entry, evid)?;
    if need_dimension {
        let mut props = vec![
            (property::BOOK_ID, book_id.clone()),
            (property::CODE, scalar_text("code", kind.code)?),
            (property::NAME, scalar_text("name", kind.code)?),
            (property::DIMENSION_ID, dimension_id.clone()),
            (property::DIMENSION_KIND, CanonicalScalar::Int(kind.tag)),
        ];
        props.sort_by_key(|(k, _)| k.0);
        in_book.create_vertex(dim_vid, vec![label::DIMENSION], props);
        in_book.add_edge(
            edge_id(relation::IN_BOOK, dim_vid, root),
            dim_vid,
            root,
            vec![],
        );
    }
    let mut props = vec![
        (property::BOOK_ID, book_id),
        (property::CODE, scalar_text("code", &spec.code)?),
        (property::DIMENSION_ID, dimension_id),
        (
            property::FA_PAYLOAD,
            scalar_bytes("dimension_value._fa_payload", spec.encode()?)?,
        ),
    ];
    props.sort_by_key(|(k, _)| k.0);
    in_book.create_vertex(value_vid, vec![label::DIMENSION_VALUE], props);
    in_book.add_edge(
        edge_id(relation::IN_BOOK, value_vid, root),
        value_vid,
        root,
        vec![],
    );
    let mut batches = vec![in_book];
    if let Some(parent) = parent_vid {
        let mut child_of = WriteBatch::new(relation::CHILD_OF);
        child_of.add_edge(
            edge_id(relation::CHILD_OF, value_vid, parent),
            value_vid,
            parent,
            vec![],
        );
        batches.push(child_of);
    }
    if let Err(error) = txn.write_ordered(db, batches) {
        txn.abort();
        return Err(error.into());
    }
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(recorded_at) => Ok(Ok(DimensionValueRecorded {
            value: DimensionValueRow {
                vid: value_vid,
                dimension_id: kind.id,
                spec: spec.clone(),
                created_at: recorded_at,
            },
            control_entry: evid,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a dimension value witness changed: {detail}"),
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            "a concurrent dimension value collided on a derived identity",
            "FA-INV-09",
            "fa dimension list shows the recorded value; retry its original key",
        ))),
        Err(error) => Err(error.into()),
    }
}

/// Judge leg `i`'s registered-kind dimension values at `effective_date` by
/// point reads: each must be a value of the dimension the leg names it
/// under and, when `judge_effectivity`, effective on that date. The legal
/// entity and the party are judged by their own laws.
pub(crate) fn admit_leg_dimensions(
    leg: &LegPayload,
    i: usize,
    effective_date: DateDay,
    judge_effectivity: bool,
    mut read_vertex: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Option<Refusal>, KernelError> {
    for (dimension_id, value) in &leg.dimension_set {
        let Some(kind) = dimension_kind_of(*dimension_id) else {
            continue;
        };
        let decoded = match read_vertex(*value)? {
            Some(row) => DimensionValueRow::decode(&row)?,
            None => None,
        };
        let Some(row) = decoded.filter(|row| row.dimension_id == kind.id) else {
            return Ok(Some(unknown_value(kind, *value, i)));
        };
        if judge_effectivity && !row.spec.is_effective_at(effective_date) {
            let window = match (row.spec.valid_from, row.spec.valid_to) {
                (Some(from), Some(to)) => format!("from {} before {}", from.render(), to.render()),
                (Some(from), None) => format!("from {}", from.render()),
                (None, Some(to)) => format!("before {}", to.render()),
                (None, None) => "always".into(),
            };
            return Ok(Some(
                Refusal::new(
                    code::DIMENSION_NOT_EFFECTIVE,
                    exit::REFUSAL,
                    format!(
                        "leg {i}: {} `{}` is effective {window}, not on {}",
                        kind.code,
                        row.spec.code,
                        effective_date.render()
                    ),
                    "plan §4.1 (DimensionValue valid-time effectivity)",
                    format!(
                        "tag the leg with a {} value effective on {} (fa dimension list {}), or date the entry inside {window}",
                        kind.code,
                        effective_date.render(),
                        kind.code
                    ),
                )
                .at("leg", i)
                .at(kind.code, row.spec.code.clone()),
            ));
        }
    }
    Ok(None)
}

fn unknown_value(kind: DimensionKind, value: VId, i: usize) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        format!(
            "leg {i} names {} value {:032x}, which does not exist in this book",
            kind.code, value.0
        ),
        "plan §4.1 (a leg's DimensionSet references created values)",
        format!(
            "fa dimension list {0} lists them; fa dimension add {0} <code> --name <name> creates one",
            kind.code
        ),
    )
    .at("leg", i)
}

/// One requirement control's canonical body: from now on `account`'s legs
/// must (or need no longer) name a value of `dimension`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DimensionRequirementSpec {
    pub dimension: String,
    pub account: VId,
    pub required: bool,
}

impl DimensionRequirementSpec {
    pub fn encode(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut w = Writer::new();
        w.fixed(REQUIREMENT_FORMAT)
            .str(&self.dimension)
            .u128(self.account.0)
            .bool(self.required);
        w.finish()
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        let bad = |error: fa_model::DecodeError| corrupt(error.to_string());
        if r.fixed::<{ REQUIREMENT_FORMAT.len() }>("dimension requirement format")
            .map_err(bad)?
            .as_slice()
            != REQUIREMENT_FORMAT
        {
            return Err(corrupt("unknown dimension requirement encoding"));
        }
        let dimension = r
            .str(MAX_REA_CODE_BYTES, "required dimension")
            .map_err(bad)?
            .to_string();
        let account = VId(r.u128("requiring account").map_err(bad)?);
        let required = r.bool("required").map_err(bad)?;
        r.finish().map_err(bad)?;
        if requireable_dimension_kind(&dimension).is_none() {
            return Err(corrupt(format!(
                "a requirement names unregistered dimension `{dimension}`"
            )));
        }
        Ok(Self {
            dimension,
            account,
            required,
        })
    }
}

/// The accounts a Dimension vertex's payload says require it, ascending.
fn encode_required(accounts: &BTreeSet<VId>) -> Result<Vec<u8>, fa_model::EncodeError> {
    let accounts: Vec<VId> = accounts.iter().copied().collect();
    let mut w = Writer::new();
    w.fixed(REQUIRED_FORMAT).list(&accounts, |w, account| {
        w.u128(account.0);
    });
    w.finish()
}

fn decode_required(row: &VertexRow) -> Result<BTreeSet<VId>, KernelError> {
    let Some(scalar) = prop(row, property::FA_PAYLOAD) else {
        return Ok(BTreeSet::new());
    };
    let CanonicalScalar::Bytes(raw) = scalar else {
        return Err(corrupt("a dimension's required accounts are not bytes"));
    };
    let mut r = Reader::new(raw.as_slice());
    let bad = |error: fa_model::DecodeError| corrupt(error.to_string());
    if r.fixed::<{ REQUIRED_FORMAT.len() }>("required accounts format")
        .map_err(bad)?
        .as_slice()
        != REQUIRED_FORMAT
    {
        return Err(corrupt("unknown required accounts encoding"));
    }
    let accounts = r
        .list(raw.len() / 16, "required accounts", |r| {
            Ok(VId(r.u128("required account")?))
        })
        .map_err(bad)?;
    r.finish().map_err(bad)?;
    let set: BTreeSet<VId> = accounts.iter().copied().collect();
    if set.len() != accounts.len() || !accounts.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(corrupt("required accounts are not strictly ascending"));
    }
    Ok(set)
}

/// Each registered dimension's requiring accounts at `at`, in id order;
/// a dimension with no value yet requires nothing.
pub fn requirements_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Vec<(DimensionKind, BTreeSet<VId>)>, KernelError> {
    let mut out = Vec::new();
    for kind in requireable_dimension_kinds() {
        if let Some(row) = db.vertex_at(dimension_vid(book.book_id, kind.code), at)? {
            out.push((kind, decode_required(&row)?));
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DimensionRequirementRecorded {
    pub spec: DimensionRequirementSpec,
    /// The control that set this state; `None` when the account already
    /// was (or was not) required and nothing was written.
    pub control_entry: Option<VId>,
    pub recorded_at: Option<CommitSeq>,
    pub already_recorded: bool,
}

/// Require, or stop requiring, `spec.dimension` on `spec.account`'s legs
/// under current whole-book SchemaChange authority. The dimension must have
/// a value, and the account must be a posting leaf. An account already in
/// (or already out of) the requirement writes nothing.
#[allow(clippy::too_many_arguments)]
pub async fn record_dimension_requirement<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    spec: &DimensionRequirementSpec,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<DimensionRequirementRecorded> {
    if let Some(refusal) = admit_schema_change(db, book, principal, capability)? {
        return Ok(Err(refusal));
    }
    let Some(kind) = requireable_dimension_kind(&spec.dimension) else {
        return Ok(Err(usage_refusal(
            format!(
                "`{}` is not a registered dimension; the requireable dimensions are {}, party",
                spec.dimension,
                kinds_listing()
            ),
            "fa dimension require <dimension> <account> [--remove]",
        )));
    };
    let proposal = schema_control_proposal(
        book,
        SCHEMA_CHANGE_DIMENSION_REQUIREMENT,
        spec.encode()?,
        principal,
        DateDay(0),
        key,
        description,
    );
    let entry = proposal.clone().seal(Vec::new(), None)?;
    let evid = entry_vid(book.book_id, &principal.0.to_le_bytes(), key);
    let dim_vid = dimension_vid(book.book_id, kind.code);
    if let Err(refusal) = crate::policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let mut txn = db.begin(&ctx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let _epoch = crate::policy::epoch_witness(&txn, db)?;
    if let Err(refusal) =
        crate::outcome::witness_named_key(&txn, db, book.book_id, principal, key, evid)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, proposal.class) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let stored = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
        if row.labels.as_slice() != [label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&stored)?)
            || !stored.approvals.is_empty()
            || stored.plan_certificate.is_some()
            || !crate::outcome::verify_control_recorded(db, &row, &stored)?
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let same = stored.proposal_digest == entry.proposal_digest
            || matches!(
                (
                    stored.proposal.semantic_digest(&book.seal_key),
                    proposal.semantic_digest(&book.seal_key),
                ),
                (Ok(a), Ok(b)) if a == b
            );
        if !same {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records different content",
                "FA-INV-09",
                "retry the original requirement change or use a new key",
            )));
        }
        return Ok(Ok(DimensionRequirementRecorded {
            spec: spec.clone(),
            control_entry: Some(evid),
            recorded_at: Some(row.created_at),
            already_recorded: true,
        }));
    }
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let Some(dimension) = txn.vertex(db, dim_vid)? else {
        txn.abort();
        let fix = if kind.id == PARTY_DIMENSION {
            "create a party first: fa party add <party.json>".to_string()
        } else {
            format!(
                "create a value first: fa dimension add {} <code> --name <name>",
                kind.code
            )
        };
        return Ok(Err(usage_refusal(
            format!("{} has no value yet, so no leg could name one", kind.code),
            fix,
        )));
    };
    let account = match txn.vertex(db, spec.account)? {
        Some(row) if row.labels.contains(&label::ACCOUNT) => AccountRow::decode(&row)?,
        _ => {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::UNKNOWN_ACCOUNT,
                exit::REFUSAL,
                "the account does not exist",
                "plan §4.3 (the chart of accounts)",
                "name an account of this book's chart (fa chart list)",
            )));
        }
    };
    if !account.is_leaf {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::NOT_A_LEAF,
            exit::REFUSAL,
            format!(
                "account `{}` is a summary; a requirement binds the legs of posting leaves",
                account.code
            ),
            "plan §4.3 (only leaves accept legs)",
            "require the dimension on each posting leaf under it",
        )));
    }
    let mut required = decode_required(&dimension)?;
    if required.contains(&spec.account) == spec.required {
        txn.abort();
        return Ok(Ok(DimensionRequirementRecorded {
            spec: spec.clone(),
            control_entry: None,
            recorded_at: None,
            already_recorded: true,
        }));
    }
    if spec.required {
        required.insert(spec.account);
    } else {
        required.remove(&spec.account);
    }
    let witnessed = txn.vertex_scalar(db, dim_vid, property::FA_PAYLOAD)?;
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut batch, &entry, evid)?;
    batch.compare_and_set_vertex_property(
        dim_vid,
        property::FA_PAYLOAD,
        witnessed,
        scalar_bytes("dimension._fa_payload", encode_required(&required)?)?,
        WriteMismatchPolicy::AbortWrite,
    );
    if let Err(error) = txn.write(db, batch) {
        txn.abort();
        return Err(error.into());
    }
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(recorded_at) => Ok(Ok(DimensionRequirementRecorded {
            spec: spec.clone(),
            control_entry: Some(evid),
            recorded_at: Some(recorded_at),
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a dimension requirement witness changed: {detail}"),
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                "a dimension requirement witness changed concurrently",
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            "a dimension requirement control collided on a derived identity",
            "FA-INV-09",
            "retry its original key",
        ))),
        Err(error) => Err(error.into()),
    }
}

/// One close control's canonical body: from `closed_on` (exclusive end of
/// its window) the value tags no leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DimensionCloseSpec {
    pub dimension: String,
    pub code: String,
    pub closed_on: DateDay,
}

impl DimensionCloseSpec {
    pub fn encode(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut w = Writer::new();
        w.fixed(CLOSE_FORMAT)
            .str(&self.dimension)
            .str(&self.code)
            .i32(self.closed_on.0);
        w.finish()
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        let bad = |error: fa_model::DecodeError| corrupt(error.to_string());
        if r.fixed::<{ CLOSE_FORMAT.len() }>("dimension close format")
            .map_err(bad)?
            .as_slice()
            != CLOSE_FORMAT
        {
            return Err(corrupt("unknown dimension close encoding"));
        }
        let dimension = r
            .str(MAX_REA_CODE_BYTES, "closed dimension")
            .map_err(bad)?
            .to_string();
        let code = r
            .str(MAX_REA_CODE_BYTES, "closed value")
            .map_err(bad)?
            .to_string();
        let closed_on = DateDay(r.i32("closed on").map_err(bad)?);
        r.finish().map_err(bad)?;
        if dimension_kind(&dimension).is_none() || code.is_empty() {
            return Err(corrupt("a close names no registered dimension value"));
        }
        Ok(Self {
            dimension,
            code,
            closed_on,
        })
    }
}

/// Close one value: from `spec.closed_on` it tags no leg (its window's end
/// becomes that date), under current whole-book SchemaChange authority.
/// Closing only ever shortens a window, never empties it, and never leaves a
/// leg it already tags outside it: every tagged leg (read through its `FOR`
/// edges and effective-day mirrors in the transaction) must be effective
/// before the close. A value already closed on that date writes nothing.
#[allow(clippy::too_many_arguments)]
pub async fn close_dimension_value<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    spec: &DimensionCloseSpec,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<DimensionValueRecorded> {
    if let Some(refusal) = admit_schema_change(db, book, principal, capability)? {
        return Ok(Err(refusal));
    }
    let Some(kind) = dimension_kind(&spec.dimension) else {
        return Ok(Err(usage_refusal(
            format!(
                "`{}` is not a registered dimension; the dimensions are {}",
                spec.dimension,
                kinds_listing()
            ),
            "fa dimension close <dimension> <code> --on YYYY-MM-DD",
        )));
    };
    let proposal = schema_control_proposal(
        book,
        SCHEMA_CHANGE_DIMENSION_CLOSE,
        spec.encode()?,
        principal,
        DateDay(0),
        key,
        description,
    );
    let entry = proposal.clone().seal(Vec::new(), None)?;
    let evid = entry_vid(book.book_id, &principal.0.to_le_bytes(), key);
    let value_vid = dimension_value_vid(book.book_id, kind.code, &spec.code);
    if let Err(refusal) = crate::policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let mut txn = db.begin(&ctx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let _epoch = crate::policy::epoch_witness(&txn, db)?;
    if let Err(refusal) =
        crate::outcome::witness_named_key(&txn, db, book.book_id, principal, key, evid)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, proposal.class) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let stored = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
        if row.labels.as_slice() != [label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&stored)?)
            || !stored.approvals.is_empty()
            || stored.plan_certificate.is_some()
            || !crate::outcome::verify_control_recorded(db, &row, &stored)?
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let same = stored.proposal_digest == entry.proposal_digest
            || matches!(
                (
                    stored.proposal.semantic_digest(&book.seal_key),
                    proposal.semantic_digest(&book.seal_key),
                ),
                (Ok(a), Ok(b)) if a == b
            );
        if !same {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records different content",
                "FA-INV-09",
                "retry the original close or use a new key",
            )));
        }
        // Replay the original close, even if a later close shortened the
        // window again. Its successful result retained the pre-close value's
        // creation sequence, so recover that exact historical value.
        let before = CommitSeq(
            row.created_at
                .0
                .checked_sub(1)
                .ok_or_else(|| corrupt("a dimension close has no preceding prefix"))?,
        );
        let original = db
            .vertex_at(value_vid, before)?
            .as_ref()
            .map(DimensionValueRow::decode)
            .transpose()?
            .flatten()
            .filter(|value| {
                value.dimension_id == kind.id
                    && value.spec.dimension == kind.code
                    && value.spec.code == spec.code
            })
            .ok_or_else(|| corrupt("the original close has no preceding value"))?;
        return Ok(Ok(DimensionValueRecorded {
            value: DimensionValueRow {
                spec: DimensionValueSpec {
                    valid_to: Some(spec.closed_on),
                    ..original.spec
                },
                ..original
            },
            control_entry: evid,
            already_recorded: true,
        }));
    }
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let current = match txn.vertex(db, value_vid)? {
        Some(row) => DimensionValueRow::decode(&row)?,
        None => None,
    };
    let Some(current) = current.filter(|row| row.dimension_id == kind.id) else {
        txn.abort();
        return Ok(Err(usage_refusal(
            format!("{} `{}` does not exist in this book", kind.code, spec.code),
            format!("fa dimension list {} lists its values", kind.code),
        )));
    };
    if current.spec.valid_to == Some(spec.closed_on) {
        txn.abort();
        return Ok(Ok(DimensionValueRecorded {
            value: current,
            control_entry: evid,
            already_recorded: true,
        }));
    }
    if let Some(to) = current.spec.valid_to
        && spec.closed_on > to
    {
        txn.abort();
        return Ok(Err(usage_refusal(
            format!(
                "{} `{}` is already effective only before {}; closing never extends a window",
                kind.code,
                spec.code,
                to.render()
            ),
            "close on an earlier date, or create a new value for the later period",
        )));
    }
    if let Some(from) = current.spec.valid_from
        && spec.closed_on <= from
    {
        txn.abort();
        return Ok(Err(usage_refusal(
            format!(
                "{} `{}` is effective from {}; a close on {} would leave it no window",
                kind.code,
                spec.code,
                from.render(),
                spec.closed_on.render()
            ),
            format!("close it after {}", from.render()),
        )));
    }
    let mut latest: Option<DateDay> = None;
    for leg in txn.in_neighbours(db, value_vid, relation::FOR)? {
        let Some(CanonicalScalar::Int(day)) =
            txn.vertex_scalar(db, leg, property::FA_EFFECTIVE_DAY)?
        else {
            txn.abort();
            return Err(corrupt("a tagged leg has no effective-day mirror"));
        };
        let Ok(day) = i32::try_from(day) else {
            txn.abort();
            return Err(corrupt("a tagged leg's effective day overflows"));
        };
        let day = DateDay(day);
        latest = latest.max(Some(day));
    }
    if let Some(latest) = latest
        && latest >= spec.closed_on
    {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::DIMENSION_NOT_EFFECTIVE,
            exit::REFUSAL,
            format!(
                "{} `{}` tags a leg effective {}; closing it on {} would leave that leg outside its window",
                kind.code,
                spec.code,
                latest.render(),
                spec.closed_on.render()
            ),
            "plan §4.1 (DimensionValue valid-time effectivity; a close never invalidates a recorded leg)",
            format!(
                "close it on {} or later",
                latest
                    .add_days(1)
                    .map_or_else(|_| latest.render(), DateDay::render)
            ),
        )
        .at(kind.code, spec.code.clone())));
    }
    let closed = DimensionValueSpec {
        valid_to: Some(spec.closed_on),
        ..current.spec.clone()
    };
    let witnessed = txn.vertex_scalar(db, value_vid, property::FA_PAYLOAD)?;
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut batch, &entry, evid)?;
    batch.compare_and_set_vertex_property(
        value_vid,
        property::FA_PAYLOAD,
        witnessed,
        scalar_bytes("dimension_value._fa_payload", closed.encode()?)?,
        WriteMismatchPolicy::AbortWrite,
    );
    if let Err(error) = txn.write(db, batch) {
        txn.abort();
        return Err(error.into());
    }
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(_) => Ok(Ok(DimensionValueRecorded {
            value: DimensionValueRow {
                spec: closed,
                ..current
            },
            control_entry: evid,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a dimension close witness changed: {detail}"),
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                "a dimension close witness changed concurrently",
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            "a dimension close control collided on a derived identity",
            "FA-INV-09",
            "retry its original key",
        ))),
        Err(error) => Err(error.into()),
    }
}

/// Whether dimension `id` is analytic and closes with its account in all
/// closing versions: backed by the single `ALL_DIMENSION_CLOSING_RULES` table
/// (plan §7.5, `fa-r8zg.31`). A year-end close or an FX revaluation transfers
/// an account's net per unit and entity and carries no analytic value.
/// YearEndClose v3/v4 instead preserve fund balance per fund; v4 additionally
/// closes party with its nominal account.
#[must_use]
pub fn closes_with_account(id: u32) -> bool {
    matches!(
        fa_model::ids::dimension_closing_treatment(id),
        Some(fa_model::ids::DimensionClosingTreatment::ClosesWithAccount)
    )
}

/// Whether an entry of `class` has legs a preparer chooses, so dimension
/// requirements and value effectivity bind them; a class whose legs the law
/// dictates (an exact negation, a hold's posted sub-vector, a close, a
/// revaluation, an elimination or a legacy import) carries its values as
/// dictated, so a requirement or a closed window never blocks reversing or
/// closing what was posted before. A Reclassification's destination legs
/// are the preparer's, so it is judged whole: an outgoing leg that would
/// carry a value past its window is refused, and the target is reversed and
/// replaced instead.
#[must_use]
pub fn preparer_chooses_legs(class: fa_model::EntryClass) -> bool {
    use fa_model::EntryClass as C;
    !matches!(
        class,
        C::REVERSAL | C::RESOLUTION | C::CLOSING | C::REVALUATION | C::ELIMINATION | C::MIGRATION
    )
}

/// The dimensions each account requires, read once per entry: one point
/// read of each registered dimension's Dimension vertex (plan §5.1).
pub(crate) fn required_dimensions(
    book: &BookContext,
    mut read_vertex: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<BTreeMap<VId, Vec<DimensionKind>>, KernelError> {
    let mut by_account: BTreeMap<VId, Vec<DimensionKind>> = BTreeMap::new();
    for kind in requireable_dimension_kinds() {
        let Some(row) = read_vertex(dimension_vid(book.book_id, kind.code))? else {
            continue;
        };
        for account in decode_required(&row)? {
            by_account.entry(account).or_default().push(kind);
        }
    }
    Ok(by_account)
}

/// Refuse leg `i` when its account requires a dimension it names no value
/// of (FA-REF-005). The refusal names the command that lists the values
/// effective on `effective_date` rather than reading them: inside a posting
/// transaction only its witnessed point reads observe the book, and the
/// list is a whole-book read the posting capability may not hold.
pub(crate) fn admit_required_dimensions(
    leg: &LegPayload,
    i: usize,
    account_code: &str,
    effective_date: DateDay,
    required: &BTreeMap<VId, Vec<DimensionKind>>,
) -> Option<Refusal> {
    let kinds = required.get(&leg.account_ref)?;
    let kind = kinds
        .iter()
        .find(|kind| !leg.dimension_set.iter().any(|(id, _)| *id == kind.id))?;
    let fix = if kind.id == PARTY_DIMENSION {
        format!(
            "add \"party\": \"<code>\" to leg {i} with a declared party (fa party list shows declared parties)"
        )
    } else {
        format!(
            "add \"dimensions\": {{\"{0}\": \"<code>\"}} to leg {i} with a {0} value effective on {1} (fa dimension list {0} shows each value's window)",
            kind.code,
            effective_date.render()
        )
    };
    Some(
        Refusal::new(
            code::DIMENSION_MISSING,
            exit::REFUSAL,
            format!(
                "leg {i} posts to `{account_code}`, which requires a {} value; the leg names none",
                kind.code
            ),
            "plan §4.3 (dimension_requirements: a leg on a requiring account names a value of the dimension)",
            fix,
        )
        .at("leg", i)
        .at("account", account_code.to_string())
        .at("dimension", kind.code),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> DimensionValueSpec {
        DimensionValueSpec {
            dimension: "cost_center".into(),
            code: "CC10".into(),
            name: "Operations".into(),
            parent: Some("CC".into()),
            valid_from: Some(DateDay::parse("2026-01-01").unwrap()),
            valid_to: Some(DateDay::parse("2027-01-01").unwrap()),
        }
    }

    #[test]
    fn a_declaration_round_trips_and_is_effective_in_its_half_open_window() {
        let spec = spec();
        let decoded = DimensionValueSpec::decode(&spec.encode().unwrap()).unwrap();
        assert_eq!(decoded, spec);
        assert!(spec.is_effective_at(DateDay::parse("2026-01-01").unwrap()));
        assert!(spec.is_effective_at(DateDay::parse("2026-12-31").unwrap()));
        assert!(!spec.is_effective_at(DateDay::parse("2025-12-31").unwrap()));
        assert!(!spec.is_effective_at(DateDay::parse("2027-01-01").unwrap()));
        let open = DimensionValueSpec {
            parent: None,
            valid_from: None,
            valid_to: None,
            ..spec
        };
        assert_eq!(
            DimensionValueSpec::decode(&open.encode().unwrap()).unwrap(),
            open
        );
        assert!(open.is_effective_at(DateDay(0)));
    }

    #[test]
    fn inadmissible_declarations_name_their_problem() {
        let planted = [
            DimensionValueSpec {
                dimension: "cost_centre".into(),
                ..spec()
            },
            DimensionValueSpec {
                code: "CC 10".into(),
                ..spec()
            },
            DimensionValueSpec {
                code: String::new(),
                ..spec()
            },
            DimensionValueSpec {
                name: "  ".into(),
                ..spec()
            },
            DimensionValueSpec {
                parent: Some("CC10".into()),
                ..spec()
            },
            DimensionValueSpec {
                valid_to: Some(DateDay::parse("2026-01-01").unwrap()),
                ..spec()
            },
        ];
        for spec in planted {
            assert!(spec.problem().is_some(), "{spec:?}");
            assert!(DimensionValueSpec::decode(&spec.encode().unwrap()).is_err());
        }
        assert!(spec().problem().is_none());
    }

    #[test]
    fn decode_required_rejects_unbounded_count_without_allocating() {
        let mut raw = REQUIRED_FORMAT.to_vec();
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        let row = VertexRow {
            vid: VId(1),
            birth_ordinal: 0,
            created_at: CommitSeq(1),
            retired_at: None,
            labels: vec![label::DIMENSION],
            props: vec![(
                property::FA_PAYLOAD,
                CanonicalScalar::bytes(raw).expect("scalar"),
            )],
        };
        assert!(matches!(
            decode_required(&row),
            Err(KernelError::Corrupt(_))
        ));
    }

    #[test]
    fn sealed_retry_returns_idempotency_conflict_across_dimension_controls() {
        use asupersync::Budget;
        use asupersync::runtime::RuntimeBuilder;
        use fa_model::{Id128, SealKey, SymbolTable};
        use fa_money::UnitRegistry;
        use fa_time::FiscalCalendar;
        use fgdb::DatabaseKeys;
        use fgdb_types::ids::DatabaseSecurityNamespaceId;

        use crate::genesis::{AccountSpec, UnitPolicy};

        const PRINCIPAL: VId = VId(81);

        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let keys = DatabaseKeys::new(
            [0x71; 32],
            DatabaseSecurityNamespaceId([0x72; 32]),
            [0x73; 32],
        );
        let mut db = runtime
            .block_on(Database::open_memory(&ctx.commit(), keys))
            .unwrap();
        let units = UnitRegistry::with_defaults();
        let usd = units.lookup("USD").unwrap();
        let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
        let symbols = SymbolTable::compiled();
        let book_spec = crate::genesis::BookSpec {
            book_id: Id128([0x74; 16]),
            name: "dimension-sealed-retry".into(),
            base_unit: usd,
            calendar: calendar.clone(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        runtime
            .block_on(crate::genesis::create_book(
                &mut db, &ctx, &book_spec, &units, &symbols,
            ))
            .unwrap();
        let book = BookContext {
            book_id: book_spec.book_id,
            calendar,
            units,
            seal_key: SealKey([0x75; 32]),
            symbols,
        };
        let wrong_key = SealKey([0xee; 32]);
        let cap = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
        let open_day = DateDay::from_ymd(2026, 1, 1).unwrap();
        let seal_with = |key: &SealKey, text: &str, nonce: u8| {
            Erasable::seal(&text.to_string(), None, key, [nonce; 32], [nonce; 24])
        };

        let cash_spec = AccountSpec {
            code: "1000".into(),
            name: "Cash".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        };
        let cash = runtime
            .block_on(crate::chart::open_account(
                &mut db,
                &ctx,
                &book,
                &cash_spec,
                open_day,
                None,
                PRINCIPAL,
                open_day,
                b"dim-open-cash",
                seal_with(&book.seal_key, "open cash", 1),
                &cap,
            ))
            .unwrap()
            .unwrap()
            .account_vid;

        // 1. create_dimension_value: matching retry succeeds; wrong-key sealed retry refuses.
        let val_spec = DimensionValueSpec {
            parent: None,
            ..spec()
        };
        let created = runtime
            .block_on(create_dimension_value(
                &mut db,
                &ctx,
                &book,
                &val_spec,
                PRINCIPAL,
                b"dim-val-1",
                seal_with(&book.seal_key, "add cc10", 2),
                &cap,
            ))
            .unwrap()
            .unwrap();
        assert!(!created.already_recorded);
        let retry_ok = runtime
            .block_on(create_dimension_value(
                &mut db,
                &ctx,
                &book,
                &val_spec,
                PRINCIPAL,
                b"dim-val-1",
                seal_with(&book.seal_key, "add cc10", 3),
                &cap,
            ))
            .unwrap()
            .unwrap();
        assert!(retry_ok.already_recorded);
        let retry_sealed = runtime
            .block_on(create_dimension_value(
                &mut db,
                &ctx,
                &book,
                &val_spec,
                PRINCIPAL,
                b"dim-val-1",
                seal_with(&wrong_key, "add cc10", 4),
                &cap,
            ))
            .expect("sealed description retry must refuse rather than error")
            .expect_err("wrong-key sealed description must conflict");
        assert_eq!(retry_sealed.code, code::IDEMPOTENCY_CONFLICT);
        assert_eq!(retry_sealed.exit, exit::CONFLICT);

        // 2. record_dimension_requirement: matching retry succeeds; wrong-key sealed retry refuses.
        let req_spec = DimensionRequirementSpec {
            dimension: "cost_center".into(),
            account: cash,
            required: true,
        };
        let req_created = runtime
            .block_on(record_dimension_requirement(
                &mut db,
                &ctx,
                &book,
                &req_spec,
                PRINCIPAL,
                b"dim-req-1",
                seal_with(&book.seal_key, "require cc", 5),
                &cap,
            ))
            .unwrap()
            .unwrap();
        assert!(!req_created.already_recorded);
        let req_retry_ok = runtime
            .block_on(record_dimension_requirement(
                &mut db,
                &ctx,
                &book,
                &req_spec,
                PRINCIPAL,
                b"dim-req-1",
                seal_with(&book.seal_key, "require cc", 6),
                &cap,
            ))
            .unwrap()
            .unwrap();
        assert!(req_retry_ok.already_recorded);
        let req_retry_sealed = runtime
            .block_on(record_dimension_requirement(
                &mut db,
                &ctx,
                &book,
                &req_spec,
                PRINCIPAL,
                b"dim-req-1",
                seal_with(&wrong_key, "require cc", 7),
                &cap,
            ))
            .expect("sealed description retry must refuse rather than error")
            .expect_err("wrong-key sealed description must conflict");
        assert_eq!(req_retry_sealed.code, code::IDEMPOTENCY_CONFLICT);
        assert_eq!(req_retry_sealed.exit, exit::CONFLICT);

        // 3. close_dimension_value: matching retry succeeds; wrong-key sealed retry refuses.
        let close_spec = DimensionCloseSpec {
            dimension: "cost_center".into(),
            code: "CC10".into(),
            closed_on: DateDay::from_ymd(2026, 6, 30).unwrap(),
        };
        let closed = runtime
            .block_on(close_dimension_value(
                &mut db,
                &ctx,
                &book,
                &close_spec,
                PRINCIPAL,
                b"dim-close-1",
                seal_with(&book.seal_key, "close cc10", 8),
                &cap,
            ))
            .unwrap()
            .unwrap();
        assert!(!closed.already_recorded);
        let close_retry_ok = runtime
            .block_on(close_dimension_value(
                &mut db,
                &ctx,
                &book,
                &close_spec,
                PRINCIPAL,
                b"dim-close-1",
                seal_with(&book.seal_key, "close cc10", 9),
                &cap,
            ))
            .unwrap()
            .unwrap();
        assert!(close_retry_ok.already_recorded);
        let close_retry_sealed = runtime
            .block_on(close_dimension_value(
                &mut db,
                &ctx,
                &book,
                &close_spec,
                PRINCIPAL,
                b"dim-close-1",
                seal_with(&wrong_key, "close cc10", 10),
                &cap,
            ))
            .expect("sealed description retry must refuse rather than error")
            .expect_err("wrong-key sealed description must conflict");
        assert_eq!(close_retry_sealed.code, code::IDEMPOTENCY_CONFLICT);
        assert_eq!(close_retry_sealed.exit, exit::CONFLICT);
    }
}
