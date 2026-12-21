//! Journaled unit registration and precision-version evolution (plan §4.4,
//! `FA-INV-02.unit-version`, beads `fa-thp`, `fa-waow`).
//!
//! A `UnitId` and its scale are immutable once journaled. Extending a book
//! with a new unit (`add_unit`) or a higher-precision version of an existing
//! unit (`version_unit`, e.g. `USD@v0` scale 2 → `USD@v1` scale 4 effective
//! `2026-04-01`) commits an authorized, idempotent `SchemaControl` entry
//! (`ControlPayload::SchemaChange { kind: SCHEMA_CHANGE_UNIT_REGISTER }`)
//! together with the new immutable `Unit` vertex, its `IN_BOOK` edge, its
//! `SUPERSEDES` edge (for version upgrades), and a compare-and-set update of
//! `Book.unit_table_digest` in one atomic `WriteTxn`.
//!
//! Historical mantissas are never touched or reinterpreted. On the hot posting
//! path, checking whether a leg's unit version is superseded on `effective_date`
//! is a single O(1) point read of `unit_vid(book_id, "{code}@v{version + 1}")`
//! inside the posting `WriteTxn` (giving SSI race protection against a
//! concurrent `version_unit`), followed by verifying the authoritative
//! `SchemaControl` payload referenced by `TARGET_REF`.

use std::collections::BTreeMap;

use asupersync::fs::Vfs;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlPayload, Entry, EntryClass, EntryPayload, Erasable, Id128, SCHEMA_CHANGE_UNIT_REGISTER,
    ScaleConversionLaw, UnitDefinition, UnitEvolutionSpec, UnitVersionCutover, entry_mirrors,
    entry_vid, unit_vid,
};
use fa_money::{RoundingLaw, Unit, UnitId, UnitKind, UnitRegistry};
use fa_policy::Capability;
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::chart::{admit_schema_change, schema_control_proposal};
use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, Why, code, exit};
use crate::rows::{
    ScalarReads, book_root, bytes, edge_id, int, prop, same_props, scalar_bytes, scalar_text, text,
};

/// Request to register a brand-new book unit at version 0 (`fa unit add`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddUnitRequest {
    pub code: String,
    pub scale: u8,
    pub kind: UnitKind,
    pub rounding_default: RoundingLaw,
}

/// Request to register the next lossless precision version of an existing
/// book unit (`fa unit version`, e.g. `USD@v0` scale 2 → `USD@v1` scale 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionUnitRequest {
    pub code: String,
    pub new_scale: u8,
    pub effective_from: DateDay,
    pub rounding_default: Option<RoundingLaw>,
    pub law: ScaleConversionLaw,
}

/// One journaled precision-version cutover linking `previous_unit_id` to
/// `successor_unit_id` starting on `effective_from` under a lossless
/// `ScaleConversionLaw`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitVersionCutoverRecord {
    pub previous_unit_id: UnitId,
    pub previous_code: String,
    pub previous_version: u16,
    pub previous_scale: u8,
    pub successor_unit_id: UnitId,
    pub successor_version: u16,
    pub successor_scale: u8,
    pub effective_from: DateDay,
    pub law: ScaleConversionLaw,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
}

/// Complete journaled unit table and precision-version cutover graph at a
/// recorded frontier.
#[derive(Clone, Debug)]
pub struct UnitEvolutionState {
    pub units: UnitRegistry,
    /// Map from superseded `UnitId` to its immediate precision successor record.
    pub cutovers: BTreeMap<UnitId, UnitVersionCutoverRecord>,
    /// Map from successor `UnitId` back to the `UnitId` it immediately supersedes.
    pub predecessor_of: BTreeMap<UnitId, UnitId>,
    /// Map from post-genesis `UnitId` to `(control_entry_vid, recorded_at)`.
    pub added_by: BTreeMap<UnitId, (VId, CommitSeq)>,
}

impl UnitEvolutionState {
    /// If `unit_id` has a registered successor whose cutover date is on or
    /// before `effective_date`, return that cutover record.
    #[must_use]
    pub fn effective_successor(
        &self,
        unit_id: UnitId,
        effective_date: DateDay,
    ) -> Option<&UnitVersionCutoverRecord> {
        let cut = self.cutovers.get(&unit_id)?;
        (cut.effective_from <= effective_date).then_some(cut)
    }

    /// Resolve a bare unit code on `effective_date`: begins at version 0 of
    /// `code` and walks forward across cutovers whose `effective_from <= effective_date`.
    #[must_use]
    pub fn active_unit_for_code_on(&self, code: &str, effective_date: DateDay) -> Option<UnitId> {
        active_unit_for_code_on(&self.units, &self.cutovers, code, effective_date)
    }

    /// Parse an exact decimal amount string (`"100.00 USD"` or `"100.00 USD@v0"`),
    /// resolving bare unit codes to the version active on `effective_date`.
    pub fn parse_amount_on(
        &self,
        text: &str,
        effective_date: DateDay,
    ) -> Result<fa_money::Amount, fa_money::AmountError> {
        parse_amount_on(&self.units, &self.cutovers, text, effective_date)
    }

    /// Walk forward along precision successors to the latest version in
    /// `start`'s chain.
    #[must_use]
    pub fn latest_in_chain(&self, mut start: UnitId) -> UnitId {
        while let Some(cut) = self.cutovers.get(&start) {
            start = cut.successor_unit_id;
        }
        start
    }

    /// Compute the exact lossless integer scale factor `10^k` and the ordered
    /// list of cutover records converting `from` upward to `to` along the
    /// precision chain. Returns `None` if `to` is not reachable from `from`
    /// along registered lossless scale conversions or if `10^k` overflows `i128`.
    #[must_use]
    pub fn scale_chain(
        &self,
        from: UnitId,
        to: UnitId,
    ) -> Option<(i128, Vec<&UnitVersionCutoverRecord>)> {
        if from == to {
            return Some((1, Vec::new()));
        }
        let mut cur = from;
        let mut factor: i128 = 1;
        let mut chain = Vec::new();
        while cur != to {
            let cut = self.cutovers.get(&cur)?;
            let step = cut.law.factor(cut.previous_scale, cut.successor_scale)?;
            factor = factor.checked_mul(step)?;
            chain.push(cut);
            cur = cut.successor_unit_id;
        }
        Some((factor, chain))
    }
}

/// Resolve the active `UnitId` for a bare unit code on `effective_date` by
/// walking from version 0 along registered cutovers whose
/// `effective_from <= effective_date` (`FA-INV-02.unit-version`, `fa-thp`).
#[must_use]
pub fn active_unit_for_code_on(
    units: &UnitRegistry,
    cutovers: &BTreeMap<UnitId, UnitVersionCutoverRecord>,
    code: &str,
    effective_date: DateDay,
) -> Option<UnitId> {
    let mut current = units.lookup(&format!("{code}@v0"))?;
    while let Some(cut) = cutovers
        .get(&current)
        .filter(|cut| cut.effective_from <= effective_date)
    {
        current = cut.successor_unit_id;
    }
    Some(current)
}

/// Parse an exact decimal amount string (`"100.00 USD"` or `"100.00 USD@v0"`)
/// using the unit version active on `effective_date` when the unit token omits
/// an explicit `@v<N>` suffix (plan §4.4, `FA-INV-02.unit-version`, `fa-thp`).
///
/// Explicit `@v<N>` spellings are always honored verbatim via `Amount::parse`
/// so cutover refusals (`FA-REF-214`) stay explicit and exact.
pub fn parse_amount_on(
    units: &UnitRegistry,
    cutovers: &BTreeMap<UnitId, UnitVersionCutoverRecord>,
    text: &str,
    effective_date: DateDay,
) -> Result<fa_money::Amount, fa_money::AmountError> {
    if cutovers.is_empty() {
        return fa_money::Amount::parse(text, units);
    }
    let trimmed = text.trim();
    let Some((num, unit_s)) = trimmed.rsplit_once(' ') else {
        return fa_money::Amount::parse(text, units);
    };
    let unit_token = unit_s.trim();
    if unit_token.contains("@v") {
        return fa_money::Amount::parse(text, units);
    }
    let Some(resolved_id) = active_unit_for_code_on(units, cutovers, unit_token, effective_date)
    else {
        return fa_money::Amount::parse(text, units);
    };
    let Some(resolved_unit) = units.get(resolved_id) else {
        return fa_money::Amount::parse(text, units);
    };
    let pinned = format!("{num} {}@v{}", resolved_unit.code, resolved_unit.version);
    fa_money::Amount::parse(&pinned, units)
}

/// Result of a committed (or idempotently retried) `add_unit` or `version_unit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitRegistered {
    pub spec: UnitEvolutionSpec,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    pub unit_table_digest: [u8; 32],
    /// True when an identical retry of the same key returned the recorded control.
    pub already_recorded: bool,
}

fn usage_refusal(message: String, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        message,
        "plan §4.4 (immutable Unit versions and exact ScaleConversion laws)",
        fix,
    )
}

fn corrupt(message: impl Into<String>) -> KernelError {
    KernelError::Corrupt(format!("unit evolution: {}", message.into()))
}

/// Extract the authoritative `SchemaControl` entry VID stored in a post-genesis
/// `Unit` vertex's `TARGET_REF` property.
pub(crate) fn unit_control_vid(row: &VertexRow) -> Result<Option<VId>, KernelError> {
    match prop(row, property::TARGET_REF) {
        None => Ok(None),
        Some(CanonicalScalar::Bytes(raw)) => {
            let arr: [u8; 16] = raw
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("unit.target_ref must be 16 bytes"))?;
            Ok(Some(VId(u128::from_le_bytes(arr))))
        }
        Some(_) => Err(corrupt("unit.target_ref must be bytes")),
    }
}

/// Decode and validate a post-genesis `Unit` vertex against its authoritative
/// `SchemaControl` entry at `at` (`FA-INV-04`, `FA-INV-02.unit-version`).
pub(crate) fn verify_evolved_unit_vertex<V: Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    unit_vid_expected: VId,
    row: &VertexRow,
    at: CommitSeq,
) -> Result<(UnitEvolutionSpec, VId, CommitSeq), KernelError> {
    let Some(ctrl_vid) = unit_control_vid(row)? else {
        return Err(corrupt(format!(
            "post-genesis unit {:032x} lacks its authoritative SchemaControl reference",
            unit_vid_expected.0
        )));
    };
    let Some(ctrl_row) = db.vertex_at(ctrl_vid, at)? else {
        return Err(corrupt(format!(
            "post-genesis unit {:032x} references absent SchemaControl {:032x}",
            unit_vid_expected.0, ctrl_vid.0
        )));
    };
    if !ctrl_row.labels.contains(&label::ENTRY) {
        return Err(corrupt(format!(
            "unit SchemaControl {:032x} is not an Entry vertex",
            ctrl_vid.0
        )));
    }
    if ctrl_row.created_at != row.created_at {
        return Err(corrupt(format!(
            "post-genesis unit {:032x} created at {} disagrees with SchemaControl {} at {}",
            unit_vid_expected.0, row.created_at.0, ctrl_vid.0, ctrl_row.created_at.0
        )));
    }
    let stored = crate::entry_storage::decode_at(db, &ctrl_row, at)?;
    if stored.proposal.book_id != book_id || stored.proposal.class != EntryClass::SCHEMA_CONTROL {
        return Err(corrupt(format!(
            "unit SchemaControl {:032x} has wrong book or class",
            ctrl_vid.0
        )));
    }
    let Some(ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_UNIT_REGISTER,
        canonical_bytes,
    }) = &stored.proposal.control
    else {
        return Err(corrupt(format!(
            "unit SchemaControl {:032x} does not carry SCHEMA_CHANGE_UNIT_REGISTER",
            ctrl_vid.0
        )));
    };
    let spec = UnitEvolutionSpec::decode(canonical_bytes)
        .map_err(|e| corrupt(format!("SchemaControl {:032x}: {e}", ctrl_vid.0)))?;
    let payload = match prop(row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(b)) => b.as_slice(),
        _ => return Err(corrupt("evolved unit vertex lacks _fa_payload bytes")),
    };
    let vertex_def = UnitDefinition::decode(payload)
        .map_err(|e| corrupt(format!("evolved unit {:032x}: {e}", unit_vid_expected.0)))?;
    if vertex_def != spec.definition {
        return Err(corrupt(format!(
            "evolved unit {:032x} payload disagrees with authoritative SchemaControl {:032x}",
            unit_vid_expected.0, ctrl_vid.0
        )));
    }
    let id = spec.definition.id;
    let unit = &spec.definition.unit;
    if bytes(row, property::BOOK_ID, "unit.book_id")? != book_id.0
        || int(row, property::UNIT_ID, "unit.unit_id")? != i64::from(id.0)
        || text(row, property::CODE, "unit.code")? != unit.code
        || int(row, property::VERSION, "unit.version")? != i64::from(unit.version)
        || int(row, property::SCALE, "unit.scale")? != i64::from(unit.scale)
        || unit_vid_expected != unit_vid(book_id, &format!("{}@v{}", unit.code, unit.version))
    {
        return Err(corrupt(format!(
            "evolved unit {} ({}@v{}) mirrors disagree with its journaled definition",
            id.0, unit.code, unit.version
        )));
    }
    match &spec.supersedes {
        None => {
            if prop(row, property::FA_EFFECTIVE_DAY).is_some() {
                return Err(corrupt(format!(
                    "v0 unit {} ({}) unexpectedly carries _fa_effective_day",
                    id.0, unit.code
                )));
            }
        }
        Some(cut) => {
            if prop(row, property::FA_EFFECTIVE_DAY)
                != Some(&CanonicalScalar::Int(i64::from(cut.effective_from.0)))
            {
                return Err(corrupt(format!(
                    "versioned unit {} ({}@v{}) _fa_effective_day mirror disagrees with cutover",
                    id.0, unit.code, unit.version
                )));
            }
        }
    }
    Ok((spec, ctrl_vid, row.created_at))
}

/// Reconstruct the complete journaled unit table and precision-version cutover
/// graph at `known_at` (`FA-INV-02.unit-version`, `fa-thp`).
pub fn read_unit_evolution_at<V: Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    supported: &UnitRegistry,
    at: CommitSeq,
) -> Result<UnitEvolutionState, KernelError> {
    let pre_payload = |what: &str| {
        KernelError::Corrupt(format!(
            "pre-payload unit table: {what}; this binary cannot infer missing unit facts, and no backfill exists before 1.0: keep the book unchanged and open it with its creating binary"
        ))
    };
    let root = db
        .vertex_at(book_root(), at)?
        .ok_or_else(|| KernelError::Corrupt("unit table has no Book root".into()))?;
    let expected_digest = match prop(&root, property::UNIT_TABLE_DIGEST) {
        None => return Err(pre_payload("Book.unit_table_digest is absent")),
        Some(CanonicalScalar::Bytes(bytes)) if bytes.as_slice().len() == 32 => {
            bytes.as_slice().to_vec()
        }
        _ => {
            return Err(KernelError::Corrupt(
                "Book.unit_table_digest must contain 32 bytes".into(),
            ));
        }
    };
    let genesis = db
        .vertex_at(book_root(), CommitSeq(1))?
        .filter(|birth| {
            birth.birth_ordinal == root.birth_ordinal && birth.labels.contains(&label::BOOK)
        })
        .ok_or_else(|| KernelError::Corrupt("unit table has no original Book root".into()))?;
    if bytes(&genesis, property::BOOK_ID, "genesis book.book_id")? != book_id.0 {
        return Err(KernelError::Corrupt(
            "journaled unit table does not belong to the genesis book".into(),
        ));
    }
    let genesis_digest = match prop(&genesis, property::UNIT_TABLE_DIGEST) {
        None => return Err(pre_payload("Book.unit_table_digest is absent at genesis")),
        Some(CanonicalScalar::Bytes(bytes)) if bytes.as_slice().len() == 32 => bytes.as_slice(),
        _ => {
            return Err(KernelError::Corrupt(
                "genesis Book.unit_table_digest must contain 32 bytes".into(),
            ));
        }
    };

    let mut genesis_defs: BTreeMap<UnitId, Unit> = BTreeMap::new();
    let mut evolved_defs: BTreeMap<UnitId, (UnitEvolutionSpec, VId, CommitSeq)> = BTreeMap::new();

    for vid in db.in_neighbours_at(book_root(), relation::IN_BOOK, at)? {
        let Some(row) = db.vertex_at(vid, at)? else {
            continue;
        };
        if !row.labels.contains(&label::UNIT) {
            continue;
        }
        let payload = match prop(&row, property::FA_PAYLOAD) {
            None => {
                return Err(pre_payload(&format!(
                    "unit {vid:?} has no canonical payload"
                )));
            }
            Some(CanonicalScalar::Bytes(bytes)) => bytes.as_slice(),
            _ => {
                return Err(KernelError::Corrupt(format!(
                    "unit {vid:?}._fa_payload must be bytes"
                )));
            }
        };
        if unit_control_vid(&row)?.is_some() {
            if row.created_at <= CommitSeq(1) {
                return Err(corrupt(format!(
                    "genesis unit {:032x} unexpectedly carries a post-genesis control reference",
                    vid.0
                )));
            }
            let (spec, ctrl_vid, seq) = verify_evolved_unit_vertex(db, book_id, vid, &row, at)?;
            let id = spec.definition.id;
            if evolved_defs.insert(id, (spec, ctrl_vid, seq)).is_some() {
                return Err(KernelError::Corrupt(format!(
                    "duplicate journaled evolved unit id {}",
                    id.0
                )));
            }
        } else {
            let definition = UnitDefinition::decode(payload)
                .map_err(|e| KernelError::Corrupt(format!("unit {vid:?}: {e}")))?;
            let id = definition.id;
            let unit = &definition.unit;
            let mismatch = |field: &str| {
                KernelError::Corrupt(format!(
                    "unit {} ({}@v{}) {field} differs from its journaled definition; refuse reinterpretation of historical amounts",
                    id.0, unit.code, unit.version
                ))
            };
            if bytes(&row, property::BOOK_ID, "unit.book_id")? != book_id.0 {
                return Err(mismatch("book_id mirror"));
            }
            if int(&row, property::UNIT_ID, "unit.unit_id")? != i64::from(id.0) {
                return Err(mismatch("id mirror"));
            }
            if text(&row, property::CODE, "unit.code")? != unit.code {
                return Err(mismatch("code mirror"));
            }
            if int(&row, property::VERSION, "unit.version")? != i64::from(unit.version) {
                return Err(mismatch("version mirror"));
            }
            if int(&row, property::SCALE, "unit.scale")? != i64::from(unit.scale) {
                return Err(mismatch("scale mirror"));
            }
            if vid != unit_vid(book_id, &format!("{}@v{}", unit.code, unit.version)) {
                return Err(mismatch("vertex identity"));
            }
            let Some(binary) = supported.get(id) else {
                return Err(mismatch("binary registry id (unsupported unit)"));
            };
            if binary.code != unit.code {
                return Err(mismatch("binary code"));
            }
            if binary.version != unit.version {
                return Err(mismatch("binary version"));
            }
            if binary.scale != unit.scale {
                return Err(mismatch("binary scale"));
            }
            if binary.kind != unit.kind {
                return Err(mismatch("binary kind/ISO 4217"));
            }
            if binary.rounding_default != unit.rounding_default {
                return Err(mismatch("binary default rounding law"));
            }
            if row.created_at != CommitSeq(1) {
                return Err(mismatch("genesis commit sequence"));
            }
            if genesis_defs.insert(id, definition.unit).is_some() {
                return Err(KernelError::Corrupt(format!(
                    "duplicate journaled unit id {}",
                    id.0
                )));
            }
        }
    }

    if evolved_defs.is_empty() && expected_digest.as_slice() != genesis_digest {
        return Err(KernelError::Corrupt(
            "Book.unit_table_digest differs from the genesis commitment to the unit table".into(),
        ));
    }
    if genesis_defs.is_empty() {
        return Err(KernelError::Corrupt("journaled unit table is empty".into()));
    }

    let mut units = UnitRegistry::empty();
    for (id, unit) in genesis_defs {
        if usize::try_from(id.0).ok() != Some(units.len()) {
            return Err(KernelError::Corrupt(format!(
                "journaled unit table has a gap before id {}",
                id.0
            )));
        }
        let assigned = units
            .register(unit)
            .map_err(|e| KernelError::Corrupt(format!("journaled unit {}: {e}", id.0)))?;
        if assigned != id {
            return Err(KernelError::Corrupt(format!(
                "duplicate journaled unit definition at id {}",
                id.0
            )));
        }
    }
    let actual_genesis_digest = fa_model::unit::unit_table_digest(&units)
        .map_err(|e| KernelError::Corrupt(format!("genesis unit table: {e}")))?;
    if actual_genesis_digest.as_slice() != genesis_digest {
        return Err(KernelError::Corrupt(
            "journaled genesis unit table differs from the genesis commitment to the unit table"
                .into(),
        ));
    }

    let mut cutovers: BTreeMap<UnitId, UnitVersionCutoverRecord> = BTreeMap::new();
    let mut predecessor_of: BTreeMap<UnitId, UnitId> = BTreeMap::new();
    let mut added_by: BTreeMap<UnitId, (VId, CommitSeq)> = BTreeMap::new();

    for (id, (spec, ctrl_vid, seq)) in evolved_defs {
        if usize::try_from(id.0).ok() != Some(units.len()) {
            return Err(KernelError::Corrupt(format!(
                "journaled evolved unit table has a gap before id {}",
                id.0
            )));
        }
        if let Some(cut) = spec.supersedes {
            let Some(prev) = units.get(cut.previous_unit_id).cloned() else {
                return Err(corrupt(format!(
                    "unit {} supersedes unknown unit id {}",
                    id.0, cut.previous_unit_id.0
                )));
            };
            if prev.code != spec.definition.unit.code
                || prev.kind != spec.definition.unit.kind
                || prev.scale != cut.previous_scale
                || spec.definition.unit.version != prev.version.saturating_add(1)
            {
                return Err(corrupt(format!(
                    "unit {} ({}@v{}) does not validly supersede {} ({}@v{})",
                    id.0,
                    spec.definition.unit.code,
                    spec.definition.unit.version,
                    cut.previous_unit_id.0,
                    prev.code,
                    prev.version
                )));
            }
            if cutovers.contains_key(&cut.previous_unit_id) {
                return Err(corrupt(format!(
                    "unit id {} is superseded more than once",
                    cut.previous_unit_id.0
                )));
            }
            cutovers.insert(
                cut.previous_unit_id,
                UnitVersionCutoverRecord {
                    previous_unit_id: cut.previous_unit_id,
                    previous_code: prev.code,
                    previous_version: prev.version,
                    previous_scale: prev.scale,
                    successor_unit_id: id,
                    successor_version: spec.definition.unit.version,
                    successor_scale: spec.definition.unit.scale,
                    effective_from: cut.effective_from,
                    law: cut.law,
                    control_entry: ctrl_vid,
                    recorded_at: seq,
                },
            );
            predecessor_of.insert(id, cut.previous_unit_id);
        }
        let assigned = units
            .register(spec.definition.unit)
            .map_err(|e| KernelError::Corrupt(format!("journaled evolved unit {}: {e}", id.0)))?;
        if assigned != id {
            return Err(KernelError::Corrupt(format!(
                "duplicate journaled evolved unit definition at id {}",
                id.0
            )));
        }
        added_by.insert(id, (ctrl_vid, seq));
    }

    let actual_digest = fa_model::unit::unit_table_digest(&units)
        .map_err(|e| KernelError::Corrupt(format!("unit table: {e}")))?;
    if expected_digest.as_slice() != actual_digest.as_slice() {
        return Err(KernelError::Corrupt(
            "journaled unit table differs from Book.unit_table_digest; a definition or membership is missing or changed".into(),
        ));
    }

    Ok(UnitEvolutionState {
        units,
        cutovers,
        predecessor_of,
        added_by,
    })
}

/// Reconstruct the complete journaled unit evolution state at the book's HEAD.
pub fn read_unit_evolution<V: Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    supported: &UnitRegistry,
) -> Result<UnitEvolutionState, KernelError> {
    let head = db.frontier()?;
    read_unit_evolution_at(db, book_id, supported, head)
}

fn decode_unit_control_spec(
    spelling: &str,
    row: &VertexRow,
    mut read_vertex: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<(UnitEvolutionSpec, UnitVersionCutover), KernelError> {
    if !row.labels.contains(&label::UNIT) {
        return Err(corrupt(format!("unit vertex {spelling} lacks Unit label")));
    }
    let Some(ctrl_vid) = unit_control_vid(row)? else {
        return Err(corrupt(format!(
            "unit {spelling} lacks authoritative SchemaControl reference"
        )));
    };
    let Some(ctrl_row) = read_vertex(ctrl_vid)? else {
        return Err(corrupt(format!(
            "unit {spelling} references absent SchemaControl {:032x}",
            ctrl_vid.0
        )));
    };
    let payload_bytes = match prop(&ctrl_row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(b)) => b.as_slice(),
        _ => {
            return Err(corrupt(format!(
                "unit SchemaControl {:032x} lacks inline _fa_payload bytes",
                ctrl_vid.0
            )));
        }
    };
    let stored = Entry::decode(payload_bytes)?;
    let Some(ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_UNIT_REGISTER,
        canonical_bytes,
    }) = &stored.proposal.control
    else {
        return Err(corrupt(format!(
            "unit SchemaControl {:032x} does not carry SCHEMA_CHANGE_UNIT_REGISTER",
            ctrl_vid.0
        )));
    };
    let spec = UnitEvolutionSpec::decode(canonical_bytes)
        .map_err(|e| corrupt(format!("unit SchemaControl {:032x}: {e}", ctrl_vid.0)))?;
    let Some(cut) = spec.supersedes else {
        return Err(corrupt(format!(
            "unit {spelling} SchemaControl lacks cutover metadata"
        )));
    };
    Ok((spec, cut))
}

/// O(1) point-read cutover guard on the hot posting path (`post/accounts.rs`).
///
/// 1. Forward check: witnesses `unit_vid(book_id, "{code}@v{version + 1}")`
///    inside the posting `WriteTxn`. When present and `effective_date >=
///    cut.effective_from`, refuses with `FA-REF-214 UNIT_SUPERSEDED` naming
///    the successor version.
/// 2. Backward check (only when `unit.version > 0`; zero extra reads for v0):
///    witnesses `unit_vid(book_id, "{code}@v{version}")` and refuses if
///    `effective_date < cut.effective_from`, preventing a newer precision
///    version from leaking into dates before its effective cutover.
pub(crate) fn check_unit_cutover_with(
    book: &BookContext,
    unit_id: UnitId,
    leg_index: usize,
    effective_date: DateDay,
    mut read_vertex: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Option<Refusal>, KernelError> {
    let Some(unit) = book.units.get(unit_id) else {
        return Ok(None);
    };
    let cur_spelling = format!("{}@v{}", unit.code, unit.version);

    // 1. Refuse a newer version posted strictly before its cutover date.
    if unit.version > 0 {
        let cur_vid = unit_vid(book.book_id, &cur_spelling);
        let Some(cur_row) = read_vertex(cur_vid)? else {
            return Err(corrupt(format!(
                "registered unit {cur_spelling} vertex is absent"
            )));
        };
        let (_, cut) = decode_unit_control_spec(&cur_spelling, &cur_row, &mut read_vertex)?;
        if effective_date < cut.effective_from {
            let prev_version = unit.version.saturating_sub(1);
            let prev_spelling = format!("{}@v{prev_version}", unit.code);
            return Ok(Some(
                Refusal::new(
                    code::UNIT_SUPERSEDED,
                    exit::REFUSAL,
                    format!(
                        "leg {leg_index}: unit `{cur_spelling}` (scale {}) is effective from {} and cannot be posted on {}; use `{prev_spelling}` (scale {}) for dates before {}",
                        unit.scale,
                        cut.effective_from,
                        effective_date,
                        cut.previous_scale,
                        cut.effective_from
                    ),
                    "plan §4.4; FA-INV-02.unit-version (a precision version is valid only on or after its journaled effective_from cutover)",
                    format!(
                        "run fa unit list --json to inspect active unit versions and cutovers, then post using `{prev_spelling}` for dates before {} or choose an effective date on or after {}",
                        cut.effective_from, cut.effective_from
                    ),
                )
                .at("leg", leg_index)
                .at("unit", cur_spelling)
                .at("predecessor", prev_spelling.clone())
                .at("effective_from", cut.effective_from.to_string())
                .because(Why::Law("FA-INV-02.unit-version".to_string()))
                .or_field_change(format!("legs[{leg_index}].unit"), vec![prev_spelling]),
            ));
        }
    }

    // 2. Refuse a superseded version posted on or after its successor's cutover date.
    let Some(next_version) = unit.version.checked_add(1) else {
        return Ok(None);
    };
    let next_spelling = format!("{}@v{next_version}", unit.code);
    let next_vid = unit_vid(book.book_id, &next_spelling);
    let Some(succ_row) = read_vertex(next_vid)? else {
        return Ok(None);
    };
    let (spec, cut) = decode_unit_control_spec(&next_spelling, &succ_row, &mut read_vertex)?;
    if cut.previous_unit_id != unit_id {
        return Err(corrupt(format!(
            "successor unit {next_spelling} supersedes unit id {}, not {}",
            cut.previous_unit_id.0, unit_id.0
        )));
    }
    if effective_date >= cut.effective_from {
        return Ok(Some(
            Refusal::new(
                code::UNIT_SUPERSEDED,
                exit::REFUSAL,
                format!(
                    "leg {leg_index}: unit `{cur_spelling}` (scale {}) was superseded on {} by `{next_spelling}` (scale {}, law {})",
                    unit.scale,
                    cut.effective_from,
                    spec.definition.unit.scale,
                    cut.law.name()
                ),
                "plan §4.4; FA-INV-02.unit-version (posting into a superseded unit version on or after its successor's effective date is refused)",
                format!(
                    "run fa unit list --json to inspect active unit versions and cutovers, then post using the successor unit version `{next_spelling}` (effective {}) or choose an effective date before {}",
                    cut.effective_from, cut.effective_from
                ),
            )
            .at("leg", leg_index)
            .at("unit", cur_spelling)
            .at("successor", next_spelling.clone())
            .at("effective_from", cut.effective_from.to_string())
            .because(Why::Law("FA-INV-02.unit-version".to_string()))
            .or_field_change(format!("legs[{leg_index}].unit"), vec![next_spelling]),
        ));
    }
    Ok(None)
}

/// Journal a brand-new book unit at version 0 (`fa unit add`).
#[allow(clippy::too_many_arguments)]
pub async fn add_unit<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &AddUnitRequest,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<UnitRegistered> {
    if let Some(refusal) = admit_schema_change(db, book, principal, capability)? {
        return Ok(Err(refusal));
    }
    if !fa_registry::is_valid_unit_code(&req.code) {
        return Ok(Err(usage_refusal(
            format!(
                "invalid unit code `{}`: must be 1..=64 bytes with no whitespace or `@v`",
                req.code
            ),
            "fa unit add <code> --scale <0..=38> --kind currency|commodity|share|time|count|custom",
        )));
    }
    if req.scale > 38 {
        return Ok(Err(usage_refusal(
            format!("unit scale {} exceeds maximum 38", req.scale),
            "choose an integer scale in 0..=38",
        )));
    }
    let unit = Unit {
        code: req.code.clone(),
        scale: req.scale,
        version: 0,
        kind: req.kind,
        rounding_default: req.rounding_default,
    };
    commit_unit_evolution(
        db,
        ctx,
        book,
        unit,
        None,
        principal,
        key,
        description,
        capability,
    )
    .await
}

/// Journal the next lossless precision version of an existing book unit
/// (`fa unit version`, e.g. `USD@v0` scale 2 → `USD@v1` scale 4 effective `2026-04-01`).
#[allow(clippy::too_many_arguments)]
pub async fn version_unit<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &VersionUnitRequest,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<UnitRegistered> {
    if let Some(refusal) = admit_schema_change(db, book, principal, capability)? {
        return Ok(Err(refusal));
    }
    if !fa_registry::is_valid_unit_code(&req.code) {
        return Ok(Err(usage_refusal(
            format!("invalid unit code `{}`", req.code),
            "fa unit version <code> --scale <0..=38> --effective-from YYYY-MM-DD",
        )));
    }
    if req.new_scale > 38 {
        return Ok(Err(usage_refusal(
            format!("unit scale {} exceeds maximum 38", req.new_scale),
            "choose an integer scale in 0..=38 strictly greater than the current version's scale",
        )));
    }
    if key.is_empty() || key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES {
        return Ok(Err(usage_refusal(
            "idempotency key must be 1..=256 bytes".into(),
            "pass a non-empty --key (at most 256 bytes)",
        )));
    }
    if let Err(refusal) = crate::policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let current_state = read_unit_evolution(db, book.book_id, &book.units)?;
    // Check idempotent retry on the named key BEFORE resolving the current
    // highest version of `req.code`: after a first `version_unit` commits
    // `USD@v1` (scale 4), retrying the identical request with the same key
    // sees `USD@v1` as latest and must return `already_recorded = true`
    // rather than refusing `4 -> 4` as non-increasing (FA-INV-09).
    let evid = entry_vid(book.book_id, &principal.0.to_le_bytes(), key);
    if let Some(row) = db.vertex(evid)? {
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::SCHEMA_CONTROL) {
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
        let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_UNIT_REGISTER,
            canonical_bytes,
        }) = &stored.proposal.control
        else {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records a different control",
                "FA-INV-09",
                "use a fresh idempotency key",
            )));
        };
        let existing_spec = UnitEvolutionSpec::decode(canonical_bytes)
            .map_err(|e| corrupt(format!("retried unit version control: {e}")))?;
        let rounding_matches = match req.rounding_default {
            Some(r) => existing_spec.definition.unit.rounding_default == r,
            None => existing_spec
                .supersedes
                .and_then(|c| current_state.units.get(c.previous_unit_id))
                .is_some_and(|p| {
                    p.rounding_default == existing_spec.definition.unit.rounding_default
                }),
        };
        let matches_req = stored.proposal.principal_ref == principal
            && existing_spec.definition.unit.code == req.code
            && existing_spec.definition.unit.scale == req.new_scale
            && rounding_matches
            && existing_spec
                .supersedes
                .is_some_and(|c| c.effective_from == req.effective_from && c.law == req.law);
        if !matches_req {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records a different unit version",
                "FA-INV-09",
                "retry the original unit version parameters or use a new key",
            )));
        }
        let digest = fa_model::unit::unit_table_digest(&current_state.units)
            .map_err(|e| corrupt(format!("unit table digest: {e}")))?;
        return Ok(Ok(UnitRegistered {
            spec: existing_spec,
            control_entry: evid,
            recorded_at: row.created_at,
            unit_table_digest: digest,
            already_recorded: true,
        }));
    }
    let Some(prev_id) = current_state.units.lookup(&req.code) else {
        return Ok(Err(usage_refusal(
            format!(
                "unit `{}` is not registered in this book; add it first before versioning",
                req.code
            ),
            format!("fa unit add {} --scale <scale> --kind <kind>", req.code),
        )));
    };
    let prev = current_state
        .units
        .get(prev_id)
        .ok_or_else(|| corrupt("lookup returned missing unit"))?
        .clone();
    if req.law.factor(prev.scale, req.new_scale).is_none() {
        return Ok(Err(usage_refusal(
            format!(
                "precision upgrade of `{}`@v{} (scale {}) to scale {} is not a lossless ExactPowerOfTen scale increase (scale must strictly increase within 0..=38; economic redenomination requires a distinct unit and Rate document)",
                prev.code, prev.version, prev.scale, req.new_scale
            ),
            format!(
                "choose --scale strictly greater than {} (up to 38) under law ExactPowerOfTen",
                prev.scale
            ),
        )));
    }
    let Some(next_version) = prev.version.checked_add(1) else {
        return Ok(Err(usage_refusal(
            format!("unit `{}` exhausted its u16 version counter", prev.code),
            "register a distinct unit code",
        )));
    };
    if let Some(prev_pred_id) = current_state.predecessor_of.get(&prev_id)
        && let Some(prev_cut) = current_state.cutovers.get(prev_pred_id)
        && req.effective_from <= prev_cut.effective_from
    {
        return Ok(Err(usage_refusal(
            format!(
                "cutover date {} must be strictly after previous version cutover {}",
                req.effective_from, prev_cut.effective_from
            ),
            format!(
                "choose --effective-from strictly after {}",
                prev_cut.effective_from
            ),
        )));
    }
    let unit = Unit {
        code: prev.code.clone(),
        scale: req.new_scale,
        version: next_version,
        kind: prev.kind,
        rounding_default: req.rounding_default.unwrap_or(prev.rounding_default),
    };
    let cutover = UnitVersionCutover {
        previous_unit_id: prev_id,
        previous_scale: prev.scale,
        effective_from: req.effective_from,
        law: req.law,
    };
    commit_unit_evolution(
        db,
        ctx,
        book,
        unit,
        Some(cutover),
        principal,
        key,
        description,
        capability,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn commit_unit_evolution<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    unit: Unit,
    supersedes: Option<UnitVersionCutover>,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<UnitRegistered> {
    if key.is_empty() || key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES {
        return Ok(Err(usage_refusal(
            "idempotency key must be 1..=256 bytes".into(),
            "pass a non-empty --key (at most 256 bytes)",
        )));
    }
    if let Err(refusal) = crate::policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let evid = entry_vid(book.book_id, &principal.0.to_le_bytes(), key);
    let spelling = format!("{}@v{}", unit.code, unit.version);
    let uvid = unit_vid(book.book_id, &spelling);

    // Load current journaled unit state before opening the WriteTxn to allocate
    // the exact next contiguous UnitId; the WriteTxn CAS on Book.unit_table_digest
    // guarantees strict serializability against concurrent unit registrations.
    let current_state = read_unit_evolution(db, book.book_id, &book.units)?;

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

    // Idempotent retry check against an existing control entry under this key.
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::SCHEMA_CONTROL) {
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
        let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_UNIT_REGISTER,
            canonical_bytes,
        }) = &stored.proposal.control
        else {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records a different control",
                "FA-INV-09",
                "use a fresh idempotency key",
            )));
        };
        let existing_spec = UnitEvolutionSpec::decode(canonical_bytes)
            .map_err(|e| corrupt(format!("retried unit control: {e}")))?;
        let matches_content = existing_spec.definition.unit == unit
            && existing_spec.supersedes == supersedes
            && stored.proposal.principal_ref == principal;
        if !matches_content {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records a different unit registration",
                "FA-INV-09",
                "retry the original unit parameters or use a new key",
            )));
        }
        let digest = fa_model::unit::unit_table_digest(&current_state.units)
            .map_err(|e| corrupt(format!("unit table digest: {e}")))?;
        return Ok(Ok(UnitRegistered {
            spec: existing_spec,
            control_entry: evid,
            recorded_at: row.created_at,
            unit_table_digest: digest,
            already_recorded: true,
        }));
    }

    // Refuse duplicate unit code (for v0 add) or duplicate version vertex.
    if supersedes.is_none() && current_state.units.lookup(&unit.code).is_some() {
        txn.abort();
        return Ok(Err(usage_refusal(
            format!(
                "unit `{}` is already registered in this book; use `fa unit version` for a precision upgrade",
                unit.code
            ),
            format!(
                "fa unit version {} --scale <higher-scale> --effective-from YYYY-MM-DD",
                unit.code
            ),
        )));
    }
    if txn.vertex(db, uvid)?.is_some() {
        txn.abort();
        return Ok(Err(usage_refusal(
            format!("unit `{spelling}` already exists in this book"),
            "fa unit list --book <path> shows registered unit versions",
        )));
    }

    // Refuse a backdated cutover when committed entries in the superseded unit
    // already exist on or after `cut.effective_from` (witnessed inside this
    // WriteTxn so a concurrent post on >= cut.effective_from triggers FCW).
    if let Some(cut) = supersedes {
        let head = db.frontier()?;
        let mut latest_conflict: Option<DateDay> = None;
        for row in crate::op_witness::txn_vertices(&txn, db)? {
            if !row.labels.contains(&label::ENTRY) {
                continue;
            }
            let entry = crate::entry_storage::decode_at(db, &row, head)?;
            if entry.proposal.book_id != book.book_id
                || entry.proposal.branch_id != Id128::TRUNK
                || entry.proposal.class.is_book_scoped_control()
                || entry.proposal.legs.is_empty()
            {
                continue;
            }
            let eff = entry.proposal.effective_date;
            if eff >= cut.effective_from
                && entry
                    .proposal
                    .legs
                    .iter()
                    .any(|leg| leg.amount.unit == cut.previous_unit_id)
            {
                latest_conflict = Some(latest_conflict.map_or(eff, |d| d.max(eff)));
            }
        }
        if let Some(conflict_day) = latest_conflict {
            txn.abort();
            let prev = current_state
                .units
                .get(cut.previous_unit_id)
                .ok_or_else(|| corrupt("superseded unit missing"))?;
            return Ok(Err(Refusal::new(
                code::UNIT_SUPERSEDED,
                exit::REFUSAL,
                format!(
                    "cannot cut over `{}@v{}` on {}: committed entries in `{}@v{}` already exist through {}",
                    prev.code, prev.version, cut.effective_from, prev.code, prev.version, conflict_day
                ),
                "plan §4.4; FA-INV-02.unit-version (a unit cutover cannot be backdated over already-committed postings in the superseded unit)",
                format!(
                    "choose --effective-from strictly after {conflict_day}"
                ),
            )
            .at("unit", format!("{}@v{}", prev.code, prev.version))
            .at("effective_from", cut.effective_from.to_string())
            .at("latest_existing_entry", conflict_day.to_string())
            .because(Why::Law("FA-INV-02.unit-version".to_string()))));
        }
    }

    let next_id = UnitId(
        u32::try_from(current_state.units.len())
            .map_err(|_| corrupt("unit registry exhausted u32 ids"))?,
    );
    let mut updated_units = current_state.units.clone();
    let assigned = updated_units
        .register(unit.clone())
        .map_err(|e| corrupt(format!("register evolved unit: {e}")))?;
    if assigned != next_id {
        txn.abort();
        return Err(corrupt(format!(
            "allocated unit id {} disagrees with expected {}",
            assigned.0, next_id.0
        )));
    }
    let next_digest = fa_model::unit::unit_table_digest(&updated_units)
        .map_err(|e| corrupt(format!("updated unit table digest: {e}")))?;

    let spec = UnitEvolutionSpec {
        definition: UnitDefinition { id: next_id, unit },
        supersedes,
    };
    let spec_bytes = spec
        .canonical_bytes()
        .map_err(|e| corrupt(format!("encode unit evolution spec: {e}")))?;
    let proposal: EntryPayload = schema_control_proposal(
        book,
        SCHEMA_CHANGE_UNIT_REGISTER,
        spec_bytes,
        principal,
        DateDay(0),
        key,
        description,
    );
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }

    let witnessed_digest = txn.vertex_scalar(db, book_root(), property::UNIT_TABLE_DIGEST)?;
    let expected_prev_digest = fa_model::unit::unit_table_digest(&current_state.units)
        .map_err(|e| corrupt(format!("current unit table digest: {e}")))?;
    let expected_prev_scalar = Some(scalar_bytes(
        "unit_table_digest",
        expected_prev_digest.to_vec(),
    )?);
    if witnessed_digest != expected_prev_scalar {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            "the book's unit table changed concurrently before commit",
            "FG-LAW-FCW-01",
            "re-read the unit table and retry with the current frontier",
        )));
    }

    let entry = proposal.seal(Vec::new(), None)?;
    let root = book_root();
    let def_payload = spec
        .definition
        .canonical_bytes()
        .map_err(|e| corrupt(format!("encode unit definition: {e}")))?;
    let mut unit_props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("unit._fa_payload", def_payload)?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (
            property::CODE,
            scalar_text("code", &spec.definition.unit.code)?,
        ),
        (
            property::SCALE,
            CanonicalScalar::Int(i64::from(spec.definition.unit.scale)),
        ),
        (
            property::VERSION,
            CanonicalScalar::Int(i64::from(spec.definition.unit.version)),
        ),
        (
            property::UNIT_ID,
            CanonicalScalar::Int(i64::from(spec.definition.id.0)),
        ),
        (
            property::TARGET_REF,
            scalar_bytes("unit.target_ref", evid.0.to_le_bytes().to_vec())?,
        ),
    ];
    if let Some(cut) = spec.supersedes {
        unit_props.push((
            property::FA_EFFECTIVE_DAY,
            CanonicalScalar::Int(i64::from(cut.effective_from.0)),
        ));
    }
    unit_props.sort_by_key(|(k, _)| k.0);

    let mut in_book = WriteBatch::new(relation::IN_BOOK);
    in_book.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut in_book, &entry, evid)?;
    in_book.create_vertex(uvid, vec![label::UNIT], unit_props);
    in_book.add_edge(edge_id(relation::IN_BOOK, uvid, root), uvid, root, vec![]);
    in_book.compare_and_set_vertex_property(
        root,
        property::UNIT_TABLE_DIGEST,
        witnessed_digest,
        scalar_bytes("unit_table_digest", next_digest.to_vec())?,
        WriteMismatchPolicy::AbortWrite,
    );

    let mut batches = vec![in_book];
    if let Some(cut) = spec.supersedes {
        let prev = current_state
            .units
            .get(cut.previous_unit_id)
            .ok_or_else(|| corrupt("superseded unit missing"))?;
        let prev_vid = unit_vid(book.book_id, &format!("{}@v{}", prev.code, prev.version));
        let mut supersedes_batch = WriteBatch::new(relation::SUPERSEDES);
        supersedes_batch.add_edge(
            edge_id(relation::SUPERSEDES, uvid, prev_vid),
            uvid,
            prev_vid,
            vec![],
        );
        batches.push(supersedes_batch);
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
        Ok(recorded_at) => Ok(Ok(UnitRegistered {
            spec,
            control_entry: evid,
            recorded_at,
            unit_table_digest: next_digest,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a unit registration witness changed concurrently: {detail}"),
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                "the book's unit table changed concurrently before commit",
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            "this unit registration collided on a derived identity",
            "FA-INV-09",
            "retry the original key or use a fresh key",
        ))),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::runtime::{Runtime, RuntimeBuilder};
    use asupersync::{Budget, Cx};
    use fa_model::{
        AccountType, EntryOrigin, EvidenceRef, LegPayload, Oid, SealKey, SymbolTable, account_vid,
    };
    use fa_money::{Amount, Side};
    use fa_policy::{Op, Profile};
    use fa_time::FiscalCalendar;
    use fgdb::{DatabaseKeys, MemVfs};
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    const PRINCIPAL: VId = VId(7);
    const SEAL_KEY: [u8; 32] = [0x84; 32];

    /// Seal `text` under the harness book's key. A free function, so a call
    /// that already borrows `h.db` mutably can take it as an argument.
    fn desc(text: &str) -> Erasable<String> {
        Erasable::seal(
            &text.to_string(),
            None,
            &SealKey(SEAL_KEY),
            [0x22; 32],
            [0x33; 24],
        )
    }

    struct Harness {
        runtime: Runtime,
        root: Cx,
        db: Database<MemVfs>,
        book: BookContext,
        cash: VId,
        revenue: VId,
        evidence: EvidenceRef,
    }

    impl Harness {
        fn new() -> Self {
            let runtime = RuntimeBuilder::new().build().unwrap();
            let root = runtime.request_cx_with_budget(Budget::INFINITE);
            let ctx = PurposeContexts::narrow_runtime_root(&root);
            let keys = DatabaseKeys::new(
                [0x81; 32],
                DatabaseSecurityNamespaceId([0x82; 32]),
                [0x83; 32],
            );
            let mut db = runtime
                .block_on(Database::open_memory(&ctx.commit(), keys))
                .unwrap();
            let units = UnitRegistry::with_defaults();
            let usd = units.lookup("USD").unwrap();
            let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
            let symbols = SymbolTable::compiled();
            let spec = crate::genesis::BookSpec {
                book_id: Id128([0x44; 16]),
                name: "Unit evolution test".into(),
                base_unit: usd,
                calendar: calendar.clone(),
                time_zone_policy: None,
                entities: Vec::new(),
                opening_date: None,
            };
            runtime
                .block_on(crate::genesis::create_book(
                    &mut db, &ctx, &spec, &units, &symbols,
                ))
                .unwrap();
            let book = BookContext {
                book_id: spec.book_id,
                calendar,
                units,
                seal_key: SealKey(SEAL_KEY),
                symbols,
            };
            let schema_cap = Capability::new(
                PRINCIPAL,
                Profile::Human,
                &[Op::Read, Op::SchemaChange, Op::Close, Op::Post],
                PRINCIPAL,
            )
            .unwrap();
            let accounts = vec![
                crate::genesis::AccountSpec {
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    parent_code: None,
                    unit_policy: crate::genesis::UnitPolicy::Single(usd),
                    limit: None,
                },
                crate::genesis::AccountSpec {
                    code: "4000".into(),
                    name: "Revenue".into(),
                    account_type: AccountType::REVENUE.0,
                    normal_balance: 1,
                    is_leaf: true,
                    parent_code: None,
                    unit_policy: crate::genesis::UnitPolicy::Single(usd),
                    limit: None,
                },
            ];
            runtime
                .block_on(crate::genesis::install_chart_undated(
                    &mut db,
                    &ctx,
                    &book,
                    &accounts,
                    PRINCIPAL,
                    b"chart",
                    desc("install chart"),
                    &schema_cap,
                ))
                .unwrap()
                .unwrap();
            runtime
                .block_on(crate::period_creation::create_periods(
                    &mut db,
                    &ctx,
                    &book,
                    2026,
                    PRINCIPAL,
                    desc("fy2026"),
                    &schema_cap,
                ))
                .unwrap()
                .unwrap();
            for p in ["FY2026-P03", "FY2026-P04"] {
                runtime
                    .block_on(crate::period::transition_period(
                        &mut db,
                        &ctx,
                        &book,
                        p,
                        fa_time::PeriodTransition::Open,
                        PRINCIPAL,
                        1,
                        format!("open-{p}").as_bytes(),
                        desc("open"),
                        &schema_cap,
                        &[],
                    ))
                    .unwrap()
                    .unwrap();
            }
            let source = crate::evidence::Document {
                book_id: book.book_id,
                kind: 1,
                mime: "text/plain".into(),
                grade: 3,
                retrieved_by: PRINCIPAL,
                bytes: b"invoice".to_vec(),
            };
            let evidence = source.evidence_ref(1);
            runtime
                .block_on(crate::evidence::add_document(&mut db, &ctx, &book, &source))
                .unwrap()
                .unwrap();
            let cash = account_vid(book.book_id, "1000");
            let revenue = account_vid(book.book_id, "4000");
            Self {
                runtime,
                root,
                db,
                book,
                cash,
                revenue,
                evidence,
            }
        }

        fn cx(&self) -> PurposeContexts {
            PurposeContexts::narrow_runtime_root(&self.root)
        }

        fn cap(&self, ops: &[Op]) -> Capability {
            Capability::new(PRINCIPAL, Profile::Human, ops, PRINCIPAL).unwrap()
        }

        fn refresh_units(&mut self) {
            let state = read_unit_evolution(&self.db, self.book.book_id, &self.book.units).unwrap();
            self.book.units = state.units;
        }

        fn post_two_leg(
            &mut self,
            day: DateDay,
            unit: UnitId,
            mantissa: i128,
            key: &[u8],
            cap: &Capability,
        ) -> Result<crate::post::Posted, Refusal> {
            let legs = vec![
                LegPayload::simple(Side::Debit, self.cash, Amount::new(unit, mantissa)),
                LegPayload::simple(Side::Credit, self.revenue, Amount::new(unit, mantissa)),
            ];
            let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
            let proposal = EntryPayload {
                schema_minor: 0,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: Some(day),
                description: desc("sale"),
                effective_period: None,
                legs,
                control: None,
                unit_totals,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([0x55; 32]),
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence: vec![self.evidence],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let cx = self.cx();
            self.runtime
                .block_on(crate::post::post(
                    &mut self.db,
                    &cx,
                    &self.book,
                    crate::post::PostRequest {
                        proposal,
                        approvals: Vec::new(),
                        capability: cap.clone(),
                        plan_certificate: None,
                    },
                ))
                .unwrap()
        }
    }

    #[test]
    fn unit_add_version_cutover_and_invariance_hold_and_negatives_refuse() {
        let mut h = Harness::new();
        let cx = h.cx();
        let schema_cap = h.cap(&[Op::Read, Op::SchemaChange]);
        let post_cap = h.cap(&[Op::Read, Op::Post]);
        let usd_v0 = h.book.units.lookup("USD@v0").unwrap();

        // 1. Historical pre-cutover entry in USD@v0 (100.00 USD = 10_000 mantissa).
        let march_day = DateDay::parse("2026-03-15").unwrap();
        let crate::post::Posted::Committed {
            entry_ref: march_ref,
            ..
        } = h
            .post_two_leg(march_day, usd_v0, 10_000, b"march-1", &post_cap)
            .unwrap()
        else {
            panic!("expected committed march post");
        };
        let seq_before_evolution = h.db.frontier().unwrap();
        let march_row_before = h.db.vertex(march_ref.vid).unwrap().unwrap();
        let march_entry_before =
            crate::entry_storage::decode_at(&h.db, &march_row_before, seq_before_evolution)
                .unwrap();

        // 2. Unauthorized add_unit (lacks SchemaChange) is refused with zero writes.
        let unauth = h
            .runtime
            .block_on(add_unit(
                &mut h.db,
                &cx,
                &h.book,
                &AddUnitRequest {
                    code: "XAU".into(),
                    scale: 6,
                    kind: UnitKind::Commodity,
                    rounding_default: RoundingLaw::HalfEven,
                },
                PRINCIPAL,
                b"add-xau-unauth",
                desc("unauth"),
                &post_cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(unauth.exit, exit::SAFETY);
        assert_eq!(h.db.frontier().unwrap(), seq_before_evolution);

        // 3. Authorized add_unit("XAU", scale 6, Commodity) + idempotent retry.
        let add_req = AddUnitRequest {
            code: "XAU".into(),
            scale: 6,
            kind: UnitKind::Commodity,
            rounding_default: RoundingLaw::HalfEven,
        };
        let added = h
            .runtime
            .block_on(add_unit(
                &mut h.db,
                &cx,
                &h.book,
                &add_req,
                PRINCIPAL,
                b"add-xau",
                desc("add XAU"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        assert!(!added.already_recorded);
        assert_eq!(added.spec.definition.unit.code, "XAU");
        assert_eq!(added.spec.definition.unit.version, 0);
        assert_eq!(added.spec.definition.unit.scale, 6);
        let retry_add = h
            .runtime
            .block_on(add_unit(
                &mut h.db,
                &cx,
                &h.book,
                &add_req,
                PRINCIPAL,
                b"add-xau",
                desc("add XAU"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        assert!(retry_add.already_recorded);
        assert_eq!(retry_add.control_entry, added.control_entry);

        // Duplicate add_unit("USD") is refused.
        let dup = h
            .runtime
            .block_on(add_unit(
                &mut h.db,
                &cx,
                &h.book,
                &AddUnitRequest {
                    code: "USD".into(),
                    scale: 2,
                    kind: UnitKind::Currency { iso4217: 840 },
                    rounding_default: RoundingLaw::HalfEven,
                },
                PRINCIPAL,
                b"dup-usd",
                desc("dup"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(dup.exit, exit::USAGE);

        // 4. Non-increasing scale on version_unit is refused.
        let cutover_day = DateDay::parse("2026-04-01").unwrap();
        for bad_scale in [0u8, 1, 2] {
            let bad = h
                .runtime
                .block_on(version_unit(
                    &mut h.db,
                    &cx,
                    &h.book,
                    &VersionUnitRequest {
                        code: "USD".into(),
                        new_scale: bad_scale,
                        effective_from: cutover_day,
                        rounding_default: None,
                        law: ScaleConversionLaw::ExactPowerOfTen,
                    },
                    PRINCIPAL,
                    format!("bad-scale-{bad_scale}").as_bytes(),
                    desc("bad scale"),
                    &schema_cap,
                ))
                .unwrap()
                .unwrap_err();
            assert_eq!(bad.exit, exit::USAGE);
        }

        // 5. Authorized version_unit("USD", scale 4, 2026-04-01, ExactPowerOfTen) + retry + conflict.
        let ver_req = VersionUnitRequest {
            code: "USD".into(),
            new_scale: 4,
            effective_from: cutover_day,
            rounding_default: None,
            law: ScaleConversionLaw::ExactPowerOfTen,
        };
        let versioned = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &ver_req,
                PRINCIPAL,
                b"ver-usd-v1",
                desc("USD@v1"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        assert!(!versioned.already_recorded);
        let usd_v1 = versioned.spec.definition.id;
        assert_eq!(versioned.spec.definition.unit.version, 1);
        assert_eq!(versioned.spec.definition.unit.scale, 4);

        let retry_ver = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &ver_req,
                PRINCIPAL,
                b"ver-usd-v1",
                desc("USD@v1"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        assert!(retry_ver.already_recorded);
        assert_eq!(retry_ver.control_entry, versioned.control_entry);

        let conflict_ver = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &VersionUnitRequest {
                    new_scale: 6,
                    ..ver_req.clone()
                },
                PRINCIPAL,
                b"ver-usd-v1",
                desc("USD@v1 conflict"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(conflict_ver.code, code::IDEMPOTENCY_CONFLICT);
        assert_eq!(conflict_ver.exit, exit::CONFLICT);

        h.refresh_units();
        let state = read_unit_evolution(&h.db, h.book.book_id, &h.book.units).unwrap();
        assert_eq!(
            state.active_unit_for_code_on("USD", DateDay::parse("2026-03-31").unwrap()),
            Some(usd_v0)
        );
        assert_eq!(
            state.active_unit_for_code_on("USD", cutover_day),
            Some(usd_v1)
        );
        assert_eq!(
            state
                .parse_amount_on("100.00 USD", DateDay::parse("2026-03-31").unwrap())
                .unwrap(),
            fa_money::Amount::new(usd_v0, 10_000)
        );
        assert!(
            state
                .parse_amount_on("50.1234 USD", DateDay::parse("2026-03-31").unwrap())
                .is_err()
        );
        assert_eq!(
            state.parse_amount_on("100.00 USD", cutover_day).unwrap(),
            fa_money::Amount::new(usd_v1, 1_000_000)
        );
        assert_eq!(
            state
                .parse_amount_on("50.1234 USD", DateDay::parse("2026-04-05").unwrap())
                .unwrap(),
            fa_money::Amount::new(usd_v1, 501_234)
        );
        // Explicit @vN always stays pinned to the named version so cutover refusals remain exact.
        assert_eq!(
            state.parse_amount_on("50.00 USD@v0", cutover_day).unwrap(),
            fa_money::Amount::new(usd_v0, 5_000)
        );
        assert_eq!(
            state
                .parse_amount_on("50.0000 USD@v1", DateDay::parse("2026-03-31").unwrap())
                .unwrap(),
            fa_money::Amount::new(usd_v1, 500_000)
        );
        assert_eq!(state.scale_chain(usd_v0, usd_v1).map(|(f, _)| f), Some(100));

        // Historical prefix before evolution still reconstructs exact genesis units.
        let state_before =
            read_unit_evolution_at(&h.db, h.book.book_id, &h.book.units, seq_before_evolution)
                .unwrap();
        assert!(state_before.units.lookup("XAU").is_none());
        assert!(state_before.units.lookup("USD@v1").is_none());
        assert!(state_before.cutovers.is_empty());

        // 6. Posting USD@v0 on/after 2026-04-01 is refused with FA-REF-214 and zero writes.
        let before_refusal = h.db.frontier().unwrap();
        for day_s in ["2026-04-01", "2026-04-05"] {
            let day = DateDay::parse(day_s).unwrap();
            let err = h
                .post_two_leg(
                    day,
                    usd_v0,
                    5_000,
                    format!("old-usd-{day_s}").as_bytes(),
                    &post_cap,
                )
                .unwrap_err();
            assert_eq!(err.code, code::UNIT_SUPERSEDED, "{err:?}");
            assert_eq!(err.exit, exit::REFUSAL);
            assert!(err.message.contains("USD@v1"), "{}", err.message);
            assert!(err.message.contains("2026-04-01"), "{}", err.message);
            assert_eq!(h.db.frontier().unwrap(), before_refusal);
        }

        // 7. Posting USD@v0 strictly BEFORE cutover (2026-03-20) is STILL admitted.
        let pre_cutover_day = DateDay::parse("2026-03-20").unwrap();
        h.post_two_leg(pre_cutover_day, usd_v0, 2_500, b"march-2", &post_cap)
            .unwrap();

        // 8. Posting USD@v1 on 2026-04-05 into UnitPolicy::Single(USD@v0) accounts is ADMITTED.
        let april_day = DateDay::parse("2026-04-05").unwrap();
        h.post_two_leg(april_day, usd_v1, 501_234, b"april-1", &post_cap)
            .unwrap();

        // 9. Historical USD@v0 entry payload and mantissa are bit-for-bit identical after evolution.
        let head = h.db.frontier().unwrap();
        let march_row_after = h.db.vertex(march_ref.vid).unwrap().unwrap();
        let march_entry_after =
            crate::entry_storage::decode_at(&h.db, &march_row_after, head).unwrap();
        assert_eq!(march_entry_after, march_entry_before);
        assert_eq!(march_entry_after.proposal.legs[0].amount.unit, usd_v0);
        assert_eq!(march_entry_after.proposal.legs[0].amount.mantissa, 10_000);

        // Chart replay tolerates SCHEMA_CHANGE_UNIT_REGISTER controls.
        crate::chart::read_at(&h.db, &h.book, head).unwrap();

        // 10. Question 1: posting USD@v1 strictly BEFORE its cutover (2026-03-20 < 2026-04-01)
        // is refused with FA-REF-214 naming USD@v0 and zero writes.
        let before_q1 = h.db.frontier().unwrap();
        let early_v1 = h
            .post_two_leg(
                DateDay::parse("2026-03-20").unwrap(),
                usd_v1,
                100_000,
                b"early-v1",
                &post_cap,
            )
            .unwrap_err();
        assert_eq!(early_v1.code, code::UNIT_SUPERSEDED, "{early_v1:?}");
        assert_eq!(early_v1.exit, exit::REFUSAL);
        assert!(early_v1.message.contains("USD@v0"), "{}", early_v1.message);
        assert!(
            early_v1.message.contains("2026-04-01"),
            "{}",
            early_v1.message
        );
        assert_eq!(h.db.frontier().unwrap(), before_q1);

        // 11. Question 2: backdating a cutover over already-committed USD@v1 entries
        // (we posted USD@v1 on 2026-04-05) is refused with zero writes.
        let before_q2 = h.db.frontier().unwrap();
        let backdated = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &VersionUnitRequest {
                    code: "USD".into(),
                    new_scale: 6,
                    effective_from: DateDay::parse("2026-04-02").unwrap(),
                    rounding_default: None,
                    law: ScaleConversionLaw::ExactPowerOfTen,
                },
                PRINCIPAL,
                b"ver-usd-v2-backdated",
                desc("backdated v2"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(backdated.code, code::UNIT_SUPERSEDED, "{backdated:?}");
        assert_eq!(backdated.exit, exit::REFUSAL);
        assert!(
            backdated.message.contains("2026-04-05"),
            "{}",
            backdated.message
        );
        assert_eq!(h.db.frontier().unwrap(), before_q2);

        // 12. Blocker 1: a balance-limited Single(USD@v0) account REFUSES USD@v1
        // so LimitCell bounds (in USD@v0 mantissas) can never mix scales or allow overdrafts.
        let limited_spec = crate::genesis::AccountSpec {
            code: "1050".into(),
            name: "Restricted Cash".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            parent_code: None,
            unit_policy: crate::genesis::UnitPolicy::Single(usd_v0),
            limit: Some(crate::limit::BalanceLimit {
                lower: Some(0),
                upper: None,
                scope: crate::limit::LimitScope::Lifetime,
            }),
        };
        let limited_vid = account_vid(h.book.book_id, "1050");
        h.runtime
            .block_on(crate::chart::open_account(
                &mut h.db,
                &cx,
                &h.book,
                &limited_spec,
                DateDay::parse("2026-01-01").unwrap(),
                None,
                PRINCIPAL,
                DateDay::parse("2026-01-01").unwrap(),
                b"open-1050",
                desc("open restricted cash"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        let before_lim = h.db.frontier().unwrap();
        let limited_legs = vec![
            LegPayload::simple(Side::Debit, limited_vid, Amount::new(usd_v1, 10_000)),
            LegPayload::simple(Side::Credit, h.revenue, Amount::new(usd_v1, 10_000)),
        ];
        let lim_proposal = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: april_day,
            document_date: Some(april_day),
            description: desc("v1 into limited v0 account"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&limited_legs).unwrap(),
            legs: limited_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"lim-v1".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x56; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let lim_err = h
            .runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: lim_proposal,
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(lim_err.code, code::UNIT_POLICY, "{lim_err:?}");
        assert_eq!(lim_err.exit, exit::REFUSAL);
        assert!(
            lim_err.message.contains("balance-limited"),
            "{}",
            lim_err.message
        );
        assert_eq!(h.db.frontier().unwrap(), before_lim);

        // 13. Blocker 2A: exact side-swap REVERSAL of a March USD@v0 entry dated AFTER
        // the 2026-04-01 cutover (2026-04-05) is ADMITTED.
        let rev_legs = vec![
            LegPayload::simple(Side::Credit, h.cash, Amount::new(usd_v0, 10_000)),
            LegPayload::simple(Side::Debit, h.revenue, Amount::new(usd_v0, 10_000)),
        ];
        let rev_proposal = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::REVERSAL,
            effective_date: april_day,
            document_date: Some(april_day),
            description: desc("reverse march sale in april"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&rev_legs).unwrap(),
            legs: rev_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"rev-march-in-april".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x57; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: vec![fa_model::Supersession {
                target: march_ref,
                kind: fa_model::SupersessionKind::Reverses,
                reason_code: 1,
            }],
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        h.runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: rev_proposal,
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap();

        // 14. Blocker 2B: resolving a March USD@v0 Pending hold ON 2026-04-05 (after cutover)
        // is ADMITTED.
        let hold_legs = vec![
            LegPayload::simple(Side::Debit, h.cash, Amount::new(usd_v0, 1_500)),
            LegPayload::simple(Side::Credit, h.revenue, Amount::new(usd_v0, 1_500)),
        ];
        let hold_proposal = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::PENDING,
            effective_date: pre_cutover_day,
            document_date: Some(pre_cutover_day),
            description: desc("march hold"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&hold_legs).unwrap(),
            legs: hold_legs.clone(),
            control: None,
            base_totals: None,
            idempotency_key: b"march-hold".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x58; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: Some(fa_model::Pending {
                timeout_ns: None,
                resolution_of: None,
                disposition: None,
            }),
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let crate::post::Posted::Committed {
            entry_ref: hold_ref,
            ..
        } = h
            .runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: hold_proposal,
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap()
        else {
            panic!("expected committed pending hold");
        };
        let res_proposal = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::RESOLUTION,
            effective_date: april_day,
            document_date: Some(april_day),
            description: desc("resolve march hold in april"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&hold_legs).unwrap(),
            legs: hold_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"resolve-march-hold".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x59; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: Some(fa_model::Pending {
                timeout_ns: None,
                resolution_of: Some(hold_ref),
                disposition: Some(fa_model::Disposition::Posts {
                    source_ordinals: vec![0, 1],
                }),
            }),
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        h.runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: res_proposal,
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap();

        // 15. Blocker 3: year-end close spans BOTH USD@v0 (net 40.00 = 25.00 + 15.00)
        // AND USD@v1 (50.1234) revenue balances and commits cleanly at year-end.
        let retained_vid = account_vid(h.book.book_id, "3100");
        let close_cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Close, Op::Post]);
        h.runtime
            .block_on(crate::chart::open_account(
                &mut h.db,
                &cx,
                &h.book,
                &crate::genesis::AccountSpec {
                    code: "3100".into(),
                    name: "Retained Earnings".into(),
                    account_type: AccountType::EQUITY.0,
                    normal_balance: 1,
                    is_leaf: true,
                    parent_code: None,
                    unit_policy: crate::genesis::UnitPolicy::Single(usd_v0),
                    limit: None,
                },
                DateDay::parse("2026-01-01").unwrap(),
                None,
                PRINCIPAL,
                DateDay::parse("2026-01-01").unwrap(),
                b"open-3100",
                desc("open retained earnings"),
                &close_cap,
            ))
            .unwrap()
            .unwrap();
        h.runtime
            .block_on(crate::chart::set_closing_routes(
                &mut h.db,
                &cx,
                &h.book,
                &close_cap,
                crate::chart::ClosingRoutesRequest {
                    principal: PRINCIPAL,
                    effective_from: DateDay::parse("2026-01-01").unwrap(),
                    routes: BTreeMap::from([(h.revenue, retained_vid)]),
                    idempotency_key: b"routes-2026".to_vec(),
                    description: desc("close revenue to retained earnings"),
                },
            ))
            .unwrap()
            .unwrap();
        let closing_code = h
            .book
            .calendar
            .periods_for_year(2026)
            .unwrap()
            .into_iter()
            .find(|p| p.kind == fa_time::PeriodKind::Closing)
            .expect("FY2026 Closing period")
            .code;
        h.runtime
            .block_on(crate::period::transition_period(
                &mut h.db,
                &cx,
                &h.book,
                &closing_code,
                fa_time::PeriodTransition::Open,
                PRINCIPAL,
                1,
                b"open-closing",
                desc("open closing period"),
                &close_cap,
                &[],
            ))
            .unwrap()
            .unwrap();
        let close_wp = crate::evidence::Document {
            book_id: h.book.book_id,
            kind: 21, // Workpaper (required by evidence_policy.toml for Closing)
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"FY2026 year-end close workpaper across USD@v0 and USD@v1".to_vec(),
        };
        let close_ev = close_wp.evidence_ref(1);
        h.runtime
            .block_on(crate::evidence::add_document(
                &mut h.db, &cx, &h.book, &close_wp,
            ))
            .unwrap()
            .unwrap();
        let prepared = crate::closing::prepare_year_end_close(
            &h.db,
            &cx,
            &h.book,
            &close_cap,
            &crate::closing::YearEndCloseRequest {
                fiscal_year: 2026,
                closing_period: closing_code.clone(),
            },
        )
        .unwrap()
        .unwrap();
        assert!(
            prepared.legs().iter().any(|l| l.amount.unit == usd_v0),
            "closing must include USD@v0 legs: {:?}",
            prepared.legs()
        );
        assert!(
            prepared.legs().iter().any(|l| l.amount.unit == usd_v1),
            "closing must include USD@v1 legs: {:?}",
            prepared.legs()
        );
        for res in prepared.residuals() {
            assert_eq!(
                res.base_unit, res.unit,
                "unvalued native close residual base_unit must match native unit: {res:?}"
            );
        }
        let close_day = prepared.closing_date();
        let close_template = EntryPayload {
            schema_minor: fa_model::entry::EXTENSIONS_MINOR,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::CLOSING,
            effective_date: close_day,
            document_date: Some(close_day),
            description: desc("FY2026 year-end close across USD@v0 and USD@v1"),
            effective_period: Some(fa_model::PeriodRef {
                calendar: h.book.calendar.id.clone(),
                code: closing_code,
            }),
            legs: Vec::new(),
            control: None,
            unit_totals: Vec::new(),
            base_totals: None,
            idempotency_key: b"ye-close-2026".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x5A; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![close_ev],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let close_proposal = prepared.proposal(close_template).unwrap();
        h.runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: close_proposal,
                    approvals: Vec::new(),
                    capability: close_cap,
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap();

        // 16. Planted tamper on evolved UNIT vertex (SCALE mirror mismatch) is refused as Corrupt.
        let usd_v1_vid = unit_vid(h.book.book_id, "USD@v1");
        let mut tamper = WriteBatch::new(relation::IN_BOOK);
        tamper.set_vertex_property(usd_v1_vid, property::SCALE, Some(CanonicalScalar::Int(6)));
        h.runtime
            .block_on(h.db.write(&cx.commit(), tamper))
            .unwrap();
        let err = read_unit_evolution(&h.db, h.book.book_id, &h.book.units).unwrap_err();
        assert!(matches!(err, KernelError::Corrupt(_)), "{err:?}");
    }
}
