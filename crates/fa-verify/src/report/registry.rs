//! Canonical registry inputs bound by a native statement certificate.
//!
//! The producer supplies the parsed canonical document, not executable code or
//! a mutable registry lookup. This independent decoder checks framing and order,
//! binds the selector's four- or five-document certificate closure, and accepts
//! only the accounting tags interpreted by this version. It does not attest
//! journaled RegistryEpoch activation or reinterpret unknown future semantics.

pub(super) mod external_feed;
pub(super) mod native_subledger;

use std::collections::{BTreeMap, BTreeSet};

use super::{ReportError, failed};
use crate::blake3::hash_parts;

const NAMES: [&str; 4] = ["account_types", "entry_classes", "units", "foundations"];
const EXPLANATION_NAMES: [&str; 5] = [
    "account_types",
    "entry_classes",
    "units",
    "foundations",
    "reason_codes",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason {
    pub code: u16,
    pub name: String,
    pub meaning: String,
}
const MAGIC: &[u8] = b"fa:registry-document:v1";
const MAX_DOCUMENT: usize = 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum Value {
    Text(String),
    Int(i128),
    Bool(bool),
    Array(Vec<Value>),
}
type Table = BTreeMap<String, Value>;
struct Document {
    root: Table,
    named_tables: usize,
    tables: BTreeMap<String, Table>,
    arrays: BTreeMap<String, Vec<Table>>,
}
fn invalid(message: impl Into<String>) -> ReportError {
    failed("registry_closure", message)
}
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ReportError> {
        let end = self
            .at
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| invalid("truncated canonical registry document"))?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }
    fn byte(&mut self) -> Result<u8, ReportError> {
        Ok(self.take(1)?[0])
    }
    fn count(&mut self, max: usize, minimum_bytes: usize) -> Result<usize, ReportError> {
        let n = u64::from_le_bytes(self.take(8)?.try_into().expect("eight bytes"));
        let n =
            usize::try_from(n).map_err(|_| invalid("registry length exceeds platform bound"))?;
        if n > max || n > (self.bytes.len() - self.at) / minimum_bytes.max(1) {
            return Err(invalid(
                "registry length exceeds its input or interpretation bound",
            ));
        }
        Ok(n)
    }
    fn text(&mut self) -> Result<String, ReportError> {
        let n = self.count(MAX_DOCUMENT, 1)?;
        std::str::from_utf8(self.take(n)?)
            .map(str::to_string)
            .map_err(|_| invalid("registry string is not UTF-8"))
    }
    fn value(&mut self, depth: u8) -> Result<Value, ReportError> {
        if depth > 8 {
            return Err(invalid("registry array nesting exceeds the bound"));
        }
        Ok(match self.byte()? {
            1 => Value::Text(self.text()?),
            2 => Value::Int(i128::from_le_bytes(
                self.take(16)?.try_into().expect("sixteen bytes"),
            )),
            3 => Value::Bool(match self.byte()? {
                0 => false,
                1 => true,
                _ => return Err(invalid("noncanonical registry boolean")),
            }),
            4 => {
                let n = self.count(65_536, 1)?;
                let mut values = Vec::with_capacity(n);
                for _ in 0..n {
                    values.push(self.value(depth + 1)?);
                }
                Value::Array(values)
            }
            _ => return Err(invalid("unsupported canonical registry value tag")),
        })
    }
    fn table(&mut self) -> Result<Table, ReportError> {
        let n = self.count(256, 9)?;
        let mut table = Table::new();
        let mut previous: Option<String> = None;
        for _ in 0..n {
            let name = self.text()?;
            ordered(&mut previous, &name)?;
            table.insert(name, self.value(0)?);
        }
        Ok(table)
    }
}
fn ordered(previous: &mut Option<String>, name: &str) -> Result<(), ReportError> {
    if name.is_empty() || previous.as_deref().is_some_and(|p| p >= name) {
        return Err(invalid(
            "canonical registry keys must be nonempty and strictly ordered",
        ));
    }
    *previous = Some(name.into());
    Ok(())
}
fn document(bytes: &[u8]) -> Result<Document, ReportError> {
    if bytes.len() > MAX_DOCUMENT {
        return Err(invalid("canonical registry document exceeds 1 MiB"));
    }
    let mut r = Cursor { bytes, at: 0 };
    if r.take(MAGIC.len())? != MAGIC {
        return Err(invalid("unknown canonical registry document major"));
    }
    let root = r.table()?;
    let n = r.count(256, 16)?;
    let named_tables = n;
    let mut previous = None;
    let mut tables = BTreeMap::new();
    for _ in 0..n {
        let name = r.text()?;
        ordered(&mut previous, &name)?;
        tables.insert(name, r.table()?);
    }
    let n = r.count(256, 16)?;
    let mut previous = None;
    let mut arrays = BTreeMap::new();
    for _ in 0..n {
        let name = r.text()?;
        ordered(&mut previous, &name)?;
        let rows = r.count(4096, 8)?;
        let mut values = Vec::with_capacity(rows);
        for _ in 0..rows {
            values.push(r.table()?);
        }
        arrays.insert(name, values);
    }
    if r.at != bytes.len() {
        return Err(invalid("trailing canonical registry bytes"));
    }
    if integer(&root, "schema_version")? != 1 {
        return Err(invalid("unsupported registry schema_version"));
    }
    Ok(Document {
        root,
        named_tables,
        tables,
        arrays,
    })
}
fn integer(row: &Table, key: &str) -> Result<i128, ReportError> {
    match row.get(key) {
        Some(Value::Int(n)) => Ok(*n),
        _ => Err(invalid(format!("registry field {key} must be an integer"))),
    }
}
fn string<'a>(row: &'a Table, key: &str) -> Result<&'a str, ReportError> {
    match row.get(key) {
        Some(Value::Text(s)) => Ok(s),
        _ => Err(invalid(format!("registry field {key} must be text"))),
    }
}
fn boolean(row: &Table, key: &str) -> Result<bool, ReportError> {
    match row.get(key) {
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err(invalid(format!("registry field {key} must be a boolean"))),
    }
}
fn rows<'a>(doc: &'a Document, table: &str) -> Result<&'a [Table], ReportError> {
    doc.arrays
        .get(table)
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(format!("registry omits {table} definitions")))
}
fn string_array<'a>(row: &'a Table, key: &str) -> Result<Vec<&'a str>, ReportError> {
    let Some(Value::Array(items)) = row.get(key) else {
        return Err(invalid(format!("registry field {key} must be an array")));
    };
    let mut out = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for item in items {
        let Value::Text(s) = item else {
            return Err(invalid(format!(
                "registry field {key} must contain only text"
            )));
        };
        if s.trim().is_empty() || !seen.insert(s.as_str()) {
            return Err(invalid(format!(
                "registry field {key} contains empty or duplicate item"
            )));
        }
        out.push(s.as_str());
    }
    Ok(out)
}
fn valid_control_applicability(value: &str) -> bool {
    matches!(
        value,
        "period_state_machine"
            | "known_at_prefix_state"
            | "payload_effective_interval"
            | "object_lifecycle_lineage"
            | "monotonic_tick_sequence"
            | "sweep_cursor_epoch"
            | "schedule_lineage_cancellation"
            | "capability_authority_chain"
            | "hold_scope_lineage"
            | "migration_run_visibility"
            | "pending_target_period_law"
            | "unsupported_refused"
    )
}
fn valid_control_extract_rule(value: &str) -> bool {
    matches!(
        value,
        "period_or_control_extract"
            | "all_time_or_explicit_control"
            | "posting_period_filter"
            | "unsupported_refused"
    )
}
fn valid_live_checker(value: &str) -> bool {
    value.split_once("::").is_some_and(|(file, sym)| {
        file.starts_with("crates/") && file.ends_with(".rs") && !sym.trim().is_empty()
    })
}
fn account_types(doc: &Document) -> Result<(), ReportError> {
    let expected = [
        (1, "Asset", "stock", 0),
        (2, "Liability", "stock", 1),
        (3, "Equity", "stock", 1),
        (4, "Revenue", "flow", 1),
        (5, "Expense", "flow", 0),
        (6, "Memo", "memo", 0),
        (7, "Statistical", "memo", 0),
        (8, "OffBalance", "memo", 0),
    ];
    let values = rows(doc, "account_type")?;
    if values.len() != expected.len()
        || doc.arrays.len() != 1
        || doc.root.len() != 1
        || doc.named_tables != 0
    {
        return Err(invalid("unsupported account-type registry vocabulary"));
    }
    for (row, (tag, name, kind, normal)) in values.iter().zip(expected) {
        if row.len() != 4
            || integer(row, "tag")? != tag
            || string(row, "name")? != name
            || string(row, "kind")? != kind
            || integer(row, "normal_balance")? != normal
        {
            return Err(invalid(
                "account-type semantics differ from this verifier's supported version",
            ));
        }
    }
    Ok(())
}
fn entry_classes(doc: &Document) -> Result<u16, ReportError> {
    let names = [
        "Original",
        "Pending",
        "Resolution",
        "Reversal",
        "Replacement",
        "Reclassification",
        "Adjusting",
        "Closing",
        "Allocation",
        "Revaluation",
        "Elimination",
        "Migration",
        "Revision",
        "Restatement",
        "PriorPeriodAdjustment",
        "PeriodControl",
        "SchemaControl",
        "PolicyControl",
        "TimeControl",
        "SweepControl",
        "ScheduleControl",
        "MigrationControl",
        "ImportControl",
        "HoldControl",
        "DraftControl",
        "ScenarioControl",
        "ProductionControl",
        "IssuanceControl",
        "EngagementControl",
        "CaseControl",
        "CloseControl",
    ];
    let values = rows(doc, "class")?;
    // Class 31 is an additive book-scoped control. Historical thirty-class
    // registries keep their original semantics and remain verifiable.
    // Extended scope-aware registries (fa-0hs4.18) add closed
    // `control_payload` and `reserved_control_payload` tables (4 arrays total)
    // alongside legacy 2-array registries.
    let scope_aware = match doc.arrays.len() {
        2 => false,
        4 if values.len() == 31
            && doc.arrays.contains_key("control_payload")
            && doc.arrays.contains_key("reserved_control_payload") =>
        {
            true
        }
        _ => return Err(invalid("unsupported entry-class registry vocabulary")),
    };
    if !matches!(values.len(), 30 | 31) || doc.root.len() != 1 || doc.named_tables != 0 {
        return Err(invalid("unsupported entry-class registry vocabulary"));
    }
    for (i, (row, name)) in values.iter().zip(names).enumerate() {
        // These fields describe the posting and visibility law, not just
        // presentation labels. An authenticated hash of different semantics
        // cannot authorize this verifier to apply its built-in interpretation.
        let supersession = match i + 1 {
            3 => "resolves",
            4 => "reverses",
            5 => "replaces",
            6 => "reclassifies",
            7 => "optional",
            13 => "revises",
            14 => "restates",
            _ => "none",
        };
        if row.len() != if i < 15 { 5 } else { 4 }
            || integer(row, "tag")? != (i + 1) as i128
            || string(row, "name")? != name
            || string(row, "kind")? != if i < 15 { "posting" } else { "control" }
            || string(row, "supersession")? != supersession
            || (i < 15 && boolean(row, "carries_open_items")? != !matches!(i + 1, 2 | 4))
        {
            return Err(invalid(
                "entry-class semantics differ from this verifier's supported version",
            ));
        }
    }
    // Validate `control_payload` and `reserved_control_payload` first when
    // present so `control_kind` rows can be cross-checked against them.
    let mut payload_index: BTreeMap<&str, (bool, &str, Vec<&str>)> = BTreeMap::new();
    if scope_aware {
        const CANONICAL_PAYLOADS: [(i128, &str, bool, &str, &str); 13] = [
            (0, "PeriodTransition", true, "period", "control_zero_legs"),
            (1, "SchemaChange", true, "book", "control_zero_legs"),
            (2, "PolicyActivation", true, "book", "control_zero_legs"),
            (3, "LifecycleTransition", true, "book", "control_zero_legs"),
            (4, "TimeTick", true, "book", "control_zero_legs"),
            (5, "SweepCursor", true, "book", "control_zero_legs"),
            (6, "ScheduleCancelled", true, "book", "control_zero_legs"),
            (7, "CapabilityEvent", true, "book", "control_zero_legs"),
            (8, "HoldEvent", true, "book", "control_zero_legs"),
            (9, "ErasureCut", false, "book", "control_zero_legs"),
            (10, "MigrationControl", true, "book", "control_zero_legs"),
            (
                11,
                "ReservationRelease",
                true,
                "disposition_dependent",
                "resolution_release_zero_legs",
            ),
            (13, "ImportRun", true, "book", "control_zero_legs"),
        ];
        let payload_rows = rows(doc, "control_payload")?;
        let reserved_rows = rows(doc, "reserved_control_payload")?;
        if payload_rows.len() != CANONICAL_PAYLOADS.len() || reserved_rows.len() != 1 {
            return Err(invalid(
                "control-payload registry differs from supported semantics",
            ));
        }
        let mut seen_tags = BTreeSet::new();
        for (row, (want_tag, want_name, want_supported, want_scope, want_arity)) in
            payload_rows.iter().zip(CANONICAL_PAYLOADS)
        {
            let tag = integer(row, "tag")?;
            let name = string(row, "name")?;
            let supported = boolean(row, "supported")?;
            let scope = string(row, "scope")?;
            let arity = string(row, "arity")?;
            let allowed_classes = string_array(row, "allowed_classes")?;
            let required_ops = string_array(row, "required_ops")?;
            let sod_rules = string_array(row, "sod_rules")?;
            let absence = match row.get("sod_absence_reason") {
                None => None,
                Some(Value::Text(s)) if !s.trim().is_empty() => Some(s.as_str()),
                Some(_) => {
                    return Err(invalid("control-payload sod_absence_reason must be text"));
                }
            };
            let applicability = string(row, "applicability")?;
            let extract_rule = string(row, "extract_rule")?;
            let live_checker = string(row, "live_checker")?;
            let expected_len = if absence.is_some() { 12 } else { 11 };
            let sod_ok = sod_rules.is_empty() == absence.is_some();
            let support_ok = if supported {
                applicability != "unsupported_refused" && extract_rule != "unsupported_refused"
            } else {
                applicability == "unsupported_refused"
                    && extract_rule == "unsupported_refused"
                    && sod_rules.is_empty()
            };
            let classes_ok = !allowed_classes.is_empty()
                && allowed_classes.iter().all(|c| match arity {
                    "control_zero_legs" => names[15..values.len()].contains(c),
                    "resolution_release_zero_legs" => *c == "Resolution",
                    _ => false,
                });
            if row.len() != expected_len
                || tag != want_tag
                || name != want_name
                || supported != want_supported
                || scope != want_scope
                || arity != want_arity
                || !seen_tags.insert(tag)
                || !classes_ok
                || required_ops.is_empty()
                || !sod_ok
                || !support_ok
                || !valid_control_applicability(applicability)
                || !valid_control_extract_rule(extract_rule)
                || !valid_live_checker(live_checker)
            {
                return Err(invalid(
                    "control-payload registry differs from supported semantics",
                ));
            }
            payload_index.insert(name, (supported, scope, allowed_classes));
        }
        let reserved = &reserved_rows[0];
        let reserved_tag = integer(reserved, "tag")?;
        if reserved.len() != 3
            || reserved_tag != 12
            || !seen_tags.insert(reserved_tag)
            || string(reserved, "name")?.is_empty()
            || string(reserved, "reason")?.is_empty()
        {
            return Err(invalid(
                "reserved control-payload registry differs from supported semantics",
            ));
        }
    }
    // These are the control origins that supply chart/period metadata and
    // migration visibility. Their numeric identities cannot be reinterpreted.
    let controls = rows(doc, "control_kind")?;
    let mut ids = BTreeSet::new();
    let mut control_names = BTreeSet::new();
    for row in controls {
        let id = integer(row, "id")?;
        let name = string(row, "name")?;
        let class = string(row, "class")?;
        let minted_by = string(row, "minted_by")?;
        let base_ok = (1..=u16::MAX as i128).contains(&id)
            && !name.is_empty()
            && ids.insert(id)
            && control_names.insert(name)
            && names[15..values.len()].contains(&class)
            && !minted_by.is_empty();
        if !base_ok {
            return Err(invalid("ambiguous or unsupported control-kind registry"));
        }
        if !scope_aware {
            if row.len() != 4 {
                return Err(invalid("ambiguous or unsupported control-kind registry"));
            }
            continue;
        }
        let scope = string(row, "scope")?;
        let payloads = string_array(row, "payloads")?;
        let required_ops = string_array(row, "required_ops")?;
        let sod_rules = string_array(row, "sod_rules")?;
        let absence = match row.get("sod_absence_reason") {
            None => None,
            Some(Value::Text(s)) if !s.trim().is_empty() => Some(s.as_str()),
            Some(_) => {
                return Err(invalid("ambiguous or unsupported control-kind registry"));
            }
        };
        let applicability = string(row, "applicability")?;
        let extract_rule = string(row, "extract_rule")?;
        let supported = boolean(row, "supported")?;
        let live_checker = string(row, "live_checker")?;
        let expected_len = if absence.is_some() { 13 } else { 12 };
        let scope_ok = (class == "PeriodControl" && scope == "period")
            || (class != "PeriodControl" && scope == "book");
        let sod_ok = sod_rules.is_empty() == absence.is_some();
        let support_ok = if supported {
            applicability != "unsupported_refused" && extract_rule != "unsupported_refused"
        } else {
            applicability == "unsupported_refused"
                && extract_rule == "unsupported_refused"
                && sod_rules.is_empty()
        };
        let payloads_ok = !payloads.is_empty()
            && payloads.iter().all(|p| {
                payload_index
                    .get(p)
                    .is_some_and(|(p_supported, p_scope, p_classes)| {
                        (!supported || *p_supported)
                            && *p_scope == scope
                            && p_classes.contains(&class)
                    })
            });
        if row.len() != expected_len
            || !scope_ok
            || !payloads_ok
            || required_ops.is_empty()
            || !sod_ok
            || !support_ok
            || !valid_control_applicability(applicability)
            || !valid_control_extract_rule(extract_rule)
            || !valid_live_checker(live_checker)
        {
            return Err(invalid("ambiguous or unsupported control-kind registry"));
        }
    }
    for (id, name, class) in [
        (1, "chart_install", "SchemaControl"),
        (9, "migration_run", "MigrationControl"),
        (13, "period_creation", "SchemaControl"),
        (21, "close_transition", "CloseControl"),
    ] {
        if id == 21 && values.len() == 30 {
            continue;
        }
        let found: Vec<_> = controls
            .iter()
            .filter(|row| matches!(row.get("id"), Some(Value::Int(actual)) if *actual == id))
            .collect();
        if found.len() != 1
            || string(found[0], "name")? != name
            || string(found[0], "class")? != class
        {
            return Err(invalid(
                "schema/migration control identities differ from supported semantics",
            ));
        }
    }
    Ok(values.len() as u16)
}

/// Called after the registry closure is authenticated. A legacy registry
/// cannot authorize a newly introduced entry class merely because the
/// verifier now understands it.
pub(super) fn entry_class_limit(inputs: &[(&str, &[u8])]) -> Result<u16, ReportError> {
    let bytes = inputs
        .iter()
        .find(|(name, _)| *name == "entry_classes")
        .map(|(_, bytes)| *bytes)
        .ok_or_else(|| invalid("report omits its entry-class registry"))?;
    entry_classes(&document(bytes)?)
}

fn units(doc: &Document) -> Result<Vec<u32>, ReportError> {
    let rows = rows(doc, "unit")?;
    if rows.is_empty()
        || rows.len() > 4096
        || doc.root.len() != 1
        || doc.named_tables != 0
        || doc.arrays.len() != 1
    {
        return Err(invalid("statement units must be nonempty and bounded"));
    }
    let mut ids = Vec::with_capacity(rows.len());
    let mut identities = BTreeSet::new();
    for row in rows {
        let id = u32::try_from(integer(row, "id")?).map_err(|_| invalid("invalid unit id"))?;
        let version =
            u32::try_from(integer(row, "version")?).map_err(|_| invalid("invalid unit version"))?;
        let scale = integer(row, "scale")?;
        let code = string(row, "code")?;
        if ids.last().is_some_and(|last| *last >= id)
            || code.is_empty()
            || code.len() > 64
            || !(0..=38).contains(&scale)
            || !identities.insert((code, version))
            || !matches!(
                string(row, "kind")?,
                "currency" | "commodity" | "share" | "time" | "count" | "custom"
            )
        {
            return Err(invalid(
                "unit registry has duplicate, unordered or unsupported definitions",
            ));
        }
        ids.push(id);
    }
    Ok(ids)
}

fn unit_kind_tag(name: &str) -> Option<u8> {
    match name {
        "currency" => Some(1),
        "commodity" => Some(2),
        "share" => Some(3),
        "time" => Some(4),
        "count" => Some(5),
        "custom" => Some(6),
        _ => None,
    }
}

/// Cross-check every journaled kind-32 unit addition and precision-version
/// cutover in the authenticated prefix against the bundled `units` registry
/// document so a producer cannot omit, alter, or decouple evolved unit facts
/// from the certificate's registry closure (`FA-INV-02.unit-version`).
pub(super) fn verify_evolved_units(
    units_bytes: &[u8],
    evolved: &BTreeMap<u32, super::metadata::EvolvedUnit>,
) -> Result<(), ReportError> {
    if evolved.is_empty() {
        return Ok(());
    }
    let doc = document(units_bytes)?;
    let mut by_id = BTreeMap::new();
    for row in rows(&doc, "unit")? {
        let id = u32::try_from(integer(row, "id")?).map_err(|_| invalid("invalid unit id"))?;
        by_id.insert(id, row);
    }
    let row_iso = |row: &Table| -> Result<Option<u16>, ReportError> {
        match row.get("iso4217") {
            None => Ok(None),
            Some(Value::Int(n)) => u16::try_from(*n)
                .map(Some)
                .map_err(|_| invalid("invalid unit iso4217")),
            Some(_) => Err(invalid("unit iso4217 must be an integer")),
        }
    };
    for (id, ev) in evolved {
        let row = by_id.get(id).ok_or_else(|| {
            invalid("bundled unit registry omits a journaled evolved unit definition")
        })?;
        if string(row, "code")? != ev.code
            || integer(row, "version")? != i128::from(ev.version)
            || integer(row, "scale")? != i128::from(ev.scale)
            || unit_kind_tag(string(row, "kind")?) != Some(ev.kind)
            || row_iso(row)? != ev.iso4217
            || integer(row, "rounding_default")? != i128::from(ev.rounding_default)
        {
            return Err(invalid(
                "bundled unit registry disagrees with a journaled evolved unit definition",
            ));
        }
        if let Some(cut) = &ev.supersedes {
            let prev = by_id.get(&cut.previous_unit_id).ok_or_else(|| {
                invalid("bundled unit registry omits the predecessor of a journaled unit version")
            })?;
            if string(prev, "code")? != ev.code
                || integer(prev, "version")? + 1 != i128::from(ev.version)
                || integer(prev, "scale")? != i128::from(cut.previous_scale)
                || unit_kind_tag(string(prev, "kind")?) != Some(ev.kind)
                || row_iso(prev)? != ev.iso4217
            {
                return Err(invalid(
                    "bundled unit registry predecessor disagrees with a journaled unit version cutover",
                ));
            }
        }
    }
    Ok(())
}

/// The units document of an earlier source of a statement comparison or trace,
/// with the closure it gives that source and the units it lists (fa-caud).
///
/// Units are append-only: registering or versioning a unit adds a row with a
/// higher id, and no row is ever changed or removed. So an earlier source's
/// closure can differ from the report's only by the rows registered after the
/// source's frontier. The earlier document must be the report's `units` with
/// one or more of its last rows left off, unchanged otherwise; with the
/// report's other documents it gives the closure returned here, which the
/// caller compares with the one the source certificate binds. Whether the rows
/// left off are exactly the ones journaled after that frontier is the caller's
/// check (`statement_diff::SourceUnits::units_at`), since the journal at the
/// source's frontier is replayed there.
pub(super) fn earlier_units(
    later: &[(&str, &[u8])],
    earlier: &[u8],
) -> Result<([u8; 32], Vec<u32>), ReportError> {
    let Some((_, later_units)) = later.iter().find(|(name, _)| *name == "units") else {
        return Err(invalid(
            "an earlier units document needs the report's units document",
        ));
    };
    let later_doc = document(later_units)?;
    let earlier_doc = document(earlier)?;
    units(&later_doc)?;
    let ids = units(&earlier_doc)?;
    let later_rows = rows(&later_doc, "unit")?;
    let earlier_rows = rows(&earlier_doc, "unit")?;
    if earlier_doc.root != later_doc.root
        || earlier_rows.len() >= later_rows.len()
        || earlier_rows != &later_rows[..earlier_rows.len()]
    {
        return Err(invalid(
            "an earlier source's units document is not the report's with only its last rows left off",
        ));
    }
    let mut transcript = Vec::new();
    for (name, bytes) in later {
        let bytes = if *name == "units" { earlier } else { bytes };
        transcript.extend_from_slice(name.as_bytes());
        transcript.push(0);
        transcript.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[bytes]));
    }
    Ok((
        hash_parts(b"fa:report-registry-closure:v2", &[&transcript]),
        ids,
    ))
}

fn reasons(doc: &Document) -> Result<BTreeMap<u16, Reason>, ReportError> {
    const SCOPES: [&str; 5] = [
        "manual_assertion",
        "supersession",
        "period_control",
        "period_reopen",
        "adjustment_pass",
    ];
    // Registered later: a certificate issued before it carries no such row.
    const LATER_SCOPE: &str = "untested_procedure";
    if doc.root.len() != 1 || doc.named_tables != 0 || doc.arrays.len() != 1 {
        return Err(invalid("unsupported reason-code registry shape"));
    }
    let mut codes = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut scopes = BTreeSet::new();
    let mut supersession = BTreeMap::new();
    for row in rows(doc, "reason")? {
        let code = u16::try_from(integer(row, "code")?)
            .ok()
            .filter(|n| *n != 0)
            .ok_or_else(|| invalid("reason code must be in 1..=65535"))?;
        let scope = string(row, "scope")?;
        let name = string(row, "name")?;
        let meaning = string(row, "meaning")?;
        if row.len() != 4
            || !(SCOPES.contains(&scope) || scope == LATER_SCOPE)
            || name.is_empty()
            || meaning.trim().is_empty()
            || !codes.insert((scope.to_string(), code))
            || !names.insert((scope.to_string(), name.to_string()))
        {
            return Err(invalid(
                "reason registry has an unknown scope, duplicate code/name, or empty definition",
            ));
        }
        scopes.insert(scope);
        if scope == "supersession" {
            supersession.insert(
                code,
                Reason {
                    code,
                    name: name.into(),
                    meaning: meaning.into(),
                },
            );
        }
    }
    if SCOPES.iter().any(|scope| !scopes.contains(scope)) {
        return Err(invalid("reason registry omits a required scope"));
    }
    Ok(supersession)
}

pub(super) fn verify(
    inputs: &[(&str, &[u8])],
    expected: &[u8; 32],
    explanation: bool,
) -> Result<(Vec<u32>, BTreeMap<u16, Reason>), ReportError> {
    let names = if explanation {
        EXPLANATION_NAMES.as_slice()
    } else {
        NAMES.as_slice()
    };
    if inputs
        .iter()
        .map(|(name, _)| *name)
        .ne(names.iter().copied())
    {
        return Err(invalid(
            "every registry document is required in the report selector's exact certificate closure order",
        ));
    }
    let mut transcript = Vec::new();
    let mut docs = Vec::with_capacity(inputs.len());
    for (name, bytes) in inputs {
        docs.push(document(bytes)?);
        transcript.extend_from_slice(name.as_bytes());
        transcript.push(0);
        transcript.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[bytes]));
    }
    if hash_parts(b"fa:report-registry-closure:v2", &[&transcript]) != *expected {
        return Err(invalid(
            "bundled registry inputs do not reproduce the certificate's closure",
        ));
    }
    account_types(&docs[0])?;
    entry_classes(&docs[1])?;
    Ok((
        units(&docs[2])?,
        if explanation {
            reasons(&docs[4])?
        } else {
            BTreeMap::new()
        },
    ))
}

/// The four registries a native report certificate binds, checked against its
/// closure, and the units they define: scale, and whether each is a currency.
/// A scenario that assumes foreign money values it with these (fa-9wvf). They
/// register no FX law profile; the scenario admits only SpotClose and
/// PeriodAverage, which need none.
pub(super) fn verify_native_units(
    inputs: &[(&str, &[u8])],
    expected: &[u8; 32],
) -> Result<FunctionalRegistry, ReportError> {
    verify(inputs, expected, false)?;
    let (_, units) = inputs
        .iter()
        .find(|(name, _)| *name == "units")
        .ok_or_else(|| invalid("the native registry closure has no units document"))?;
    functional_definitions(&document(units)?)
}

/// Procedure certificates close over the native source, their original procedure
/// registry, and the policy identifier used by the deterministic decision
/// card. Policy admission and journaled activation remain outside this proof.
pub(super) fn verify_procedure(
    inputs: &[(&str, &[u8])],
    native_digest: &[u8; 32],
    procedure_digest: &[u8; 32],
    profile: super::procedure::VerifiedProcedureParameters,
    version: u16,
) -> Result<super::procedure::Registry, ReportError> {
    const NAMES: [&str; 6] = [
        "account_types",
        "entry_classes",
        "units",
        "foundations",
        "procedures",
        "sod_policy",
    ];
    if inputs.iter().map(|(name, _)| *name).ne(NAMES) {
        return Err(invalid(
            "procedure bundles require the six registry documents in exact closure order",
        ));
    }
    verify(&inputs[..4], native_digest, false)?;
    let mut transcript = Vec::new();
    for index in [4, 3] {
        let (name, bytes) = inputs[index];
        transcript.extend_from_slice(name.as_bytes());
        transcript.push(0);
        transcript.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[bytes]));
    }
    if hash_parts(b"fa:procedure-registry:v2", &[&transcript]) != *procedure_digest {
        return Err(invalid(
            "procedure and foundation documents differ from the procedure certificate closure",
        ));
    }
    let procedures = document(inputs[4].1)?;
    if procedures.root.len() != 1 || procedures.named_tables != 0 {
        return Err(invalid("unsupported procedure registry shape"));
    }
    let selected: Vec<_> = rows(&procedures, "procedure")?
        .iter()
        .filter(|row| matches!(row.get("id"), Some(Value::Text(id)) if id == profile.id()))
        .collect();
    let [row] = selected.as_slice() else {
        return Err(invalid(
            "selected procedure must occur exactly once in its registry",
        ));
    };
    let benford = profile.is_benford();
    let aging = matches!(
        profile,
        super::procedure::VerifiedProcedureParameters::OpenItemsAging { .. }
    );
    let uncalibrated = benford
        || aging
        || profile.is_override_jet()
        || profile.is_correction_history()
        || profile.is_trace()
        || profile.is_number_analytics()
        || profile.is_account_screen()
        || profile.is_balance_screen()
        || profile.is_temporal_graph()
        || profile.is_investor()
        || profile.is_intercompany()
        || matches!(
            profile,
            super::procedure::VerifiedProcedureParameters::RoundAmountDensity { .. }
                | super::procedure::VerifiedProcedureParameters::UnusualAccounts { .. }
                | super::procedure::VerifiedProcedureParameters::UnrecordedLiabilities { .. }
        );
    if integer(row, "version")? != i128::from(version)
        || if profile.is_trace() || aging {
            string(row, "effective_through")? != "required"
        } else if profile.supports_cutoff(version) {
            string(row, "effective_through")? != "optional"
        } else {
            row.contains_key("effective_through")
        }
        || string(row, "claim")? != "statistical"
        || string(row, "evidence")? != profile.evidence()
        || string(row, "tie_break")?
            != if benford {
                "none"
            } else if aging
                || profile.is_balance_screen()
                || matches!(
                    profile,
                    super::procedure::VerifiedProcedureParameters::SuspenseAging { .. }
                )
            {
                "account_vid"
            } else {
                "entry_vid"
            }
        || string(row, "complexity")? != profile.complexity()
        || string(row, "calibration")?
            != if uncalibrated {
                "uncalibrated"
            } else {
                "corpus"
            }
        || if uncalibrated {
            row.contains_key("artifact")
        } else {
            string(row, "artifact")? != "FA-ART-CAL-01"
        }
    {
        return Err(invalid("unsupported procedure registry semantics"));
    }
    let parameters: Vec<_> = rows(&procedures, "parameter")?
        .iter()
        .filter(|row| matches!(row.get("procedure"), Some(Value::Text(id)) if id == profile.id()))
        .collect();
    let mut declared = parameters
        .iter()
        .map(|row| Ok((string(row, "name")?, integer(row, "default")?)))
        .collect::<Result<Vec<_>, ReportError>>()?;
    declared.sort_unstable();
    if declared.iter().copied().ne(profile
        .parameter_defaults()
        .iter()
        .map(|&(name, value)| (name, i128::from(value))))
    {
        return Err(invalid(
            "unsupported procedure parameter inventory or defaults",
        ));
    }
    let mut declared_inputs = procedures
        .arrays
        .get("input")
        .into_iter()
        .flatten()
        .filter(|row| matches!(row.get("procedure"), Some(Value::Text(id)) if id == profile.id()))
        .map(|row| Ok((string(row, "name")?, string(row, "kind")?)))
        .collect::<Result<Vec<_>, ReportError>>()?;
    declared_inputs.sort_unstable();
    if declared_inputs.as_slice() != profile.input_definitions() {
        return Err(invalid(
            "unsupported procedure input inventory or handle kinds",
        ));
    }
    // Every selected input has an independently implemented interpretation.
    if procedures.arrays.iter().any(|(name, rows)| {
        name != "procedure"
            && name != "parameter"
            && name != "input"
            && rows.iter().any(
                |row| matches!(row.get("procedure"), Some(Value::Text(id)) if id == profile.id()),
            )
    }) {
        return Err(invalid(
            "selected procedure declares unsupported additional inputs",
        ));
    }
    let units = document(inputs[2].1)?;
    let mut unit_scales = BTreeMap::new();
    let mut unit_currencies = BTreeMap::new();
    for row in rows(&units, "unit")? {
        let id = u32::try_from(integer(row, "id")?).map_err(|_| invalid("invalid unit id"))?;
        unit_scales.insert(
            id,
            u8::try_from(integer(row, "scale")?).map_err(|_| invalid("invalid unit scale"))?,
        );
        if benford
            || matches!(
                profile,
                super::procedure::VerifiedProcedureParameters::ThresholdSplitting { .. }
                    | super::procedure::VerifiedProcedureParameters::GraphStructuring { .. }
            )
        {
            if string(row, "kind")? == "currency" {
                let iso = u16::try_from(integer(row, "iso4217")?)
                    .ok()
                    .filter(|iso| (1..=999).contains(iso))
                    .ok_or_else(|| invalid("procedure currency has no valid ISO 4217 identity"))?;
                unit_currencies.insert(id, iso);
            } else if row.contains_key("iso4217") {
                return Err(invalid(
                    "a procedure noncurrency unit cannot carry a currency identity",
                ));
            }
        }
    }
    Ok(super::procedure::Registry {
        unit_scales,
        unit_currencies,
        account_types: BTreeMap::new(),
        account_codes: BTreeMap::new(),
        account_roles: BTreeMap::new(),
        leg_parties: BTreeMap::new(),
        entry_facts: BTreeMap::new(),
        trace: None,
        open_items: None,
        policy_oid: procedure_policy_oid(&document(inputs[5].1)?)?,
    })
}

/// Independently encode the SoD identifier's sorted, textual v1 transcript.
/// Only its identity is used here; this is not an approval-policy evaluator.
fn procedure_policy_oid(doc: &Document) -> Result<[u8; 32], ReportError> {
    fn atom<'a>(row: &'a Table, key: &str) -> Result<&'a str, ReportError> {
        let value = string(row, key)?;
        if value.is_empty() || value.contains(['\n', '\r', '|', '=', ',']) {
            return Err(invalid(
                "policy identity field is empty or contains a delimiter",
            ));
        }
        Ok(value)
    }
    fn optional<'a>(row: &'a Table, key: &str) -> Result<Option<&'a str>, ReportError> {
        row.contains_key(key).then(|| atom(row, key)).transpose()
    }
    fn list(row: &Table, key: &str, vocabulary: &[&str]) -> Result<String, ReportError> {
        let Some(Value::Array(values)) = row.get(key) else {
            return Err(invalid("policy identity field must be a string list"));
        };
        let mut ordered = BTreeSet::new();
        for value in values {
            let Value::Text(value) = value else {
                return Err(invalid("policy identity list contains a non-string"));
            };
            if !vocabulary.contains(&value.as_str()) || !ordered.insert(value.as_str()) {
                return Err(invalid(
                    "policy identity list contains duplicate or unknown values",
                ));
            }
        }
        if ordered.is_empty()
            || key == "exclusions"
                && (!ordered.contains("duplicate") || !ordered.contains("preparer"))
        {
            return Err(invalid(
                "policy identity omits required profiles or exclusions",
            ));
        }
        Ok(ordered.into_iter().collect::<Vec<_>>().join(","))
    }
    fn requirement(out: &mut String, scope: &str, row: &Table) -> Result<(), ReportError> {
        let approvers = u8::try_from(integer(row, "approvers")?)
            .map_err(|_| invalid("policy approver count exceeds u8"))?;
        let human = u8::try_from(integer(row, "agent_prepared_human_approvers")?)
            .map_err(|_| invalid("policy human approver count exceeds u8"))?;
        let op = atom(row, "approver_op")?;
        let profiles = list(row, "approver_profiles", &["Human", "Agent", "System"])?;
        let exclusions = list(
            row,
            "exclusions",
            &[
                "preparer",
                "duplicate",
                "case_preparer",
                "session_lineage",
                "model_family",
            ],
        )?;
        out.push_str(&format!("{scope}|approvers={approvers}|approver_op={op}|approver_profiles={profiles}|agent_prepared_human_approvers={human}|exclusions={exclusions}\n"));
        Ok(())
    }
    if doc.root.len() != 1 || doc.tables.len() != 1 || doc.arrays.len() != 1 {
        return Err(invalid("unsupported SoD policy identity document shape"));
    }
    let default = doc
        .tables
        .get("default")
        .ok_or_else(|| invalid("policy default is absent"))?;
    let mut canonical = String::from("fa:sod-policy:v1\n");
    requirement(&mut canonical, "default", default)?;
    let mut rules = BTreeMap::new();
    let mut names = BTreeSet::new();
    for row in rows(doc, "rule")? {
        let name = atom(row, "name")?;
        let class = atom(row, "class")?;
        let state = optional(row, "state")?;
        let state_order = state
            .map(|state| match state {
                "Future" => Ok(0u8),
                "Open" => Ok(1),
                "SoftClosed" => Ok(2),
                "Closed" => Ok(3),
                "Locked" => Ok(4),
                _ => Err(invalid("unsupported policy period state")),
            })
            .transpose()?;
        let disposition = optional(row, "disposition")?;
        let transition = optional(row, "transition")?;
        let preparer_op = optional(row, "preparer_op")?;
        let key = (class, state_order, disposition, transition);
        let scope = format!(
            "rule:{name}|class={class}|state={}|disposition={}|transition={}|preparer_op={}",
            state.unwrap_or("-"),
            disposition.unwrap_or("-"),
            transition.unwrap_or("-"),
            preparer_op.unwrap_or("-")
        );
        if !names.insert(name) || rules.insert(key, (scope, row)).is_some() {
            return Err(invalid("duplicate SoD policy name or key"));
        }
    }
    for (scope, row) in rules.values() {
        requirement(&mut canonical, scope, row)?;
    }
    Ok(hash_parts(
        b"fa:policy:v1",
        &[
            &(canonical.len() as u32).to_le_bytes(),
            canonical.as_bytes(),
        ],
    ))
}

/// Company layouts add the presentation-law registry to the complete native
/// closure. Its arithmetic is interpreted here, never supplied by the bundle.
pub(super) fn verify_custom(
    inputs: &[(&str, &[u8])],
    expected: &[u8; 32],
) -> Result<Vec<u32>, ReportError> {
    const CUSTOM_NAMES: [&str; 5] = [
        "account_types",
        "entry_classes",
        "units",
        "foundations",
        "rounding_laws",
    ];
    if inputs.iter().map(|(name, _)| *name).ne(CUSTOM_NAMES) {
        return Err(invalid(
            "custom statements require all five canonical registries in certificate order",
        ));
    }
    let mut transcript = Vec::new();
    let mut docs = Vec::with_capacity(inputs.len());
    for (name, bytes) in inputs {
        docs.push(document(bytes)?);
        transcript.extend_from_slice(name.as_bytes());
        transcript.push(0);
        transcript.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[bytes]));
    }
    if hash_parts(b"fa:report-registry-closure:v2", &[&transcript]) != *expected {
        return Err(invalid(
            "custom statement registries differ from the certificate's exact closure",
        ));
    }
    account_types(&docs[0])?;
    entry_classes(&docs[1])?;
    presentation_rounding(&docs[4])?;
    units(&docs[2])
}

/// Functional custom statements use the existing six-document closure, but
/// can select any of the nine presentation laws rather than only HalfEven.
pub(super) fn verify_custom_rounding(inputs: &[(&str, &[u8])]) -> Result<(), ReportError> {
    let (_, bytes) = inputs
        .iter()
        .find(|(name, _)| *name == "rounding_laws")
        .ok_or_else(|| invalid("missing custom statement rounding registry"))?;
    presentation_rounding(&document(bytes)?)
}

/// Authenticated unit kinds used by the native-cost lot schedule profile.
pub(super) struct LotUnits {
    pub currencies: BTreeSet<u32>,
    pub quantities: BTreeSet<u32>,
}

/// Called only after verify() has authenticated the exact four-document
/// registry closure. A kind label cannot override its registered balance law.
pub(super) fn lot_units(inputs: &[(&str, &[u8])]) -> Result<LotUnits, ReportError> {
    let bytes = inputs
        .iter()
        .find(|(name, _)| *name == "units")
        .map(|(_, bytes)| *bytes)
        .ok_or_else(|| invalid("lot report omits its unit registry"))?;
    let doc = document(bytes)?;
    units(&doc)?;
    let mut currencies = BTreeSet::new();
    let mut quantities = BTreeSet::new();
    for row in rows(&doc, "unit")? {
        let id = u32::try_from(integer(row, "id")?).map_err(|_| invalid("invalid lot unit id"))?;
        let kind = string(row, "kind")?;
        let balance = match row.get("balance_policy") {
            None => "balanced",
            Some(Value::Text(value)) => value.as_str(),
            _ => return Err(invalid("unit balance policy must be text")),
        };
        let expected = if matches!(kind, "time" | "count" | "custom") {
            "single_sided"
        } else {
            "balanced"
        };
        if balance != expected {
            return Err(invalid("unit kind and balance policy disagree"));
        }
        match kind {
            "currency" => {
                currencies.insert(id);
            }
            "commodity" | "share" => {
                quantities.insert(id);
            }
            _ => {}
        }
    }
    Ok(LotUnits {
        currencies,
        quantities,
    })
}

/// Decimal scales and currency kinds are valuation inputs, not display labels.
#[derive(Clone, Copy, Debug)]
pub(super) struct FunctionalUnit {
    pub scale: u8,
    pub currency: bool,
    /// Hours, counts and custom units may stand on one side of an entry when
    /// they are posted to a Statistical account.
    pub single_sided: bool,
}
pub(super) struct FunctionalRegistry {
    pub units: BTreeMap<u32, FunctionalUnit>,
    /// Complete immutable unit definitions used by carrying-close sources.
    pub unit_table_digest: [u8; 32],
    pub spot_carrying: bool,
    pub item_revaluation: bool,
    pub allocated_carrying: bool,
    pub carrying_transfer: bool,
    /// The exact retained extension-42 profile, independently interpreted.
    /// Its absence preserves legacy carrying-settlement closures.
    pub settlement_terms: bool,
    /// The exact retained `[item_revaluation_reversal]` profile (fa-pen1).
    /// Its absence keeps law 9 Revaluation-only, as older closures retain it.
    pub item_revaluation_reversal: bool,
}

/// Add an independently encoded additive row to the retained legacy fixture.
/// Its old rows remain byte-for-byte unchanged, including their negative controls.
#[cfg(test)]
pub(super) fn spot_law_fixture(bytes: &[u8]) -> Vec<u8> {
    additional_fx_law_fixture(bytes, 11)
}

/// Independently encode the additive item law without changing legacy rows.
#[cfg(test)]
pub(super) fn item_law_fixture(bytes: &[u8]) -> Vec<u8> {
    additional_fx_law_fixture(bytes, 9)
}

#[cfg(test)]
pub(super) fn allocated_law_fixture(bytes: &[u8]) -> Vec<u8> {
    additional_fx_law_fixture(bytes, 10)
}

/// Independently encode the optional v2 profile without rewriting law rows.
#[cfg(test)]
pub(super) fn settlement_terms_fixture(bytes: &[u8]) -> Vec<u8> {
    let mut r = Cursor {
        bytes,
        at: MAGIC.len(),
    };
    r.table().unwrap();
    let tables_at = r.at;
    assert_eq!(r.count(256, 16).unwrap(), 0);
    fn text(out: &mut Vec<u8>, value: &str) {
        out.extend_from_slice(&(value.len() as u64).to_le_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    fn integers(out: &mut Vec<u8>, values: &[i128]) {
        out.push(4);
        out.extend_from_slice(&(values.len() as u64).to_le_bytes());
        for value in values {
            out.push(2);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
    let mut result = bytes[..tables_at].to_vec();
    result.extend_from_slice(&1_u64.to_le_bytes());
    text(&mut result, "settlement_terms");
    result.extend_from_slice(&8_u64.to_le_bytes());
    text(&mut result, "carrying_laws");
    integers(&mut result, &[4, 10]);
    text(&mut result, "difference_kinds");
    integers(&mut result, &[1, 3, 4]);
    text(&mut result, "entry_extension");
    result.push(2);
    result.extend_from_slice(&42_i128.to_le_bytes());
    text(&mut result, "layout");
    result.push(1);
    text(&mut result, "cash_fx_differences_paired");
    text(&mut result, "minimum_entry_minor");
    result.push(2);
    result.extend_from_slice(&10_i128.to_le_bytes());
    for (key, value) in [
        (
            "payment_equation",
            "quote=cash+discount+writeoff-bank_charge",
        ),
        (
            "receipt_equation",
            "quote=cash+discount+writeoff+bank_charge",
        ),
    ] {
        text(&mut result, key);
        result.push(1);
        text(&mut result, value);
    }
    text(&mut result, "version");
    result.push(2);
    result.extend_from_slice(&2_i128.to_le_bytes());
    result.extend_from_slice(&bytes[r.at..]);
    result
}

#[cfg(test)]
fn additional_fx_law_fixture(bytes: &[u8], id: i128) -> Vec<u8> {
    let (code, name, purpose, date, classes, meaning) = match id {
        9 => (
            "period_end_item_revaluation",
            "PeriodEndItemRevaluation",
            "PeriodClose",
            "period_end_date",
            ["Revaluation"].as_slice(),
            "Complete open-item closing valuation under LargestRemainder v1",
        ),
        10 => (
            "settlement_allocated_carrying",
            "SettlementAllocatedCarrying",
            "Settlement",
            "settlement_and_settled_item_dates",
            ["Original", "Adjusting", "Reversal"].as_slice(),
            "Source-bound historical and total carrying relief with explicit signed valuation release",
        ),
        11 => (
            "settlement_spot_carrying",
            "SettlementSpotCarrying",
            "Settlement",
            "entry_effective_date",
            ["Original", "Adjusting", "Reversal"].as_slice(),
            "Same-unit settlement: current quote equals remaining carrying relief, with no residual absorption",
        ),
        _ => panic!("no independently specified test law"),
    };
    let mut r = Cursor {
        bytes,
        at: MAGIC.len(),
    };
    r.table().unwrap();
    let tables = r.count(256, 16).unwrap();
    for _ in 0..tables {
        r.text().unwrap();
        r.table().unwrap();
    }
    let arrays = r.count(256, 16).unwrap();
    for _ in 0..arrays {
        let table_name = r.text().unwrap();
        let count_at = r.at;
        let count = r.count(4096, 8).unwrap();
        for _ in 0..count {
            r.table().unwrap();
        }
        if table_name != "law" {
            continue;
        }
        fn text(out: &mut Vec<u8>, value: &str) {
            out.extend_from_slice(&(value.len() as u64).to_le_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        let mut row = 12_u64.to_le_bytes().to_vec();
        text(&mut row, "admitted_classes");
        row.push(4);
        row.extend_from_slice(&(classes.len() as u64).to_le_bytes());
        for value in classes {
            row.push(1);
            text(&mut row, value);
        }
        for (key, value) in [("code", code), ("date_selector", date)] {
            text(&mut row, key);
            row.push(1);
            text(&mut row, value);
        }
        text(&mut row, "id");
        row.push(2);
        row.extend_from_slice(&id.to_le_bytes());
        for (key, value) in [
            ("meaning", meaning),
            ("name", name),
            ("rate_purpose", purpose),
            ("residual_mode", "none"),
            ("rounding_law", "HalfEven"),
            ("standard_ref", "plan 5.2 and 5.7"),
            ("status", "live"),
        ] {
            text(&mut row, key);
            row.push(1);
            text(&mut row, value);
        }
        text(&mut row, "version");
        row.push(2);
        row.extend_from_slice(&1_i128.to_le_bytes());
        let mut result = bytes[..count_at].to_vec();
        result.extend_from_slice(&((count + 1) as u64).to_le_bytes());
        result.extend_from_slice(&bytes[count_at + 8..r.at]);
        result.extend_from_slice(&row);
        result.extend_from_slice(&bytes[r.at..]);
        return result;
    }
    panic!("legacy FX fixture has no law table");
}
fn text_array(row: &Table, key: &str) -> Result<Vec<String>, ReportError> {
    let Some(Value::Array(values)) = row.get(key) else {
        return Err(invalid(format!("registry field {key} must be an array")));
    };
    values
        .iter()
        .map(|value| match value {
            Value::Text(value) => Ok(value.clone()),
            _ => Err(invalid(format!("registry field {key} must contain text"))),
        })
        .collect()
}
fn settlement_terms_profile(doc: &Document) -> Result<bool, ReportError> {
    let Some(profile) = doc.tables.get("settlement_terms") else {
        return Ok(false);
    };
    let integers = |key: &str, expected: &[i128]| {
        matches!(profile.get(key), Some(Value::Array(values))
            if values.len() == expected.len()
                && values.iter().zip(expected).all(|(value, expected)|
                    matches!(value, Value::Int(actual) if actual == expected)))
    };
    if profile.len() != 8
        || integer(profile, "version")? != 2
        || integer(profile, "entry_extension")? != 42
        || integer(profile, "minimum_entry_minor")? != 10
        || !integers("carrying_laws", &[4, 10])
        || !integers("difference_kinds", &[1, 3, 4])
        || string(profile, "layout")? != "cash_fx_differences_paired"
        || string(profile, "receipt_equation")? != "quote=cash+discount+writeoff+bank_charge"
        || string(profile, "payment_equation")? != "quote=cash+discount+writeoff-bank_charge"
    {
        return Err(invalid("unsupported explicit FX settlement terms profile"));
    }
    Ok(true)
}

/// The exact Reversal of a PeriodEndItemRevaluation while it is still the
/// latest effect on every item it valued, restoring each item's preceding
/// valuation (fa-pen1). Any other content is unsupported, not reinterpreted.
fn item_revaluation_reversal_profile(doc: &Document) -> Result<bool, ReportError> {
    let Some(profile) = doc.tables.get("item_revaluation_reversal") else {
        return Ok(false);
    };
    if profile.len() != 5
        || integer(profile, "version")? != 1
        || integer(profile, "law")? != 9
        || string(profile, "class")? != "Reversal"
        || string(profile, "scope")? != "latest_item_effect"
        || string(profile, "restores")? != "prior_valuation"
    {
        return Err(invalid("unsupported item revaluation reversal profile"));
    }
    Ok(true)
}

fn functional_laws(doc: &Document) -> Result<(), ReportError> {
    let terms = settlement_terms_profile(doc)?;
    let item_undo = item_revaluation_reversal_profile(doc)?;
    if doc.root.len() != 4
        || doc.named_tables != usize::from(terms) + usize::from(item_undo)
        || doc.arrays.len() != 2
        || string(&doc.root, "ad_hoc_rate_admission")? != "forbidden"
        || string(&doc.root, "residual_bound_law")?
            != "strictly_less_than_one_base_minor_unit_times_foreign_leg_count"
        || string(&doc.root, "realized_fx_mode")? != "paired_conversion_account"
    {
        return Err(invalid("unsupported FX registry policy"));
    }
    let laws = rows(doc, "law")?;
    let mut identities = BTreeSet::new();
    let mut names = BTreeSet::new();
    for row in laws {
        let id = integer(row, "id")?;
        let version = integer(row, "version")?;
        if row.len() != 12
            || !(1..=u16::MAX as i128).contains(&id)
            || !(1..=u16::MAX as i128).contains(&version)
            || !identities.insert((id, version))
            || !names.insert(string(row, "name")?)
            || !matches!(string(row, "status")?, "live" | "reserved")
            || string(row, "code")?.is_empty()
            || string(row, "meaning")?.is_empty()
            || string(row, "standard_ref")?.is_empty()
        {
            return Err(invalid("ambiguous or unsupported FX law identity"));
        }
        text_array(row, "admitted_classes")?;
    }
    for (id, code, name, purpose, date, classes) in [
        (
            1,
            "spot_close",
            "SpotClose",
            "SpotClose",
            "entry_effective_date",
            [
                "Original",
                "Adjusting",
                "Reversal",
                "Pending",
                "Resolution",
                "Migration",
            ]
            .as_slice(),
        ),
        (
            2,
            "period_end_revaluation",
            "PeriodEndRevaluation",
            "PeriodClose",
            "period_end_date",
            ["Revaluation", "Reversal"].as_slice(),
        ),
        (
            3,
            "period_average",
            "PeriodAverage",
            "PeriodAverage",
            "period_end_date",
            ["Original", "Adjusting", "Reversal"].as_slice(),
        ),
        (
            4,
            "settlement_carrying_basis",
            "SettlementCarryingBasis",
            "Settlement",
            "settlement_and_settled_item_dates",
            ["Original", "Adjusting", "Reversal", "Resolution"].as_slice(),
        ),
        (
            8,
            "year_end_close_carrying",
            "YearEndCloseCarrying",
            "None",
            "fiscal_year_source_prefix",
            ["Closing", "Reversal"].as_slice(),
        ),
        (
            9,
            "period_end_item_revaluation",
            "PeriodEndItemRevaluation",
            "PeriodClose",
            "period_end_date",
            ["Revaluation"].as_slice(),
        ),
        (
            10,
            "settlement_allocated_carrying",
            "SettlementAllocatedCarrying",
            "Settlement",
            "settlement_and_settled_item_dates",
            ["Original", "Adjusting", "Reversal"].as_slice(),
        ),
        (
            11,
            "settlement_spot_carrying",
            "SettlementSpotCarrying",
            "Settlement",
            "entry_effective_date",
            ["Original", "Adjusting", "Reversal"].as_slice(),
        ),
        (
            12,
            "carrying_transfer",
            "CarryingTransfer",
            "None",
            "source_leg_prefix",
            ["Reclassification", "Reversal"].as_slice(),
        ),
    ] {
        // Older retained closures remain readable, but cannot authorize a
        // claim under an additive law absent from that exact closure.
        if matches!(id, 9..=12)
            && !laws
                .iter()
                .any(|row| matches!(row.get("id"), Some(Value::Int(value)) if *value == id))
        {
            continue;
        }
        let row = laws
            .iter()
            .find(|row| {
                matches!(row.get("id"), Some(Value::Int(value)) if *value == id)
                    && matches!(row.get("version"), Some(Value::Int(1)))
            })
            .ok_or_else(|| invalid("missing supported FX law version"))?;
        if string(row, "code")? != code
            || string(row, "name")? != name
            || string(row, "rate_purpose")? != purpose
            || string(row, "date_selector")? != date
            || string(row, "rounding_law")? != if id == 8 { "None" } else { "HalfEven" }
            || string(row, "residual_mode")?
                != if matches!(id, 2 | 8..=12) {
                    "none"
                } else {
                    "designated_leg"
                }
            || string(row, "status")? != "live"
            || !admits_supported_classes(&text_array(row, "admitted_classes")?, id, classes)
        {
            return Err(invalid(
                "FX law semantics differ from this verifier's supported version",
            ));
        }
    }
    Ok(())
}

/// A law's admitted classes are exact. The two laws that value an entry from
/// one rate also admit a Replacement since fa-r8zg.32, and a Revision and a
/// Restatement since fa-683g; a closure retained before either keeps its
/// shorter list and stays verifiable.
fn admits_supported_classes(admitted: &[String], id: i128, classes: &[&str]) -> bool {
    static ADDED: [&str; 3] = ["Replacement", "Revision", "Restatement"];
    let published: &[usize] = if matches!(id, 1 | 3) {
        &[0, 1, 3]
    } else {
        &[0]
    };
    published.iter().any(|&added| {
        let listed = classes.iter().chain(&ADDED[..added]);
        admitted.iter().map(String::as_str).eq(listed.copied())
    })
}

fn functional_rounding(doc: &Document) -> Result<(), ReportError> {
    let names = [
        "HalfUp",
        "HalfDown",
        "HalfEven",
        "HalfAwayFromZero",
        "HalfTowardZero",
        "Ceiling",
        "Floor",
        "TowardZero",
        "AwayFromZero",
    ];
    let laws = rows(doc, "law")?;
    if doc.root.len() != 1
        || doc.named_tables != 0
        || doc.arrays.len() != 1
        || laws.len() != names.len()
    {
        return Err(invalid("unsupported rounding registry vocabulary"));
    }
    for (index, (row, name)) in laws.iter().zip(names).enumerate() {
        if row.len() != 3
            || integer(row, "id")? != (index + 1) as i128
            || string(row, "name")? != name
            || string(row, "definition")?.is_empty()
        {
            return Err(invalid("rounding law identifiers have changed semantics"));
        }
    }
    if string(&laws[2], "definition")?
        != "Banker's rounding: ties to the even neighbour (sign-symmetric)."
    {
        return Err(invalid("unsupported HalfEven definition"));
    }
    Ok(())
}

fn presentation_rounding(doc: &Document) -> Result<(), ReportError> {
    functional_rounding(doc)?;
    let definitions = [
        "Round half toward positive infinity.",
        "Round half toward negative infinity.",
        "Banker's rounding: ties to the even neighbour (sign-symmetric).",
        "Ties away from zero (commercial rounding).",
        "Ties toward zero.",
        "Toward positive infinity.",
        "Toward negative infinity.",
        "Truncate toward zero.",
        "Away from zero.",
    ];
    for (row, expected) in rows(doc, "law")?.iter().zip(definitions) {
        if string(row, "definition")? != expected {
            return Err(invalid(
                "custom presentation rounding law differs from the independently implemented semantics",
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_functional(
    inputs: &[(&str, &[u8])],
    expected: &[u8; 32],
) -> Result<FunctionalRegistry, ReportError> {
    const NAMES: [&str; 6] = [
        "account_types",
        "entry_classes",
        "units",
        "foundations",
        "fx_laws",
        "rounding_laws",
    ];
    if inputs.iter().map(|(name, _)| *name).ne(NAMES) {
        return Err(invalid(
            "functional reports require all six canonical registries in certificate order",
        ));
    }
    let mut transcript = Vec::new();
    let mut docs = Vec::with_capacity(inputs.len());
    for (name, bytes) in inputs {
        docs.push(document(bytes)?);
        transcript.extend_from_slice(name.as_bytes());
        transcript.push(0);
        transcript.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[bytes]));
    }
    if hash_parts(b"fa:report-registry-closure:v2", &[&transcript]) != *expected {
        return Err(invalid(
            "functional registry inputs differ from the certificate's exact closure",
        ));
    }
    account_types(&docs[0])?;
    entry_classes(&docs[1])?;
    units(&docs[2])?;
    functional_laws(&docs[4])?;
    functional_rounding(&docs[5])?;
    let mut definitions = functional_definitions(&docs[2])?;
    definitions.spot_carrying = rows(&docs[4], "law")?
        .iter()
        .any(|row| matches!(row.get("id"), Some(Value::Int(11))));
    definitions.item_revaluation = rows(&docs[4], "law")?
        .iter()
        .any(|row| matches!(row.get("id"), Some(Value::Int(9))));
    definitions.allocated_carrying = rows(&docs[4], "law")?
        .iter()
        .any(|row| matches!(row.get("id"), Some(Value::Int(10))));
    definitions.carrying_transfer = rows(&docs[4], "law")?
        .iter()
        .any(|row| matches!(row.get("id"), Some(Value::Int(12))));
    definitions.settlement_terms = settlement_terms_profile(&docs[4])?;
    definitions.item_revaluation_reversal = item_revaluation_reversal_profile(&docs[4])?;
    if definitions.item_revaluation_reversal && !definitions.item_revaluation {
        return Err(invalid(
            "the item revaluation reversal profile requires PeriodEndItemRevaluation",
        ));
    }
    Ok(definitions)
}

fn functional_definitions(doc: &Document) -> Result<FunctionalRegistry, ReportError> {
    let mut definitions = BTreeMap::new();
    for row in rows(doc, "unit")? {
        let id = u32::try_from(integer(row, "id")?).map_err(|_| invalid("invalid unit id"))?;
        let scale =
            u8::try_from(integer(row, "scale")?).map_err(|_| invalid("invalid decimal scale"))?;
        let kind = string(row, "kind")?;
        let single_sided = matches!(kind, "time" | "count" | "custom");
        // Older closures leave the policy to the kind; a stated one must agree.
        match row.get("balance_policy") {
            None => {}
            Some(Value::Text(policy))
                if policy.as_str()
                    == if single_sided {
                        "single_sided"
                    } else {
                        "balanced"
                    } => {}
            Some(_) => return Err(invalid("unit kind and balance policy disagree")),
        }
        definitions.insert(
            id,
            FunctionalUnit {
                scale,
                currency: kind == "currency",
                single_sided,
            },
        );
    }
    Ok(FunctionalRegistry {
        units: definitions,
        unit_table_digest: functional_unit_table_digest(doc)?,
        spot_carrying: false,
        item_revaluation: false,
        allocated_carrying: false,
        carrying_transfer: false,
        settlement_terms: false,
        item_revaluation_reversal: false,
    })
}

// Independently reproduce the FAU v1 immutable definitions and the complete
// ordered table commitment. A retained carrying close cannot substitute a
// registry that merely shares the currency identifiers and decimal scales.
fn functional_unit_table_digest(doc: &Document) -> Result<[u8; 32], ReportError> {
    use crate::codec::Writer;

    let rows = rows(doc, "unit")?;
    let mut table = Writer::default();
    table.count(rows.len());
    for (index, row) in rows.iter().enumerate() {
        let id = u32::try_from(integer(row, "id")?)
            .map_err(|_| invalid("invalid unit-table identity"))?;
        let version = u16::try_from(integer(row, "version")?)
            .map_err(|_| invalid("unit version exceeds immutable definition bounds"))?;
        let scale = u8::try_from(integer(row, "scale")?)
            .map_err(|_| invalid("invalid unit-table scale"))?;
        let rounding = u16::try_from(integer(row, "rounding_default")?)
            .map_err(|_| invalid("invalid unit default rounding law"))?;
        if usize::try_from(id).ok() != Some(index) || !(1..=9).contains(&rounding) {
            return Err(invalid(
                "unit-table identities must be dense and default rounding registered",
            ));
        }
        let kind = match string(row, "kind")? {
            "currency" => 1,
            "commodity" => 2,
            "share" => 3,
            "time" => 4,
            "count" => 5,
            "custom" => 6,
            _ => return Err(invalid("unsupported immutable unit kind")),
        };
        let mut definition = Writer::default();
        definition
            .fixed(b"FAU\0")
            .u16(1)
            .u16(0)
            .u32(id)
            .bytes(string(row, "code")?.as_bytes())
            .u16(version)
            .u8(scale)
            .u8(kind);
        if kind == 1 {
            let iso = u16::try_from(integer(row, "iso4217")?)
                .map_err(|_| invalid("currency ISO code exceeds immutable definition bounds"))?;
            definition.u8(1).u16(iso);
        } else {
            if row.contains_key("iso4217") {
                return Err(invalid(
                    "a noncurrency unit cannot carry an ISO currency code",
                ));
            }
            definition.u8(0);
        }
        definition.u16(rounding);
        table.bytes(&definition.buf);
    }
    let mut framed = Writer::default();
    framed.bytes(&table.buf);
    Ok(hash_parts(b"fa:unit-table:v1", &[&framed.buf]))
}

/// Consolidation binds its own registry closure. Its account-role semantics
/// cannot be borrowed from an ordinary statement or functional report closure.
pub(super) struct ConsolidationRegistry {
    pub units: Vec<u32>,
    pub role_types: BTreeMap<String, Vec<u8>>,
    pub functional: Option<FunctionalRegistry>,
}

fn consolidation_roles(doc: &Document) -> Result<BTreeMap<String, Vec<u8>>, ReportError> {
    if doc.root.len() != 1 || doc.named_tables != 0 || doc.arrays.len() != 1 {
        return Err(invalid("unsupported account-role registry vocabulary"));
    }
    let type_names = [
        "Asset",
        "Liability",
        "Equity",
        "Revenue",
        "Expense",
        "Memo",
        "Statistical",
        "OffBalance",
    ];
    let mut roles = BTreeMap::new();
    for row in rows(doc, "role")? {
        let name = string(row, "name")?;
        if name.is_empty()
            || row.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "name" | "account_types" | "meaning" | "consumers" | "verbs"
                )
            })
            || string(row, "meaning")?.is_empty()
        {
            return Err(invalid("invalid account-role definition"));
        }
        text_array(row, "consumers")?;
        if row.contains_key("verbs") {
            text_array(row, "verbs")?;
        }
        let mut types = Vec::new();
        for name in text_array(row, "account_types")? {
            let tag = type_names
                .iter()
                .position(|expected| *expected == name)
                .ok_or_else(|| invalid("account role names an unsupported account type"))?;
            types.push((tag + 1) as u8);
        }
        types.sort_unstable();
        if types.is_empty()
            || !types.windows(2).all(|pair| pair[0] < pair[1])
            || roles.insert(name.to_string(), types).is_some()
        {
            return Err(invalid(
                "account roles and their permitted types must be unique",
            ));
        }
    }
    for (name, types) in [
        ("intercompany", vec![1, 2]),
        ("intercompany_activity", vec![4, 5]),
        ("investment_in_subsidiary", vec![1]),
        ("contributed_capital", vec![3]),
        ("noncontrolling_interest", vec![3]),
        ("noncontrolling_interest_income", vec![5]),
    ] {
        if roles.get(name) != Some(&types) {
            return Err(invalid(format!(
                "unsupported consolidation role semantics: {name}"
            )));
        }
    }
    if roles
        .get("dividends")
        .is_some_and(|types| types.as_slice() != [3])
    {
        return Err(invalid(
            "unsupported consolidation role semantics: dividends",
        ));
    }
    if let Some(types) = roles.get("intercompany_difference")
        && (types.as_slice() != [4, 5] || !roles.contains_key("dividends"))
    {
        return Err(invalid(
            "unsupported consolidation role semantics: intercompany_difference",
        ));
    }
    Ok(roles)
}

#[test]
fn consolidation_roles_preserve_legacy_documents_and_require_equity_for_dividends() {
    let row = |name: &str, types: &[&str]| {
        BTreeMap::from([
            ("name".into(), Value::Text(name.into())),
            (
                "meaning".into(),
                Value::Text("Retained role meaning".into()),
            ),
            ("consumers".into(), Value::Array(Vec::new())),
            (
                "account_types".into(),
                Value::Array(
                    types
                        .iter()
                        .map(|kind| Value::Text((*kind).into()))
                        .collect(),
                ),
            ),
        ])
    };
    let mut archived = Document {
        root: BTreeMap::from([("schema_version".into(), Value::Int(1))]),
        named_tables: 0,
        tables: BTreeMap::new(),
        arrays: BTreeMap::from([(
            "role".into(),
            vec![
                row("intercompany", &["Asset", "Liability"]),
                row("intercompany_activity", &["Revenue", "Expense"]),
                row("investment_in_subsidiary", &["Asset"]),
                row("contributed_capital", &["Equity"]),
                row("noncontrolling_interest", &["Equity"]),
                row("noncontrolling_interest_income", &["Expense"]),
            ],
        )]),
    };
    assert!(
        !consolidation_roles(&archived)
            .unwrap()
            .contains_key("dividends")
    );
    archived
        .arrays
        .get_mut("role")
        .unwrap()
        .push(row("dividends", &["Equity"]));
    assert_eq!(
        consolidation_roles(&archived).unwrap()["dividends"],
        vec![3]
    );
    let difference = || row("intercompany_difference", &["Revenue", "Expense"]);
    archived.arrays.get_mut("role").unwrap().push(difference());
    assert_eq!(
        consolidation_roles(&archived).unwrap()["intercompany_difference"],
        vec![4, 5]
    );
    *archived.arrays.get_mut("role").unwrap().last_mut().unwrap() =
        row("intercompany_difference", &["Asset"]);
    assert!(consolidation_roles(&archived).is_err());
    archived.arrays.get_mut("role").unwrap().pop().unwrap();
    *archived.arrays.get_mut("role").unwrap().last_mut().unwrap() = row("dividends", &["Expense"]);
    assert!(consolidation_roles(&archived).is_err());
    *archived.arrays.get_mut("role").unwrap().last_mut().unwrap() = difference();
    assert!(consolidation_roles(&archived).is_err());
}

pub(super) fn verify_consolidation(
    inputs: &[(&str, &[u8])],
    expected: &[u8; 32],
    functional: bool,
) -> Result<ConsolidationRegistry, ReportError> {
    let names: &[&str] = if functional {
        &[
            "account_types",
            "entry_classes",
            "units",
            "foundations",
            "account_roles",
            "fx_laws",
            "rounding_laws",
        ]
    } else {
        &[
            "account_types",
            "entry_classes",
            "units",
            "foundations",
            "account_roles",
            "rounding_laws",
        ]
    };
    if inputs
        .iter()
        .map(|(name, _)| *name)
        .ne(names.iter().copied())
    {
        return Err(invalid(
            "consolidation requires its complete native or functional registry closure in certificate order",
        ));
    }
    let mut transcript = Vec::new();
    let mut docs = Vec::with_capacity(inputs.len());
    for (name, bytes) in inputs {
        docs.push(document(bytes)?);
        transcript.extend_from_slice(name.as_bytes());
        transcript.push(0);
        transcript.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[bytes]));
    }
    if hash_parts(b"fa:report-registry-closure:v2", &[&transcript]) != *expected {
        return Err(invalid(
            "consolidation registry inputs differ from the certificate's exact closure",
        ));
    }
    account_types(&docs[0])?;
    entry_classes(&docs[1])?;
    let units = units(&docs[2])?;
    let role_types = consolidation_roles(&docs[4])?;
    functional_rounding(&docs[if functional { 6 } else { 5 }])?;
    let functional = if functional {
        functional_laws(&docs[5])?;
        Some(functional_definitions(&docs[2])?)
    } else {
        None
    };
    Ok(ConsolidationRegistry {
        units,
        role_types,
        functional,
    })
}

#[cfg(test)]
mod procedure_tests;

/// fa-r8zg.32: the laws that value an entry from one rate took in the
/// Replacement. A report signed before that still verifies; no other law and
/// no other class gets in with it.
#[cfg(test)]
#[test]
fn only_the_two_quote_laws_may_also_admit_a_replacement() {
    let classes = ["Original", "Adjusting", "Reversal"];
    let list = |names: &[&str]| names.iter().map(|name| (*name).into()).collect::<Vec<_>>();
    let widened = list(&["Original", "Adjusting", "Reversal", "Replacement"]);
    for id in 1..=12 {
        assert!(admits_supported_classes(&list(&classes), id, &classes));
        assert_eq!(
            admits_supported_classes(&widened, id, &classes),
            matches!(id, 1 | 3),
            "law {id}"
        );
        for foreign in [
            list(&["Original", "Adjusting"]),
            list(&["Original", "Adjusting", "Reversal", "Restatement"]),
            list(&["Original", "Replacement", "Adjusting", "Reversal"]),
            list(&[
                "Original",
                "Adjusting",
                "Reversal",
                "Replacement",
                "Closing",
            ]),
        ] {
            assert!(
                !admits_supported_classes(&foreign, id, &classes),
                "law {id}: {foreign:?}"
            );
        }
    }
}

/// fa-683g: the same two laws took in a case's Revision and Restatement, both
/// at once and after the Replacement. No other list was ever published.
#[cfg(test)]
#[test]
fn only_the_two_quote_laws_may_also_admit_a_case_correction() {
    let classes = ["Original", "Adjusting", "Reversal"];
    let with = |added: &[&str]| {
        let named = classes.iter().chain(added);
        named.map(|name| (*name).to_string()).collect::<Vec<_>>()
    };
    for id in 1..=12 {
        let published = with(&["Replacement", "Revision", "Restatement"]);
        assert_eq!(
            admits_supported_classes(&published, id, &classes),
            matches!(id, 1 | 3),
            "law {id}"
        );
        for foreign in [
            with(&["Revision", "Restatement"]),
            with(&["Replacement", "Revision"]),
            with(&["Replacement", "Restatement"]),
            with(&["Replacement", "Restatement", "Revision"]),
            with(&[
                "Replacement",
                "Revision",
                "Restatement",
                "PriorPeriodAdjustment",
            ]),
        ] {
            assert!(
                !admits_supported_classes(&foreign, id, &classes),
                "law {id}: {foreign:?}"
            );
        }
    }
}

#[cfg(test)]
#[test]
fn scope_aware_entry_classes_validate_and_reject_planted_mutations() {
    let class_names = [
        ("Original", "posting", "none", Some(true)),
        ("Pending", "posting", "none", Some(false)),
        ("Resolution", "posting", "resolves", Some(true)),
        ("Reversal", "posting", "reverses", Some(false)),
        ("Replacement", "posting", "replaces", Some(true)),
        ("Reclassification", "posting", "reclassifies", Some(true)),
        ("Adjusting", "posting", "optional", Some(true)),
        ("Closing", "posting", "none", Some(true)),
        ("Allocation", "posting", "none", Some(true)),
        ("Revaluation", "posting", "none", Some(true)),
        ("Elimination", "posting", "none", Some(true)),
        ("Migration", "posting", "none", Some(true)),
        ("Revision", "posting", "revises", Some(true)),
        ("Restatement", "posting", "restates", Some(true)),
        ("PriorPeriodAdjustment", "posting", "none", Some(true)),
        ("PeriodControl", "control", "none", None),
        ("SchemaControl", "control", "none", None),
        ("PolicyControl", "control", "none", None),
        ("TimeControl", "control", "none", None),
        ("SweepControl", "control", "none", None),
        ("ScheduleControl", "control", "none", None),
        ("MigrationControl", "control", "none", None),
        ("ImportControl", "control", "none", None),
        ("HoldControl", "control", "none", None),
        ("DraftControl", "control", "none", None),
        ("ScenarioControl", "control", "none", None),
        ("ProductionControl", "control", "none", None),
        ("IssuanceControl", "control", "none", None),
        ("EngagementControl", "control", "none", None),
        ("CaseControl", "control", "none", None),
        ("CloseControl", "control", "none", None),
    ];
    let classes: Vec<Table> = class_names
        .iter()
        .enumerate()
        .map(|(i, (name, kind, supersession, open_items))| {
            let mut t = BTreeMap::from([
                ("tag".into(), Value::Int((i + 1) as i128)),
                ("name".into(), Value::Text((*name).into())),
                ("kind".into(), Value::Text((*kind).into())),
                ("supersession".into(), Value::Text((*supersession).into())),
            ]);
            if let Some(open) = open_items {
                t.insert("carries_open_items".into(), Value::Bool(*open));
            }
            t
        })
        .collect();
    let texts = |xs: &[&str]| Value::Array(xs.iter().map(|s| Value::Text((*s).into())).collect());
    let payload_row = |tag: i128,
                       name: &str,
                       supported: bool,
                       scope: &str,
                       allowed: &[&str],
                       arity: &str,
                       ops: &[&str],
                       sod: &[&str],
                       absence: Option<&str>,
                       app: &str,
                       ext: &str| {
        let mut t = BTreeMap::from([
            ("tag".into(), Value::Int(tag)),
            ("name".into(), Value::Text(name.into())),
            ("supported".into(), Value::Bool(supported)),
            ("scope".into(), Value::Text(scope.into())),
            ("allowed_classes".into(), texts(allowed)),
            ("arity".into(), Value::Text(arity.into())),
            ("required_ops".into(), texts(ops)),
            ("sod_rules".into(), texts(sod)),
            ("applicability".into(), Value::Text(app.into())),
            ("extract_rule".into(), Value::Text(ext.into())),
            (
                "live_checker".into(),
                Value::Text("crates/fa-journal/src/genesis.rs::install_chart".into()),
            ),
        ]);
        if let Some(reason) = absence {
            t.insert("sod_absence_reason".into(), Value::Text(reason.into()));
        }
        t
    };
    let control_payload = vec![
        payload_row(
            0,
            "PeriodTransition",
            true,
            "period",
            &["PeriodControl"],
            "control_zero_legs",
            &["close"],
            &["period-open"],
            None,
            "period_state_machine",
            "period_or_control_extract",
        ),
        payload_row(
            1,
            "SchemaChange",
            true,
            "book",
            &["SchemaControl", "PolicyControl"],
            "control_zero_legs",
            &["schema_change"],
            &["schema-chart-install"],
            None,
            "known_at_prefix_state",
            "all_time_or_explicit_control",
        ),
        payload_row(
            2,
            "PolicyActivation",
            true,
            "book",
            &["PolicyControl"],
            "control_zero_legs",
            &["rule_change"],
            &["policy-activate"],
            None,
            "payload_effective_interval",
            "all_time_or_explicit_control",
        ),
        payload_row(
            3,
            "LifecycleTransition",
            true,
            "book",
            &["CloseControl"],
            "control_zero_legs",
            &["close"],
            &["close-run-open"],
            None,
            "object_lifecycle_lineage",
            "all_time_or_explicit_control",
        ),
        payload_row(
            4,
            "TimeTick",
            true,
            "book",
            &["TimeControl"],
            "control_zero_legs",
            &["witness"],
            &["time-tick"],
            None,
            "monotonic_tick_sequence",
            "all_time_or_explicit_control",
        ),
        payload_row(
            5,
            "SweepCursor",
            true,
            "book",
            &["SweepControl"],
            "control_zero_legs",
            &["post"],
            &["expiry-sweep"],
            None,
            "sweep_cursor_epoch",
            "all_time_or_explicit_control",
        ),
        payload_row(
            6,
            "ScheduleCancelled",
            true,
            "book",
            &["ScheduleControl"],
            "control_zero_legs",
            &["post"],
            &["schedule-cancel"],
            None,
            "schedule_lineage_cancellation",
            "all_time_or_explicit_control",
        ),
        payload_row(
            7,
            "CapabilityEvent",
            true,
            "book",
            &["PolicyControl"],
            "control_zero_legs",
            &["issue_capability"],
            &["capability-issue"],
            None,
            "capability_authority_chain",
            "all_time_or_explicit_control",
        ),
        payload_row(
            8,
            "HoldEvent",
            true,
            "book",
            &["HoldControl"],
            "control_zero_legs",
            &["hold"],
            &["legal-hold-place"],
            None,
            "hold_scope_lineage",
            "all_time_or_explicit_control",
        ),
        payload_row(
            9,
            "ErasureCut",
            false,
            "book",
            &["PolicyControl"],
            "control_zero_legs",
            &["erase"],
            &[],
            Some("unsupported_registered_absence_r_erase"),
            "unsupported_refused",
            "unsupported_refused",
        ),
        payload_row(
            10,
            "MigrationControl",
            true,
            "book",
            &["MigrationControl"],
            "control_zero_legs",
            &["migrate"],
            &["migration-run-open"],
            None,
            "migration_run_visibility",
            "all_time_or_explicit_control",
        ),
        payload_row(
            11,
            "ReservationRelease",
            true,
            "disposition_dependent",
            &["Resolution"],
            "resolution_release_zero_legs",
            &["post"],
            &[],
            Some("admissibility_matrix_disposition_release"),
            "pending_target_period_law",
            "posting_period_filter",
        ),
        payload_row(
            13,
            "ImportRun",
            true,
            "book",
            &["ImportControl"],
            "control_zero_legs",
            &["post"],
            &["import-run"],
            None,
            "known_at_prefix_state",
            "all_time_or_explicit_control",
        ),
    ];
    let kind_row = |id: i128, name: &str, class: &str, scope: &str, payload: &str| {
        BTreeMap::from([
            ("id".into(), Value::Int(id)),
            ("name".into(), Value::Text(name.into())),
            ("class".into(), Value::Text(class.into())),
            ("minted_by".into(), Value::Text("test".into())),
            ("scope".into(), Value::Text(scope.into())),
            ("payloads".into(), texts(&[payload])),
            ("required_ops".into(), texts(&["close"])),
            ("sod_rules".into(), texts(&["period-open"])),
            (
                "applicability".into(),
                Value::Text("known_at_prefix_state".into()),
            ),
            (
                "extract_rule".into(),
                Value::Text("all_time_or_explicit_control".into()),
            ),
            ("supported".into(), Value::Bool(true)),
            (
                "live_checker".into(),
                Value::Text("crates/fa-journal/src/genesis.rs::install_chart".into()),
            ),
        ])
    };
    let mut doc = Document {
        root: BTreeMap::from([("schema_version".into(), Value::Int(1))]),
        named_tables: 0,
        tables: BTreeMap::new(),
        arrays: BTreeMap::from([
            ("class".into(), classes),
            (
                "control_kind".into(),
                vec![
                    kind_row(1, "chart_install", "SchemaControl", "book", "SchemaChange"),
                    kind_row(
                        9,
                        "migration_run",
                        "MigrationControl",
                        "book",
                        "MigrationControl",
                    ),
                    kind_row(
                        13,
                        "period_creation",
                        "SchemaControl",
                        "book",
                        "SchemaChange",
                    ),
                    kind_row(
                        21,
                        "close_transition",
                        "CloseControl",
                        "book",
                        "LifecycleTransition",
                    ),
                ],
            ),
            ("control_payload".into(), control_payload),
            (
                "reserved_control_payload".into(),
                vec![BTreeMap::from([
                    ("tag".into(), Value::Int(12)),
                    ("name".into(), Value::Text("reserved_tag_12".into())),
                    ("reason".into(), Value::Text("skipped tag".into())),
                ])],
            ),
        ]),
    };
    assert_eq!(entry_classes(&doc).unwrap(), 31);

    // Planted negative 1: flipping ErasureCut supported -> true must fail.
    doc.arrays.get_mut("control_payload").unwrap()[9].insert("supported".into(), Value::Bool(true));
    assert!(entry_classes(&doc).is_err());
    doc.arrays.get_mut("control_payload").unwrap()[9]
        .insert("supported".into(), Value::Bool(false));

    // Planted negative 2: stripping sod_absence_reason when sod_rules is empty must fail.
    let saved = doc.arrays.get_mut("control_payload").unwrap()[11]
        .remove("sod_absence_reason")
        .unwrap();
    assert!(entry_classes(&doc).is_err());
    doc.arrays.get_mut("control_payload").unwrap()[11].insert("sod_absence_reason".into(), saved);

    // Planted negative 3: flipping PeriodTransition scope -> book must fail.
    doc.arrays.get_mut("control_payload").unwrap()[0]
        .insert("scope".into(), Value::Text("book".into()));
    assert!(entry_classes(&doc).is_err());
}
