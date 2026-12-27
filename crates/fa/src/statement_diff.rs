//! Exact statement bridges between two recorded frontiers (plan §8.3/§12.5).
//!
//! Both sides must ask the SAME accounting question: book, branch, definition,
//! period columns and valuation basis. Only recorded time may differ, and
//! with it the units registered in between, which are compared from zero.
//! This is not a restatement-case approval or an assertion that either prefix
//! was issued to anyone. The storage-facing API certifies/replays both sources.
//! The pure comparison checks structure, not journal membership or source truth.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::{Refusal, exit};
use fa_model::{Id128, Writer, domain_digest};
use fa_money::UnitId;
use fa_statements::custom::{
    CUSTOM_STATEMENT_DEF_FORMAT, CustomLineSource, CustomStatementDefinition, map_custom_accounts,
};
use fa_statements::{AccountMapping, Statement, StatementDefinition};
use fgdb_types::CommitSeq;

use crate::StatementSelection;

mod certificate;
pub(crate) use certificate::{
    CERTIFICATE_FORMAT, CUSTOM_CERTIFICATE_FORMAT, FUNCTIONAL_CERTIFICATE_FORMAT,
    FUNCTIONAL_CUSTOM_CERTIFICATE_FORMAT,
};
pub use certificate::{
    CertifiedStatementDiff, MAX_STATEMENT_DIFF_CERTIFICATE_BYTES, StatementDiffCertificate,
};

pub const OUTPUT_FORMAT: &[u8] = b"fa:statement-diff:v1";
pub const FUNCTIONAL_OUTPUT_FORMAT: &[u8] = b"fa:functional-statement-diff:v1";
pub const CUSTOM_OUTPUT_FORMAT: &[u8] = b"fa:custom-statement-diff:v1";
pub const FUNCTIONAL_CUSTOM_OUTPUT_FORMAT: &[u8] = b"fa:functional-custom-statement-diff:v1";
const FUNCTIONAL_VALUATION_BASIS: &str = "retained-base-amounts";
const SOURCE_DOMAIN: &[u8] = b"fa:statement-diff-source:v1";
const FUNCTIONAL_SOURCE_DOMAIN: &[u8] = b"fa:functional-statement-diff-source:v1";
const CUSTOM_SOURCE_DOMAIN: &[u8] = b"fa:custom-statement-diff-source:v1";
const FUNCTIONAL_CUSTOM_SOURCE_DOMAIN: &[u8] = b"fa:functional-custom-statement-diff-source:v1";
const MAX_SOURCE_BYTES: usize = 32 * 1024 * 1024;
const MAX_UNITS: usize = 4096;
const MAX_COLUMNS: usize = 8;
const MAX_MAPPINGS: usize = 1_000_000;

/// Compare one definition/period selection at two recorded frontiers.
/// `after: None` resolves HEAD once, not separately for each source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementDiffRequest {
    pub selection: StatementSelection,
    pub before: CommitSeq,
    pub after: Option<CommitSeq>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementLineChange {
    pub code: String,
    pub label: String,
    pub unit_id: u32,
    pub before: Vec<i128>,
    pub after: Vec<i128>,
    /// Exact `after - before`, in the corresponding report unit and column.
    pub delta: Vec<i128>,
}

/// Includes zero-balance chart changes. Identity, not code or display order,
/// pairs the accounts. A changed mapping is not silently treated as a posting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementMappingChange {
    pub account_id: u128,
    pub before: Option<AccountMapping>,
    pub after: Option<AccountMapping>,
}

/// Immutable computed bridge, including both source reports for drilldown.
/// A bridge's unchanged monetary amounts do NOT imply unchanged chart coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementDiff {
    before: Statement,
    after: Statement,
    functional_unit: Option<UnitId>,
    before_digest: [u8; 32],
    after_digest: [u8; 32],
    lines: Vec<StatementLineChange>,
    mapping_changes: Vec<StatementMappingChange>,
}

pub(crate) fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new(
        crate::statements::STATEMENT_INVALID,
        exit::REFUSAL,
        message,
        "plan §8.3 / §12.5 (same statement question at two recorded frontiers)",
        "use the same book, branch, definition, periods and valuation basis on both sides, with before <= after (a unit registered in between is compared from zero); compare policy or presentation changes separately",
    )
}

fn bounded_source(statement: &Statement) -> Result<Vec<u8>, Refusal> {
    // Bound the complete serialization BEFORE materializing it. Public inputs
    // already own their strings; no length supplied by a producer is trusted.
    let mut bytes = 256usize;
    let mut charge = |length: usize| -> Result<(), Refusal> {
        bytes = bytes
            .checked_add(length)
            .ok_or_else(|| invalid("statement source length overflow"))?;
        if bytes > MAX_SOURCE_BYTES {
            return Err(invalid("statement comparison source exceeds 32 MiB"));
        }
        Ok(())
    };
    charge(statement.definition_name.len())?;
    charge(statement.definition_bytes.len())?;
    for column in &statement.columns {
        charge(32 + column.label.len())?;
        for period in &column.periods {
            charge(4 + period.len())?;
        }
    }
    for line in &statement.lines {
        charge(16 + line.code.len() + line.label.len())?;
        charge(
            line.amounts
                .len()
                .checked_mul(16)
                .ok_or_else(|| invalid("statement amount count overflow"))?,
        )?;
    }
    for mapping in &statement.mappings {
        charge(
            32 + mapping.account.code.len() + mapping.account.name.len() + mapping.line_code.len(),
        )?;
    }
    let encoded = statement
        .canonical_bytes()
        .map_err(|e| invalid(e.to_string()))?;
    if encoded.len() > MAX_SOURCE_BYTES {
        return Err(invalid("statement comparison source exceeds 32 MiB"));
    }
    Ok(encoded)
}

/// Check what a layout that places accounts by role decides on its own: each
/// covered account once, in order, on a line that takes accounts. Which line
/// follows from the roles held at the source's sequence. The rows do not carry
/// them; the source's certificate is replayed with them.
fn check_role_mappings(
    definition: &CustomStatementDefinition,
    mappings: &[AccountMapping],
) -> Result<(), Refusal> {
    let lines: BTreeSet<&str> = definition
        .lines
        .iter()
        .filter(|line| matches!(line.source, CustomLineSource::AccountSet { .. }))
        .map(|line| line.code.as_str())
        .collect();
    let covered = definition.kind.covered_types();
    let mut ids = BTreeSet::new();
    if mappings
        .windows(2)
        .any(|pair| pair[0].account.code >= pair[1].account.code)
        || mappings.iter().any(|mapping| {
            !lines.contains(mapping.line_code.as_str())
                || !covered.contains(&mapping.account.account_type)
                || !ids.insert(mapping.account.id)
        })
    {
        return Err(invalid(
            "statement source mappings disagree with its definition or canonical order",
        ));
    }
    Ok(())
}

/// Validate shape against the definition, including the complete ordered
/// line/unit product and the mapping metadata. Source completeness still needs
/// the historical chart/journal; it cannot be inferred from these rows alone.
fn validate_source(statement: &Statement) -> Result<Vec<u32>, Refusal> {
    enum Definition {
        Embedded(StatementDefinition),
        Custom(CustomStatementDefinition),
    }
    if statement.columns.is_empty()
        || statement.columns.len() > MAX_COLUMNS
        || statement.mappings.len() > MAX_MAPPINGS
        || statement.lines.len() > 128 * MAX_UNITS
    {
        return Err(invalid(
            "statement source cardinality exceeds the comparison contract",
        ));
    }
    let definition = if statement
        .definition_bytes
        .starts_with(CUSTOM_STATEMENT_DEF_FORMAT)
    {
        Definition::Custom(
            CustomStatementDefinition::decode(&statement.definition_bytes)
                .map_err(|e| invalid(e.to_string()))?,
        )
    } else {
        Definition::Embedded(
            StatementDefinition::decode(&statement.definition_bytes)
                .map_err(|e| invalid(e.to_string()))?,
        )
    };
    let (name, version, digest, definition_bytes, basis, definition_lines) = match &definition {
        Definition::Embedded(value) => (
            value.name(),
            value.version(),
            value.digest(),
            value.canonical_bytes(),
            value.basis(),
            value
                .lines()
                .iter()
                .map(|line| (&line.code, &line.label))
                .collect::<Vec<_>>(),
        ),
        Definition::Custom(value) => (
            value.name.as_str(),
            value.version,
            value.digest().map(|digest| digest.0),
            value.canonical_bytes(),
            value.kind.basis(),
            value
                .lines
                .iter()
                .map(|line| (&line.code, &line.label))
                .collect::<Vec<_>>(),
        ),
    };
    if name != statement.definition_name
        || version != statement.definition_version
        || digest.map_err(|e| invalid(e.to_string()))? != statement.definition_digest
        || definition_bytes.map_err(|e| invalid(e.to_string()))? != statement.definition_bytes
    {
        return Err(invalid("statement definition bytes and identity disagree"));
    }
    let mut labels = BTreeSet::new();
    for column in &statement.columns {
        if column.label.is_empty()
            || column.label.len() > 128
            || !labels.insert(&column.label)
            || column.periods.is_empty()
            || column.periods.len() > 256
            || column.periods.iter().any(|p| p.is_empty() || p.len() > 128)
            || column.periods.windows(2).any(|p| p[0] >= p[1])
            || column
                .effective_from
                .is_some_and(|start| start > column.effective_through)
        {
            return Err(invalid(
                "statement source has an invalid or noncanonical column",
            ));
        }
        match (basis, column.effective_from) {
            (fa_statements::Basis::Stock, None) | (fa_statements::Basis::Activity, Some(_)) => {}
            _ => return Err(invalid("statement column confuses stock and activity")),
        }
    }
    let first_code = definition_lines[0].0;
    let units: Vec<u32> = statement
        .lines
        .iter()
        .take_while(|l| &l.code == first_code)
        .map(|l| l.unit_id)
        .collect();
    if units.is_empty()
        || units.len() > MAX_UNITS
        || units.windows(2).any(|u| u[0] >= u[1])
        || statement.lines.len() != definition_lines.len() * units.len()
    {
        return Err(invalid(
            "statement source is not a complete canonical line/unit table",
        ));
    }
    for ((code, label), actual) in definition_lines
        .iter()
        .zip(statement.lines.chunks(units.len()))
    {
        for (line, unit) in actual.iter().zip(&units) {
            if &line.code != *code
                || &line.label != *label
                || line.unit_id != *unit
                || line.amounts.len() != statement.columns.len()
            {
                return Err(invalid(
                    "statement source line identity, unit, order or column count differs",
                ));
            }
        }
    }
    if let Definition::Custom(value) = &definition
        && value.places_by_role()
    {
        check_role_mappings(value, &statement.mappings)?;
        return Ok(units);
    }
    // An account that became a summary is on the statement for the entries it
    // kept, so it needs its one line like the posting accounts.
    let accounts: Vec<_> = statement
        .mappings
        .iter()
        .map(|m| fa_statements::Account {
            is_leaf: true,
            ..m.account.clone()
        })
        .collect();
    let mut mappings = match &definition {
        Definition::Embedded(value) => fa_statements::map_accounts(value, &accounts),
        Definition::Custom(value) => map_custom_accounts(value, &accounts),
    }
    .map_err(|e| invalid(e.to_string()))?;
    for (mapping, printed) in mappings.iter_mut().zip(&statement.mappings) {
        mapping.account.is_leaf = printed.account.is_leaf;
    }
    if mappings != statement.mappings {
        return Err(invalid(
            "statement source mappings disagree with its definition or canonical order",
        ));
    }
    Ok(units)
}

/// Refuse two statements that are not the same question at two recorded
/// frontiers, naming what differs (fa-caud). Units are the exception: a unit
/// registered between the two frontiers has rows only on the later statement,
/// and units are never removed, so the earlier units must be among the later
/// ones. A functional comparison checks its one base unit separately.
fn compared(
    before: &Statement,
    after: &Statement,
    before_units: &[u32],
    after_units: &[u32],
) -> Result<(), Refusal> {
    if before.book_id != after.book_id {
        return Err(invalid("the two statements belong to different books"));
    }
    if before.branch_id != after.branch_id {
        return Err(invalid("the two statements are of different branches"));
    }
    if before.known_at > after.known_at {
        return Err(invalid(format!(
            "the earlier statement is known at sequence {}, after the later one at {}",
            before.known_at, after.known_at
        )));
    }
    if before.definition_bytes != after.definition_bytes {
        return Err(invalid(
            "the two statements use different definitions; compare a definition change separately",
        ));
    }
    if before.columns.len() != after.columns.len() {
        return Err(invalid(format!(
            "the earlier statement has {} columns and the later one {}",
            before.columns.len(),
            after.columns.len()
        )));
    }
    if let Some(column) = before
        .columns
        .iter()
        .zip(&after.columns)
        .find_map(|(old, new)| (old != new).then_some(old))
    {
        return Err(invalid(format!(
            "column `{}` covers different periods or dates on the two statements",
            column.label
        )));
    }
    if let Some(unit) = before_units.iter().find(|unit| !after_units.contains(unit)) {
        return Err(invalid(format!(
            "unit {unit} is on the earlier statement but not on the later one, and a unit is never removed"
        )));
    }
    if before.known_at == after.known_at && before != after {
        return Err(invalid(format!(
            "two different statements are known at the same sequence {}",
            before.known_at
        )));
    }
    Ok(())
}

impl StatementDiff {
    /// Compare already obtained reports. This is a pure arithmetic operation,
    /// NOT certificate verification. Use `AsyncBook::certify_statement_diff`
    /// and `replay_statement_diff` to bind it to retained journal history.
    /// A unit registered between the two frontiers is compared from zero.
    pub fn between(before: Statement, after: Statement) -> Result<Self, Refusal> {
        Self::between_with_basis(before, after, false)
    }

    /// Compare reports already evaluated from retained functional valuations.
    /// Both sides must contain the same single base unit. As with `between`,
    /// this pure arithmetic operation does not authenticate the source basis;
    /// retained-source APIs verify both functional certificates before calling it.
    pub fn between_functional(before: Statement, after: Statement) -> Result<Self, Refusal> {
        Self::between_with_basis(before, after, true)
    }

    fn between_with_basis(
        before: Statement,
        after: Statement,
        functional: bool,
    ) -> Result<Self, Refusal> {
        let before_units = validate_source(&before)?;
        let after_units = validate_source(&after)?;
        // A functional pair has one base unit, which no registration adds
        // to, so its unit rule is checked first and names that cause.
        let functional_unit = if functional {
            if before_units.len() != 1 || before_units != after_units {
                return Err(invalid(
                    "functional statement comparison requires one identical base unit on both sides",
                ));
            }
            Some(UnitId(before_units[0]))
        } else {
            None
        };
        compared(&before, &after, &before_units, &after_units)?;
        let custom = before
            .definition_bytes
            .starts_with(CUSTOM_STATEMENT_DEF_FORMAT);
        let source_domain = match (custom, functional) {
            (false, false) => SOURCE_DOMAIN,
            (false, true) => FUNCTIONAL_SOURCE_DOMAIN,
            (true, false) => CUSTOM_SOURCE_DOMAIN,
            (true, true) => FUNCTIONAL_CUSTOM_SOURCE_DOMAIN,
        };
        let before_digest = domain_digest(source_domain, &[&bounded_source(&before)?]);
        let after_digest = domain_digest(source_domain, &[&bounded_source(&after)?]);
        // Both tables list every definition line once per unit, in unit order,
        // and every earlier unit is a later one (`compared`). A later unit that
        // the earlier statement has no row for was registered in between and
        // held nothing then, so its earlier amounts are exact zeros. Only the
        // change rows carry those zeros: `before` stays the statement printed.
        let zeros = vec![0; before.columns.len()];
        let mut lines = Vec::with_capacity(after.lines.len());
        for (old_row, new_row) in before
            .lines
            .chunks(before_units.len())
            .zip(after.lines.chunks(after_units.len()))
        {
            let mut old_row = old_row.iter().peekable();
            for new in new_row {
                let old_amounts = old_row
                    .next_if(|old| old.unit_id == new.unit_id)
                    .map_or(&zeros, |old| &old.amounts);
                let mut delta = Vec::with_capacity(new.amounts.len());
                for (column, (old_amount, new_amount)) in
                    old_amounts.iter().zip(&new.amounts).enumerate()
                {
                    delta.push(new_amount.checked_sub(*old_amount).ok_or_else(|| invalid(format!(
                        "delta for line `{}`, column `{}`, unit {} exceeds i128; neither source is rounded or truncated",
                        new.code, before.columns[column].label, new.unit_id,
                    )))?);
                }
                lines.push(StatementLineChange {
                    code: new.code.clone(),
                    label: new.label.clone(),
                    unit_id: new.unit_id,
                    before: old_amounts.clone(),
                    after: new.amounts.clone(),
                    delta,
                });
            }
            if old_row.next().is_some() {
                return Err(invalid(
                    "an earlier statement row has no row on the later statement",
                ));
            }
        }
        let old: BTreeMap<_, _> = before.mappings.iter().map(|m| (m.account.id, m)).collect();
        let new: BTreeMap<_, _> = after.mappings.iter().map(|m| (m.account.id, m)).collect();
        let ids: BTreeSet<_> = old.keys().chain(new.keys()).copied().collect();
        let mapping_changes = ids
            .into_iter()
            .filter_map(|id| {
                let a = old.get(&id).copied();
                let b = new.get(&id).copied();
                (a != b).then(|| StatementMappingChange {
                    account_id: id,
                    before: a.cloned(),
                    after: b.cloned(),
                })
            })
            .collect();
        Ok(Self {
            before,
            after,
            functional_unit,
            before_digest,
            after_digest,
            lines,
            mapping_changes,
        })
    }

    #[must_use]
    pub fn before(&self) -> &Statement {
        &self.before
    }
    #[must_use]
    pub fn after(&self) -> &Statement {
        &self.after
    }
    /// The retained functional base unit, or `None` for native-unit reporting.
    #[must_use]
    pub fn functional_unit(&self) -> Option<UnitId> {
        self.functional_unit
    }
    #[must_use]
    pub fn is_functional(&self) -> bool {
        self.functional_unit.is_some()
    }
    /// Whether both exact sources use the same company-defined layout.
    #[must_use]
    pub fn is_custom(&self) -> bool {
        self.before
            .definition_bytes
            .starts_with(CUSTOM_STATEMENT_DEF_FORMAT)
    }
    #[must_use]
    pub fn output_format(&self) -> &'static [u8] {
        match (self.is_custom(), self.is_functional()) {
            (false, false) => OUTPUT_FORMAT,
            (false, true) => FUNCTIONAL_OUTPUT_FORMAT,
            (true, false) => CUSTOM_OUTPUT_FORMAT,
            (true, true) => FUNCTIONAL_CUSTOM_OUTPUT_FORMAT,
        }
    }
    #[must_use]
    pub fn lines(&self) -> &[StatementLineChange] {
        &self.lines
    }
    #[must_use]
    pub fn mapping_changes(&self) -> &[StatementMappingChange] {
        &self.mapping_changes
    }
    #[must_use]
    pub fn amounts_changed(&self) -> bool {
        self.lines
            .iter()
            .any(|line| line.delta.iter().any(|amount| *amount != 0))
    }
    #[must_use]
    pub fn is_unchanged(&self) -> bool {
        !self.amounts_changed() && self.mapping_changes.is_empty()
    }
    #[must_use]
    pub fn book_id(&self) -> Id128 {
        self.before.book_id
    }

    /// Commit source identities, every amount (including unchanged/zero lines)
    /// and every chart change. Subtotals are not added together as though they
    /// were disjoint balances. Definitions and complete sources travel in the
    /// composed certificate; their hashes here prevent output substitution.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        fn mapping(w: &mut Writer, m: &AccountMapping) {
            w.u128(m.account.id)
                .str(&m.account.code)
                .str(&m.account.name)
                .u8(m.account.account_type)
                .bool(m.account.is_leaf)
                .str(&m.line_code);
        }
        let mut w = Writer::new();
        w.bytes(self.output_format());
        if let Some(unit) = self.functional_unit {
            w.u32(unit.0).str(FUNCTIONAL_VALUATION_BASIS);
        }
        w.fixed(&self.book_id().0)
            .fixed(&self.before.branch_id.0)
            .u64(self.before.known_at)
            .u64(self.after.known_at)
            .fixed(&self.before_digest)
            .fixed(&self.after_digest)
            .fixed(&self.before.definition_digest)
            .list(&self.before.columns, |w, c| {
                w.str(&c.label)
                    .list(&c.periods, |w, p| {
                        w.str(p);
                    })
                    .opt(c.effective_from.as_ref(), |w, d| {
                        w.i32(d.0);
                    })
                    .i32(c.effective_through.0);
            })
            .list(&self.lines, |w, line| {
                w.str(&line.code)
                    .str(&line.label)
                    .u32(line.unit_id)
                    .list(&line.before, |w, v| {
                        w.i128(*v);
                    })
                    .list(&line.after, |w, v| {
                        w.i128(*v);
                    })
                    .list(&line.delta, |w, v| {
                        w.i128(*v);
                    });
            })
            .list(&self.mapping_changes, |w, change| {
                w.u128(change.account_id)
                    .opt(change.before.as_ref(), mapping)
                    .opt(change.after.as_ref(), mapping);
            });
        w.finish()
    }
}

#[cfg(test)]
mod tests;
