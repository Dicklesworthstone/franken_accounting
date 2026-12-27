//! Deterministic Markdown Intermediate Representation (IR) for certified
//! financial statements and restatement comparisons (plan §12.1, §12.5,
//! beads `fa-9ae` and `fa-cet`).
//!
//! All numeric values are formatted strictly from exact `i128` mantissas and
//! registered unit scales (`0..=38`) using integer division/remainder over
//! `u128` magnitudes — never floating-point arithmetic. Column widths, right
//! alignment, and single/double footing rules are computed deterministically.

use std::collections::BTreeMap;

use fa_model::{DecodeError, EncodeError, Id128, Oid, Reader, Writer, domain_digest};

use crate::custom::{CustomLineSource, CustomStatementDefinition};
use crate::{LineSource, Statement, StatementDefinition, StatementError};

pub const MARKDOWN_IR_FORMAT: &[u8] = b"fa:statement-markdown-ir:v1";

const MAX_IR_TABLES: usize = 64;
const MAX_IR_COLS: usize = 16;
const MAX_IR_ROWS: usize = 4096;
// Longest valid producer name: custom statement definition (64) +
// " (functional " (13) + MAX_UNIT_CODE_BYTES (72) + "; retained base amounts)" (24) = 173.
// Also covers "open-items:" (11) + MAX_ACCOUNT_CODE_BYTES (64) = 75.
const MAX_DEFINITION_NAME_BYTES: usize = 173;
const MAX_LINE_CODE_BYTES: usize = 129; // 64 (line code) + 1 ('_') + 64 (residual code)
const MAX_UNIT_CODE_BYTES: usize = 72; // 64 (fa-money unit code) + 7 ("@v65535") = 71
const MAX_CELL_BYTES: usize = 512;
const MAX_SCALE: u8 = 38;
/// Line code of the row that counts what a functional statement leaves out.
const LEFT_OUT_LINE: &str = "not_included";

/// Registered display metadata for one native unit used in a Markdown IR render.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitFormatSpec {
    pub unit_id: u32,
    pub code: String,
    pub scale: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnAlignment {
    Left,
    Right,
}

impl ColumnAlignment {
    const fn tag(self) -> u8 {
        match self {
            Self::Left => 0,
            Self::Right => 1,
        }
    }

    fn from_tag(tag: u8, r: &Reader<'_>) -> Result<Self, DecodeError> {
        match tag {
            0 => Ok(Self::Left),
            1 => Ok(Self::Right),
            _ => Err(r.bad_tag("markdown_ir.alignment", tag)),
        }
    }
}

/// Accounting footing rule on a statement row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FootingRule {
    /// Ordinary account-mapped line.
    None,
    /// Single underline (`---`) for intermediate formula/subtotal lines.
    Single,
    /// Double underline (`===`) for bottom-line totals and identity checks.
    Double,
}

impl FootingRule {
    const fn tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Single => 1,
            Self::Double => 2,
        }
    }

    fn from_tag(tag: u8, r: &Reader<'_>) -> Result<Self, DecodeError> {
        match tag {
            0 => Ok(Self::None),
            1 => Ok(Self::Single),
            2 => Ok(Self::Double),
            _ => Err(r.bad_tag("markdown_ir.footing_rule", tag)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarkdownRow {
    pub line_code: String,
    pub footing: FootingRule,
    pub cells: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarkdownTable {
    pub unit_id: u32,
    pub unit_code: String,
    pub unit_scale: u8,
    pub headers: Vec<String>,
    pub alignments: Vec<ColumnAlignment>,
    pub rows: Vec<MarkdownRow>,
}

/// Certified-ready, deterministic Markdown IR for a financial statement or
/// restatement comparison (`as_originally_reported` vs `as_currently_stated`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementMarkdownIr {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    /// Present when this IR represents a restatement diff (`originally_reported_known_at`).
    pub compared_known_at: Option<u64>,
    pub definition_name: String,
    pub definition_version: u32,
    pub definition_digest: Oid,
    pub tables: Vec<MarkdownTable>,
    pub markdown: String,
}

impl StatementMarkdownIr {
    /// Present the already rounded values, including their explicit residuals,
    /// through the same document renderers as the exact statement. Unit scales
    /// remain the registered native scales; each table declares the display
    /// units and law. This display adapter does not certify rounded amounts.
    pub fn with_presentation(
        mut self,
        presentations: &[crate::custom::PresentedStatement],
    ) -> Result<Self, StatementError> {
        if self.compared_known_at.is_some() || presentations.len() != self.tables.len() {
            return Err(StatementError::Input(
                "presentation requires one rounded block per exact statement unit".into(),
            ));
        }
        for (table, presented) in self.tables.iter_mut().zip(presentations) {
            if presented.book_id != self.book_id
                || presented.branch_id != self.branch_id
                || presented.known_at != self.known_at
                || presented.definition_name != self.definition_name
                || presented.definition_version != self.definition_version
                || presented.definition_digest != self.definition_digest
                || presented.columns.len().checked_add(2) != Some(table.headers.len())
                || table.alignments.len() != table.headers.len()
                || presented
                    .columns
                    .iter()
                    .zip(table.headers.iter().skip(2))
                    .any(|(column, header)| {
                        column_header(&column.label, &column.periods) != *header
                    })
                || presented
                    .lines
                    .iter()
                    .any(|line| line.unit_id != table.unit_id)
                || presented.divisor
                    != 10_i128
                        .checked_pow(u32::from(presented.scale_reduction_digits))
                        .ok_or_else(|| {
                            StatementError::Input("presentation divisor overflow".into())
                        })?
            {
                return Err(StatementError::Input(
                    "rounded presentation does not match the exact statement IR".into(),
                ));
            }
            let source_rows: BTreeMap<_, _> = table
                .rows
                .iter()
                .map(|row| (row.line_code.as_str(), row))
                .collect();
            if source_rows.len() != table.rows.len() {
                return Err(StatementError::Input(
                    "exact statement IR repeats a row code".into(),
                ));
            }
            let mut rows = Vec::with_capacity(presented.lines.len());
            let mut codes = std::collections::BTreeSet::new();
            for line in &presented.lines {
                if line.presented_amounts.len() != presented.columns.len()
                    || line.exact_amounts.len() != presented.columns.len()
                    || line.rounding_errors.len() != presented.columns.len()
                {
                    return Err(StatementError::Input(
                        "rounded presentation line disagrees with column count".into(),
                    ));
                }
                if !codes.insert(line.code.as_str())
                    || (line.is_residual_line && source_rows.contains_key(line.code.as_str()))
                {
                    return Err(StatementError::Input(
                        "presentation row codes collide".into(),
                    ));
                }
                let footing = if line.is_residual_line {
                    FootingRule::None
                } else {
                    let source = source_rows.get(line.code.as_str()).ok_or_else(|| {
                        StatementError::Input(
                            "rounded line is absent from the exact statement".into(),
                        )
                    })?;
                    let exact = line
                        .exact_amounts
                        .iter()
                        .map(|amount| format_scaled_i128(*amount, table.unit_scale))
                        .collect::<Result<Vec<_>, _>>()?;
                    if source.cells.get(2..) != Some(exact.as_slice()) {
                        return Err(StatementError::Input(
                            "rounded presentation changes or repeats an exact statement line"
                                .into(),
                        ));
                    }
                    source.footing
                };
                let mut cells = vec![line.code.clone(), line.label.clone()];
                cells.extend(line.presented_amounts.iter().map(i128::to_string));
                rows.push(MarkdownRow {
                    line_code: line.code.clone(),
                    footing,
                    cells,
                });
            }
            if presented
                .lines
                .iter()
                .filter(|line| !line.is_residual_line)
                .count()
                != source_rows.len()
            {
                return Err(StatementError::Input(
                    "rounded presentation omits an exact statement line".into(),
                ));
            }
            let extra_digits = presented
                .scale_reduction_digits
                .checked_sub(table.unit_scale)
                .ok_or_else(|| {
                    StatementError::Input(
                        "document presentation must use whole native units or a larger scale"
                            .into(),
                    )
                })?;
            let scale = match extra_digits {
                0 => "units".to_string(),
                3 => "thousands".to_string(),
                6 => "millions".to_string(),
                digits => format!("10^{digits} units"),
            };
            let metadata_code = |prefix: &str| -> Result<String, StatementError> {
                if !codes.contains(prefix) {
                    Ok(prefix.to_string())
                } else {
                    (0..=codes.len())
                        .map(|index| format!("{prefix}_{index}"))
                        .find(|code| !codes.contains(code.as_str()))
                        .ok_or_else(|| {
                            StatementError::Input("no distinct presentation row code".into())
                        })
                }
            };
            for (index, (code, label)) in [
                (
                    metadata_code("presentation")?,
                    format!(
                        "{} {}; {:?}",
                        table.unit_code, scale, presented.rounding_law
                    ),
                ),
                (
                    metadata_code("presentation_scope")?,
                    "Display only; cert exact".to_string(),
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let mut cells = vec![code.clone(), label];
                cells.extend(std::iter::repeat_n(String::new(), presented.columns.len()));
                rows.insert(
                    index,
                    MarkdownRow {
                        line_code: code,
                        footing: FootingRule::None,
                        cells,
                    },
                );
            }
            table.rows = rows;
        }
        self.markdown = format!(
            "# Statement: {} (v{})\n\n- Book: `{}`\n- Branch: `{}`\n- Known-At Sequence: `{}`\n- Definition Digest: `{}`\n- Presentation: rounded display values; accounting certificates bind the exact statement amounts. Each table names the display units and registered rounding law.\n\n",
            self.definition_name,
            self.definition_version,
            self.book_id.to_hex(),
            self.branch_id.to_hex(),
            self.known_at,
            hex_bytes(&self.definition_digest.0),
        );
        for table in &self.tables {
            self.markdown.push_str(&render_table_markdown(table));
            self.markdown.push('\n');
        }
        Ok(self)
    }

    /// Add one table for each quantity unit (hours, shares) that `statement`
    /// leaves out, so that a printed statement also says what its amounts do
    /// not contain (`fa-r8zg.32`). Every format draws the tables. `units`
    /// names exactly the left-out units. A statement that leaves nothing out
    /// keeps its bytes.
    pub fn with_left_out_quantities(
        mut self,
        statement: &Statement,
        units: &[UnitFormatSpec],
    ) -> Result<Self, StatementError> {
        let left_out = statement
            .excluded_quantity_units
            .as_deref()
            .unwrap_or_default();
        if left_out.is_empty() {
            return Ok(self);
        }
        validate_unit_specs(units)?;
        let mismatch = || {
            StatementError::Input("left-out quantities do not match the exact statement IR".into())
        };
        let (headers, alignments, base) = match self.tables.as_slice() {
            [table]
                if self.compared_known_at.is_none()
                    && statement.book_id == self.book_id
                    && statement.branch_id == self.branch_id
                    && statement.known_at == self.known_at
                    && statement.definition_digest == self.definition_digest.0
                    && table.headers.len() == statement.columns.len() + 2 =>
            {
                (
                    table.headers.clone(),
                    table.alignments.clone(),
                    table.unit_code.clone(),
                )
            }
            _ => return Err(mismatch()),
        };
        if units.len() >= MAX_IR_TABLES
            || left_out.iter().any(|quantity| {
                !units.iter().any(|unit| unit.code == quantity.unit)
                    || !statement
                        .columns
                        .iter()
                        .any(|column| column.label == quantity.column)
            })
        {
            return Err(mismatch());
        }
        for unit in units {
            let mut cells = vec![
                LEFT_OUT_LINE.to_string(),
                format!("Posting lines not included: no value in {base}"),
            ];
            for column in &statement.columns {
                let legs = left_out
                    .iter()
                    .find(|quantity| quantity.unit == unit.code && quantity.column == column.label)
                    .map_or(0, |quantity| quantity.legs);
                cells.push(legs.to_string());
            }
            let table = MarkdownTable {
                unit_id: unit.unit_id,
                unit_code: unit.code.clone(),
                unit_scale: unit.scale,
                headers: headers.clone(),
                alignments: alignments.clone(),
                rows: vec![MarkdownRow {
                    line_code: LEFT_OUT_LINE.to_string(),
                    footing: FootingRule::None,
                    cells,
                }],
            };
            self.markdown.push('\n');
            self.markdown.push_str(&render_table_markdown(&table));
            self.tables.push(table);
        }
        Ok(self)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(MARKDOWN_IR_FORMAT)
            .fixed(&self.book_id.0)
            .fixed(&self.branch_id.0)
            .u64(self.known_at)
            .opt(self.compared_known_at.as_ref(), |w, seq| {
                w.u64(*seq);
            })
            .str(&self.definition_name)
            .u32(self.definition_version)
            .fixed(&self.definition_digest.0)
            .list(&self.tables, |w, table| {
                w.u32(table.unit_id)
                    .str(&table.unit_code)
                    .u8(table.unit_scale)
                    .list(&table.headers, |w, h| {
                        w.str(h);
                    })
                    .list(&table.alignments, |w, a| {
                        w.u8(a.tag());
                    })
                    .list(&table.rows, |w, row| {
                        w.str(&row.line_code)
                            .u8(row.footing.tag())
                            .list(&row.cells, |w, cell| {
                                w.str(cell);
                            });
                    });
            })
            .str(&self.markdown);
        w.finish()
    }

    pub fn digest(&self) -> Result<Oid, EncodeError> {
        Ok(Oid(domain_digest(
            MARKDOWN_IR_FORMAT,
            &[&self.canonical_bytes()?],
        )))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let magic = r.fixed::<{ MARKDOWN_IR_FORMAT.len() }>("markdown_ir.magic")?;
        if magic != MARKDOWN_IR_FORMAT {
            return Err(r.invalid("statement markdown IR header"));
        }
        let book_id = Id128(r.fixed::<16>("book_id")?);
        let branch_id = Id128(r.fixed::<16>("branch_id")?);
        let known_at = r.u64("known_at")?;
        let compared_known_at = r.opt("compared_known_at", |r| r.u64("compared_known_at"))?;
        let definition_name = r
            .str(MAX_DEFINITION_NAME_BYTES, "definition_name")?
            .to_string();
        let definition_version = r.u32("definition_version")?;
        let definition_digest = Oid(r.fixed::<32>("definition_digest")?);
        let table_count = r.count(MAX_IR_TABLES, "tables")?;
        let mut tables = Vec::with_capacity(table_count);
        for _ in 0..table_count {
            let unit_id = r.u32("unit_id")?;
            let unit_code = r.str(MAX_UNIT_CODE_BYTES, "unit_code")?.to_string();
            if unit_code.trim().is_empty() {
                return Err(r.invalid("statement markdown IR unit_code is empty"));
            }
            let unit_scale = r.u8("unit_scale")?;
            if unit_scale > MAX_SCALE {
                return Err(r.invalid("statement markdown IR unit_scale exceeds maximum"));
            }
            let header_count = r.count(MAX_IR_COLS, "headers")?;
            let mut headers = Vec::with_capacity(header_count);
            for _ in 0..header_count {
                headers.push(r.str(MAX_CELL_BYTES, "header")?.to_string());
            }
            let align_count = r.count(MAX_IR_COLS, "alignments")?;
            if align_count != header_count {
                return Err(
                    r.invalid("statement markdown IR alignment count disagrees with header count")
                );
            }
            let mut alignments = Vec::with_capacity(align_count);
            for _ in 0..align_count {
                let tag = r.u8("alignment")?;
                alignments.push(ColumnAlignment::from_tag(tag, &r)?);
            }
            let row_count = r.count(MAX_IR_ROWS, "rows")?;
            let mut rows = Vec::with_capacity(row_count);
            for _ in 0..row_count {
                let line_code = r.str(MAX_LINE_CODE_BYTES, "line_code")?.to_string();
                let footing_tag = r.u8("footing")?;
                let footing = FootingRule::from_tag(footing_tag, &r)?;
                let cell_count = r.count(MAX_IR_COLS, "cells")?;
                if cell_count != header_count {
                    return Err(r.invalid(
                        "statement markdown IR row cell count disagrees with header count",
                    ));
                }
                let mut cells = Vec::with_capacity(cell_count);
                for _ in 0..cell_count {
                    cells.push(r.str(MAX_CELL_BYTES, "cell")?.to_string());
                }
                rows.push(MarkdownRow {
                    line_code,
                    footing,
                    cells,
                });
            }
            tables.push(MarkdownTable {
                unit_id,
                unit_code,
                unit_scale,
                headers,
                alignments,
                rows,
            });
        }
        let markdown = r.str(4 * 1024 * 1024, "markdown")?.to_string();
        r.finish()?;
        Ok(Self {
            book_id,
            branch_id,
            known_at,
            compared_known_at,
            definition_name,
            definition_version,
            definition_digest,
            tables,
            markdown,
        })
    }
}

/// Format an exact `i128` mantissa at `scale` decimal places without floats.
pub fn format_scaled_i128(mantissa: i128, scale: u8) -> Result<String, StatementError> {
    if scale > MAX_SCALE {
        return Err(StatementError::Input(format!(
            "unit scale {scale} exceeds maximum supported decimal scale {MAX_SCALE}"
        )));
    }
    let negative = mantissa < 0;
    let abs: u128 = mantissa.unsigned_abs();
    let sign = if negative { "-" } else { "" };
    if scale == 0 {
        return Ok(format!("{sign}{abs}"));
    }
    let divisor = 10u128.pow(u32::from(scale));
    let (whole, frac) = abs
        .checked_div(divisor)
        .zip(abs.checked_rem(divisor))
        .ok_or_else(|| StatementError::Input(format!("unit scale {scale} has no divisor")))?;
    let width = usize::from(scale);
    Ok(format!("{sign}{whole}.{frac:0width$}"))
}

/// A document uses the source report's actual definition and its digest,
/// including the activated company layout when one was used for the fold.
#[derive(Clone, Copy)]
pub enum StatementRenderDefinition<'a> {
    Builtin(&'a StatementDefinition),
    Custom(&'a CustomStatementDefinition),
}

impl<'a> From<&'a StatementDefinition> for StatementRenderDefinition<'a> {
    fn from(definition: &'a StatementDefinition) -> Self {
        Self::Builtin(definition)
    }
}

impl<'a> From<&'a CustomStatementDefinition> for StatementRenderDefinition<'a> {
    fn from(definition: &'a CustomStatementDefinition) -> Self {
        Self::Custom(definition)
    }
}

impl<'a> StatementRenderDefinition<'a> {
    fn identity(self) -> Result<(&'a str, u32, [u8; 32]), StatementError> {
        match self {
            Self::Builtin(d) => Ok((d.name(), d.version(), d.digest()?)),
            Self::Custom(d) => {
                d.validate()?;
                Ok((&d.name, d.version, d.digest()?.0))
            }
        }
    }

    fn lines(self) -> Vec<(&'a str, &'a str, FootingRule)> {
        match self {
            Self::Builtin(d) => d
                .lines()
                .iter()
                .map(|line| {
                    let check = d.check_lines().contains(&line.code)
                        || matches!(line.code.as_str(), "total_equity" | "net_income");
                    (
                        line.code.as_str(),
                        line.label.as_str(),
                        classify_footing(check, matches!(line.source, LineSource::Formula { .. })),
                    )
                })
                .collect(),
            Self::Custom(d) => d
                .lines
                .iter()
                .map(|line| {
                    (
                        line.code.as_str(),
                        line.label.as_str(),
                        classify_footing(
                            d.check_lines.contains(&line.code),
                            matches!(line.source, CustomLineSource::Formula { .. }),
                        ),
                    )
                })
                .collect(),
        }
    }
}

fn classify_footing(check: bool, formula: bool) -> FootingRule {
    if check {
        FootingRule::Double
    } else if formula {
        FootingRule::Single
    } else {
        FootingRule::None
    }
}

/// A cell as table data: an account name may hold `|` or a line break,
/// which would otherwise split the row and shift every later amount under
/// another column's header. A backslash is escaped too, so a name's own
/// `\|` cannot reopen the delimiter.
fn table_cell(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn render_table_markdown(table: &MarkdownTable) -> String {
    let col_count = table.headers.len();
    let mut widths = vec![3usize; col_count];
    let headers: Vec<String> = table.headers.iter().map(|h| table_cell(h)).collect();
    for (idx, h) in headers.iter().enumerate() {
        widths[idx] = widths[idx].max(h.chars().count());
    }
    let rows: Vec<Vec<String>> = table
        .rows
        .iter()
        .map(|row| row.cells.iter().map(|cell| table_cell(cell)).collect())
        .collect();
    for (row, cells) in table.rows.iter().zip(&rows) {
        for (idx, cell) in cells.iter().enumerate() {
            let extra = match (table.alignments[idx] == ColumnAlignment::Right, row.footing) {
                (true, FootingRule::Double) => 4, // `=== ` prefix or suffix marker
                (true, FootingRule::Single) => 2,
                _ => 0,
            };
            widths[idx] = widths[idx].max(cell.chars().count() + extra);
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "### Unit: {} (id={}, scale={})\n\n",
        table.unit_code, table.unit_id, table.unit_scale
    ));

    // Header row
    out.push('|');
    for (idx, h) in headers.iter().enumerate() {
        let w = widths[idx];
        match table.alignments[idx] {
            ColumnAlignment::Left => out.push_str(&format!(" {h:<w$} |")),
            ColumnAlignment::Right => out.push_str(&format!(" {h:>w$} |")),
        }
    }
    out.push('\n');

    // Alignment rule row
    out.push('|');
    for (idx, align) in table.alignments.iter().enumerate() {
        let w = widths[idx];
        match align {
            ColumnAlignment::Left => {
                out.push(' ');
                out.push(':');
                out.push_str(&"-".repeat(w.saturating_sub(1)));
                out.push_str(" |");
            }
            ColumnAlignment::Right => {
                out.push(' ');
                out.push_str(&"-".repeat(w.saturating_sub(1)));
                out.push(':');
                out.push_str(" |");
            }
        }
    }
    out.push('\n');

    // Data rows with footing indicators
    for (row, cells) in table.rows.iter().zip(&rows) {
        out.push('|');
        for (idx, cell) in cells.iter().enumerate() {
            let w = widths[idx];
            let decorated = match (table.alignments[idx] == ColumnAlignment::Right, row.footing) {
                (true, FootingRule::Double) => format!("=={cell}=="),
                (true, FootingRule::Single) => format!("_{cell}_"),
                _ => cell.clone(),
            };
            match table.alignments[idx] {
                ColumnAlignment::Left => out.push_str(&format!(" {decorated:<w$} |")),
                ColumnAlignment::Right => out.push_str(&format!(" {decorated:>w$} |")),
            }
        }
        out.push('\n');
    }
    out
}

fn validate_unit_specs(
    units: &[UnitFormatSpec],
) -> Result<BTreeMap<u32, &UnitFormatSpec>, StatementError> {
    if units.is_empty() {
        return Err(StatementError::Input(
            "Markdown IR requires at least one unit format specification".into(),
        ));
    }
    let mut map = BTreeMap::new();
    for spec in units {
        if spec.code.trim().is_empty() || spec.code.len() > MAX_UNIT_CODE_BYTES {
            return Err(StatementError::Input(format!(
                "unit format code must be non-empty and at most {MAX_UNIT_CODE_BYTES} bytes"
            )));
        }
        if spec.scale > MAX_SCALE {
            return Err(StatementError::Input(format!(
                "unit `{}` scale {} exceeds {MAX_SCALE}",
                spec.code, spec.scale
            )));
        }
        if map.insert(spec.unit_id, spec).is_some() {
            return Err(StatementError::Input(format!(
                "duplicate unit format specification for unit_id {}",
                spec.unit_id
            )));
        }
    }
    Ok(map)
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Generic labels such as `current` must not hide a report's named periods.
/// A caller already using the exact period list as its label keeps its bytes.
fn column_header(label: &str, periods: &[String]) -> String {
    let scope = periods.join(", ");
    if scope.is_empty() || scope == label {
        label.to_string()
    } else {
        format!("{label} ({scope})")
    }
}

fn statement_amounts<'a>(
    statement: &'a Statement,
    code: &str,
    unit_id: u32,
) -> Result<&'a [i128], StatementError> {
    let line = statement
        .lines
        .iter()
        .find(|line| line.code == code && line.unit_id == unit_id)
        .ok_or_else(|| {
            StatementError::Input(format!("statement missing line `{code}` in unit {unit_id}"))
        })?;
    if line.amounts.len() != statement.columns.len() {
        return Err(StatementError::Input(format!(
            "statement missing primary amount or comparative column count mismatch for line `{code}` in unit {unit_id}"
        )));
    }
    Ok(&line.amounts)
}

/// Build the deterministic Markdown IR for a `Statement` (`fa-9ae`, `fa-cet`).
pub fn render_statement_ir<'a>(
    statement: &Statement,
    definition: impl Into<StatementRenderDefinition<'a>>,
    units: &[UnitFormatSpec],
) -> Result<StatementMarkdownIr, StatementError> {
    let definition = definition.into();
    let (name, version, digest) = definition.identity()?;
    if statement.definition_digest != digest
        || statement.definition_name != name
        || statement.definition_version != version
    {
        return Err(StatementError::Input(
            "statement does not match supplied StatementDefinition".into(),
        ));
    }
    let unit_map = validate_unit_specs(units)?;
    let mut seen_lines = std::collections::BTreeSet::new();
    for line in &statement.lines {
        if !seen_lines.insert((line.code.as_str(), line.unit_id)) {
            return Err(StatementError::Input(format!(
                "statement repeats line `{}` for unit {}",
                line.code, line.unit_id
            )));
        }
    }

    let mut distinct_units: Vec<u32> = statement.lines.iter().map(|l| l.unit_id).collect();
    distinct_units.sort_unstable();
    distinct_units.dedup();
    if distinct_units.len() > MAX_IR_TABLES {
        return Err(StatementError::Input(format!(
            "statement has {} unit tables, exceeding MAX_IR_TABLES ({MAX_IR_TABLES}); narrow the unit scope",
            distinct_units.len()
        )));
    }

    let mut headers = Vec::with_capacity(2 + statement.columns.len());
    headers.push("Code".to_string());
    headers.push("Line".to_string());
    for col in &statement.columns {
        headers.push(column_header(&col.label, &col.periods));
    }
    let mut alignments = vec![ColumnAlignment::Left, ColumnAlignment::Left];
    alignments.extend(std::iter::repeat_n(
        ColumnAlignment::Right,
        statement.columns.len(),
    ));

    let lines = definition.lines();
    let mut tables = Vec::with_capacity(distinct_units.len());
    for unit_id in distinct_units {
        let spec = unit_map.get(&unit_id).ok_or_else(|| {
            StatementError::Input(format!(
                "statement uses unit_id {unit_id} missing from UnitFormatSpec list"
            ))
        })?;
        let mut rows = Vec::with_capacity(lines.len());
        for &(code, label, footing) in &lines {
            let amounts = statement_amounts(statement, code, unit_id)?;
            let mut cells = Vec::with_capacity(2 + amounts.len());
            cells.push(code.to_owned());
            cells.push(label.to_owned());
            for &amount in amounts {
                cells.push(format_scaled_i128(amount, spec.scale)?);
            }
            rows.push(MarkdownRow {
                line_code: code.to_owned(),
                footing,
                cells,
            });
        }
        tables.push(MarkdownTable {
            unit_id,
            unit_code: spec.code.clone(),
            unit_scale: spec.scale,
            headers: headers.clone(),
            alignments: alignments.clone(),
            rows,
        });
    }

    let mut markdown = format!(
        "# Statement: {} (v{})\n\n- Book: `{}`\n- Branch: `{}`\n- Known-At Sequence: `{}`\n- Definition Digest: `{}`\n\n",
        statement.definition_name,
        statement.definition_version,
        statement.book_id.to_hex(),
        statement.branch_id.to_hex(),
        statement.known_at,
        hex_bytes(&statement.definition_digest),
    );
    for (idx, table) in tables.iter().enumerate() {
        if idx > 0 {
            markdown.push('\n');
        }
        markdown.push_str(&render_table_markdown(table));
    }

    Ok(StatementMarkdownIr {
        book_id: statement.book_id,
        branch_id: statement.branch_id,
        known_at: statement.known_at,
        compared_known_at: None,
        definition_name: statement.definition_name.clone(),
        definition_version: statement.definition_version,
        definition_digest: Oid(statement.definition_digest),
        tables,
        markdown,
    })
}

/// Build a deterministic restatement comparison Markdown IR (`as_originally_reported`
/// vs `as_currently_stated`, plan §12.5, `fa-9ae`, `fa-cet`).
pub fn render_restatement_diff_ir<'a>(
    originally_reported: &Statement,
    currently_stated: &Statement,
    definition: impl Into<StatementRenderDefinition<'a>>,
    units: &[UnitFormatSpec],
) -> Result<StatementMarkdownIr, StatementError> {
    if originally_reported.book_id != currently_stated.book_id
        || originally_reported.branch_id != currently_stated.branch_id
    {
        return Err(StatementError::Input(
            "restatement diff requires both statements to belong to the same book and branch"
                .into(),
        ));
    }
    let definition = definition.into();
    let (name, version, digest) = definition.identity()?;
    if originally_reported.definition_digest != digest
        || currently_stated.definition_digest != digest
        || originally_reported.definition_name != name
        || currently_stated.definition_name != name
        || originally_reported.definition_version != version
        || currently_stated.definition_version != version
    {
        return Err(StatementError::Input(
            "restatement diff requires both statements to share the same StatementDefinition"
                .into(),
        ));
    }
    if originally_reported.known_at > currently_stated.known_at {
        return Err(StatementError::Input(format!(
            "originally_reported known_at ({}) cannot exceed currently_stated known_at ({})",
            originally_reported.known_at, currently_stated.known_at
        )));
    }
    let columns = &originally_reported.columns;
    if columns.is_empty() || columns.len() != currently_stated.columns.len() {
        return Err(StatementError::Input(
            "restatement diff requires the same non-empty column set".into(),
        ));
    }
    for (before, after) in columns.iter().zip(&currently_stated.columns) {
        if before.label != after.label || before.periods != after.periods {
            return Err(StatementError::Input(
                "restatement diff columns must identify the same period set".into(),
            ));
        }
        if before.effective_from != after.effective_from
            || before.effective_through != after.effective_through
        {
            return Err(StatementError::Input(
                "restatement diff columns must cover the same effective bounds".into(),
            ));
        }
    }

    let unit_map = validate_unit_specs(units)?;
    for (side, stmt) in [
        ("originally_reported", originally_reported),
        ("currently_stated", currently_stated),
    ] {
        let mut seen = std::collections::BTreeSet::new();
        for line in &stmt.lines {
            if !seen.insert((line.code.as_str(), line.unit_id)) {
                return Err(StatementError::Input(format!(
                    "{side} repeats line `{}` for unit {}",
                    line.code, line.unit_id
                )));
            }
        }
    }
    let mut distinct_units: Vec<u32> = originally_reported
        .lines
        .iter()
        .chain(currently_stated.lines.iter())
        .map(|l| l.unit_id)
        .collect();
    distinct_units.sort_unstable();
    distinct_units.dedup();
    if distinct_units.len() > MAX_IR_TABLES {
        return Err(StatementError::Input(format!(
            "restatement diff has {} unit tables, exceeding MAX_IR_TABLES ({MAX_IR_TABLES}); narrow the unit scope",
            distinct_units.len()
        )));
    }

    // A separate period column keeps comparative exhibits within the document
    // width and column bounds even at the full certified selection size.
    let comparative = columns.len() > 1;
    let header_periods = if comparative {
        &[][..]
    } else {
        columns[0].periods.as_slice()
    };
    let mut headers = vec![
        "Code".to_string(),
        "Line".to_string(),
        column_header(
            &format!(
                "As Originally Reported (seq {})",
                originally_reported.known_at
            ),
            header_periods,
        ),
        column_header(
            &format!("As Currently Stated (seq {})", currently_stated.known_at),
            header_periods,
        ),
        "Restatement Delta".to_string(),
    ];
    let mut alignments = vec![
        ColumnAlignment::Left,
        ColumnAlignment::Left,
        ColumnAlignment::Right,
        ColumnAlignment::Right,
        ColumnAlignment::Right,
    ];
    if comparative {
        headers.insert(2, "Reporting period".into());
        alignments.insert(2, ColumnAlignment::Left);
    }

    let lines = definition.lines();
    // A unit registered after the original report has no line there: it was
    // reported as nothing, so it is compared from zero, as `StatementDiff`
    // compares it (fa-caud). A unit the original reported must have every
    // line on both sides.
    let zeros = vec![0_i128; columns.len()];
    let mut tables = Vec::with_capacity(distinct_units.len());
    for unit_id in distinct_units {
        let spec = unit_map.get(&unit_id).ok_or_else(|| {
            StatementError::Input(format!(
                "statement uses unit_id {unit_id} missing from UnitFormatSpec list"
            ))
        })?;
        let registered_later = !originally_reported
            .lines
            .iter()
            .any(|line| line.unit_id == unit_id);
        let mut rows = Vec::with_capacity(lines.len() * columns.len());
        for &(code, label, footing) in &lines {
            let before = if registered_later {
                &zeros[..]
            } else {
                statement_amounts(originally_reported, code, unit_id)?
            };
            let after = statement_amounts(currently_stated, code, unit_id)?;
            for ((column, &orig_amt), &curr_amt) in columns.iter().zip(before).zip(after) {
                let delta =
                    curr_amt
                        .checked_sub(orig_amt)
                        .ok_or_else(|| StatementError::Overflow {
                            line: code.to_owned(),
                            column: column.label.clone(),
                            unit_id,
                        })?;
                let mut cells = vec![code.to_owned(), label.to_owned()];
                if comparative {
                    cells.push(column_header(&column.label, &column.periods));
                }
                cells.extend([
                    format_scaled_i128(orig_amt, spec.scale)?,
                    format_scaled_i128(curr_amt, spec.scale)?,
                    format_scaled_i128(delta, spec.scale)?,
                ]);
                rows.push(MarkdownRow {
                    line_code: code.to_owned(),
                    footing,
                    cells,
                });
            }
        }
        tables.push(MarkdownTable {
            unit_id,
            unit_code: spec.code.clone(),
            unit_scale: spec.scale,
            headers: headers.clone(),
            alignments: alignments.clone(),
            rows,
        });
    }

    let mut markdown = format!(
        "# Restatement Diff: {} (v{})\n\n- Book: `{}`\n- Branch: `{}`\n- Originally Reported Sequence: `{}`\n- Currently Stated Sequence: `{}`\n- Definition Digest: `{}`\n\n",
        currently_stated.definition_name,
        currently_stated.definition_version,
        currently_stated.book_id.to_hex(),
        currently_stated.branch_id.to_hex(),
        originally_reported.known_at,
        currently_stated.known_at,
        hex_bytes(&currently_stated.definition_digest),
    );
    for (idx, table) in tables.iter().enumerate() {
        if idx > 0 {
            markdown.push('\n');
        }
        markdown.push_str(&render_table_markdown(table));
    }

    Ok(StatementMarkdownIr {
        book_id: currently_stated.book_id,
        branch_id: currently_stated.branch_id,
        known_at: currently_stated.known_at,
        compared_known_at: Some(originally_reported.known_at),
        definition_name: currently_stated.definition_name.clone(),
        definition_version: currently_stated.definition_version,
        definition_digest: Oid(currently_stated.definition_digest),
        tables,
        markdown,
    })
}

/// One account row in a Trial Balance or Period Activity fold (`fa-cet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialBalanceIrRow {
    pub account_code: String,
    pub account_name: String,
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
}

/// Input fold for building a deterministic Trial Balance or Period Activity Markdown IR (`fa-cet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialBalanceIrInput {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    pub effective_label: String,
    pub activity_only: bool,
    pub rows: Vec<TrialBalanceIrRow>,
}

/// Build a deterministic Markdown IR for a Trial Balance or Period Activity fold (`fa-cet`).
pub fn render_trial_balance_ir(
    input: &TrialBalanceIrInput,
    units: &[UnitFormatSpec],
) -> Result<StatementMarkdownIr, StatementError> {
    let unit_map = validate_unit_specs(units)?;
    let mut distinct_units: Vec<u32> = input.rows.iter().map(|r| r.unit_id).collect();
    distinct_units.sort_unstable();
    distinct_units.dedup();
    if distinct_units.is_empty() {
        let first = units.first().ok_or_else(|| {
            StatementError::Input(
                "a trial balance without rows needs one unit to present its empty table".into(),
            )
        })?;
        distinct_units.push(first.unit_id);
    }
    if distinct_units.len() > MAX_IR_TABLES {
        return Err(StatementError::Input(format!(
            "trial balance has {} unit tables, exceeding MAX_IR_TABLES ({MAX_IR_TABLES}); narrow the unit scope",
            distinct_units.len()
        )));
    }

    let definition_name = if input.activity_only {
        "period-activity".to_string()
    } else {
        "trial-balance".to_string()
    };
    let definition_digest = Oid(domain_digest(
        b"fa:markdown-ir-def:v1",
        &[definition_name.as_bytes(), input.effective_label.as_bytes()],
    ));

    let headers = vec![
        "Account".to_string(),
        "Name".to_string(),
        "Debits".to_string(),
        "Credits".to_string(),
        "Net (Dr - Cr)".to_string(),
    ];
    let alignments = vec![
        ColumnAlignment::Left,
        ColumnAlignment::Left,
        ColumnAlignment::Right,
        ColumnAlignment::Right,
        ColumnAlignment::Right,
    ];

    let mut tables = Vec::with_capacity(distinct_units.len());
    for unit_id in distinct_units {
        let spec = unit_map.get(&unit_id).ok_or_else(|| {
            StatementError::Input(format!(
                "trial balance uses unit_id {unit_id} missing from UnitFormatSpec list"
            ))
        })?;
        let mut unit_rows: Vec<&TrialBalanceIrRow> =
            input.rows.iter().filter(|r| r.unit_id == unit_id).collect();
        unit_rows.sort_by(|a, b| a.account_code.cmp(&b.account_code));
        let total_rows = unit_rows.len().saturating_add(1);
        if total_rows > MAX_IR_ROWS {
            return Err(StatementError::Input(format!(
                "trial balance table for unit `{}` has {total_rows} rows (including total), exceeding MAX_IR_ROWS ({MAX_IR_ROWS}); narrow the account or period scope",
                spec.code
            )));
        }

        let mut rows = Vec::with_capacity(total_rows);
        let mut total_debits: i128 = 0;
        let mut total_credits: i128 = 0;

        for r in unit_rows {
            total_debits =
                total_debits
                    .checked_add(r.debits)
                    .ok_or_else(|| StatementError::Overflow {
                        line: r.account_code.clone(),
                        column: "Debits".into(),
                        unit_id,
                    })?;
            total_credits =
                total_credits
                    .checked_add(r.credits)
                    .ok_or_else(|| StatementError::Overflow {
                        line: r.account_code.clone(),
                        column: "Credits".into(),
                        unit_id,
                    })?;
            let net = r
                .debits
                .checked_sub(r.credits)
                .ok_or_else(|| StatementError::Overflow {
                    line: r.account_code.clone(),
                    column: "Net (Dr - Cr)".into(),
                    unit_id,
                })?;
            rows.push(MarkdownRow {
                line_code: r.account_code.clone(),
                footing: FootingRule::None,
                cells: vec![
                    r.account_code.clone(),
                    r.account_name.clone(),
                    format_scaled_i128(r.debits, spec.scale)?,
                    format_scaled_i128(r.credits, spec.scale)?,
                    format_scaled_i128(net, spec.scale)?,
                ],
            });
        }

        let total_net =
            total_debits
                .checked_sub(total_credits)
                .ok_or_else(|| StatementError::Overflow {
                    line: "total_trial_balance".into(),
                    column: "Net (Dr - Cr)".into(),
                    unit_id,
                })?;
        rows.push(MarkdownRow {
            line_code: "total_trial_balance".to_string(),
            footing: FootingRule::Double,
            cells: vec![
                "TOTAL".to_string(),
                "Trial Balance Total".to_string(),
                format_scaled_i128(total_debits, spec.scale)?,
                format_scaled_i128(total_credits, spec.scale)?,
                format_scaled_i128(total_net, spec.scale)?,
            ],
        });

        tables.push(MarkdownTable {
            unit_id,
            unit_code: spec.code.clone(),
            unit_scale: spec.scale,
            headers: headers.clone(),
            alignments: alignments.clone(),
            rows,
        });
    }

    let mut markdown = format!(
        "# Statement: {} (v1)\n\n- Book: `{}`\n- Branch: `{}`\n- Known-At Sequence: `{}`\n- Effective: `{}`\n- Definition Digest: `{}`\n\n",
        definition_name,
        input.book_id.to_hex(),
        input.branch_id.to_hex(),
        input.known_at,
        input.effective_label,
        hex_bytes(&definition_digest.0),
    );
    for (idx, table) in tables.iter().enumerate() {
        if idx > 0 {
            markdown.push('\n');
        }
        markdown.push_str(&render_table_markdown(table));
    }

    Ok(StatementMarkdownIr {
        book_id: input.book_id,
        branch_id: input.branch_id,
        known_at: input.known_at,
        compared_known_at: None,
        definition_name,
        definition_version: 1,
        definition_digest,
        tables,
        markdown,
    })
}

/// One posting leg in an Account Register fold (`fa-cet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterIrRow {
    pub recorded_at: u64,
    pub effective_date: String,
    pub entry_vid_hex: String,
    pub description: String,
    pub debit: i128,
    pub credit: i128,
}

/// Input fold for building a deterministic Account Register Markdown IR (`fa-cet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterIrInput {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    pub account_code: String,
    pub account_name: String,
    pub unit_id: u32,
    pub opening_balance: i128,
    pub rows: Vec<RegisterIrRow>,
}

/// Build a deterministic Markdown IR for an Account Register fold (`fa-cet`).
pub fn render_register_ir(
    input: &RegisterIrInput,
    units: &[UnitFormatSpec],
) -> Result<StatementMarkdownIr, StatementError> {
    let unit_map = validate_unit_specs(units)?;
    let spec = unit_map.get(&input.unit_id).ok_or_else(|| {
        StatementError::Input(format!(
            "register uses unit_id {} missing from UnitFormatSpec list",
            input.unit_id
        ))
    })?;

    let definition_name = format!("register:{}", input.account_code);
    let definition_digest = Oid(domain_digest(
        b"fa:markdown-ir-def:v1",
        &[definition_name.as_bytes(), input.account_name.as_bytes()],
    ));

    let headers = vec![
        "Entry / Date".to_string(),
        "Description".to_string(),
        "Debit".to_string(),
        "Credit".to_string(),
        "Running Balance".to_string(),
    ];
    let alignments = vec![
        ColumnAlignment::Left,
        ColumnAlignment::Left,
        ColumnAlignment::Right,
        ColumnAlignment::Right,
        ColumnAlignment::Right,
    ];

    let total_rows = input.rows.len().saturating_add(2);
    if total_rows > MAX_IR_ROWS {
        return Err(StatementError::Input(format!(
            "register table for account `{}` has {total_rows} rows (including opening and closing), exceeding MAX_IR_ROWS ({MAX_IR_ROWS}); narrow the date range or stream with `--stream`",
            input.account_code
        )));
    }

    let mut rows = Vec::with_capacity(total_rows);
    let mut running = input.opening_balance;
    rows.push(MarkdownRow {
        line_code: "opening_balance".to_string(),
        footing: FootingRule::Single,
        cells: vec![
            "OPENING".to_string(),
            format!("Opening balance ({})", input.account_name),
            format_scaled_i128(0, spec.scale)?,
            format_scaled_i128(0, spec.scale)?,
            format_scaled_i128(running, spec.scale)?,
        ],
    });

    let mut total_debits: i128 = 0;
    let mut total_credits: i128 = 0;
    for (idx, r) in input.rows.iter().enumerate() {
        total_debits =
            total_debits
                .checked_add(r.debit)
                .ok_or_else(|| StatementError::Overflow {
                    line: format!("row_{idx}"),
                    column: "Debit".into(),
                    unit_id: input.unit_id,
                })?;
        total_credits =
            total_credits
                .checked_add(r.credit)
                .ok_or_else(|| StatementError::Overflow {
                    line: format!("row_{idx}"),
                    column: "Credit".into(),
                    unit_id: input.unit_id,
                })?;
        let delta = r
            .debit
            .checked_sub(r.credit)
            .ok_or_else(|| StatementError::Overflow {
                line: format!("row_{idx}"),
                column: "Running Balance".into(),
                unit_id: input.unit_id,
            })?;
        running = running
            .checked_add(delta)
            .ok_or_else(|| StatementError::Overflow {
                line: format!("row_{idx}"),
                column: "Running Balance".into(),
                unit_id: input.unit_id,
            })?;
        rows.push(MarkdownRow {
            line_code: format!("leg_{}_{}", r.recorded_at, idx),
            footing: FootingRule::None,
            cells: vec![
                format!("{} (seq {})", r.effective_date, r.recorded_at),
                format!("{} [{}]", r.description, r.entry_vid_hex),
                format_scaled_i128(r.debit, spec.scale)?,
                format_scaled_i128(r.credit, spec.scale)?,
                format_scaled_i128(running, spec.scale)?,
            ],
        });
    }

    rows.push(MarkdownRow {
        line_code: "closing_balance".to_string(),
        footing: FootingRule::Double,
        cells: vec![
            "CLOSING".to_string(),
            format!("Closing balance ({})", input.account_name),
            format_scaled_i128(total_debits, spec.scale)?,
            format_scaled_i128(total_credits, spec.scale)?,
            format_scaled_i128(running, spec.scale)?,
        ],
    });

    let table = MarkdownTable {
        unit_id: input.unit_id,
        unit_code: spec.code.clone(),
        unit_scale: spec.scale,
        headers,
        alignments,
        rows,
    };
    let markdown = format!(
        "# Statement: {} (v1)\n\n- Book: `{}`\n- Branch: `{}`\n- Known-At Sequence: `{}`\n- Account: `{} ({})`\n- Definition Digest: `{}`\n\n{}",
        definition_name,
        input.book_id.to_hex(),
        input.branch_id.to_hex(),
        input.known_at,
        input.account_code,
        input.account_name,
        hex_bytes(&definition_digest.0),
        render_table_markdown(&table),
    );

    Ok(StatementMarkdownIr {
        book_id: input.book_id,
        branch_id: input.branch_id,
        known_at: input.known_at,
        compared_known_at: None,
        definition_name,
        definition_version: 1,
        definition_digest,
        tables: vec![table],
        markdown,
    })
}

/// One open item in an Open Items fold (`fa-cet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenItemIrRow {
    pub item_vid_hex: String,
    pub effective_date: String,
    pub counterparty_or_memo: String,
    pub original_amount: i128,
    pub settled_amount: i128,
    pub open_amount: i128,
}

/// Input fold for building a deterministic Open Items Markdown IR (`fa-cet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenItemsIrInput {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    pub account_code: String,
    pub account_name: String,
    pub unit_id: u32,
    pub items: Vec<OpenItemIrRow>,
}

/// Build a deterministic Markdown IR for an Open Items fold (`fa-cet`).
pub fn render_open_items_ir(
    input: &OpenItemsIrInput,
    units: &[UnitFormatSpec],
) -> Result<StatementMarkdownIr, StatementError> {
    let unit_map = validate_unit_specs(units)?;
    let spec = unit_map.get(&input.unit_id).ok_or_else(|| {
        StatementError::Input(format!(
            "open items uses unit_id {} missing from UnitFormatSpec list",
            input.unit_id
        ))
    })?;

    let definition_name = format!("open-items:{}", input.account_code);
    let definition_digest = Oid(domain_digest(
        b"fa:markdown-ir-def:v1",
        &[definition_name.as_bytes(), input.account_name.as_bytes()],
    ));

    let headers = vec![
        "Item / Date".to_string(),
        "Counterparty / Memo".to_string(),
        "Original".to_string(),
        "Settled".to_string(),
        "Open Balance".to_string(),
    ];
    let alignments = vec![
        ColumnAlignment::Left,
        ColumnAlignment::Left,
        ColumnAlignment::Right,
        ColumnAlignment::Right,
        ColumnAlignment::Right,
    ];

    let total_rows = input.items.len().saturating_add(1);
    if total_rows > MAX_IR_ROWS {
        return Err(StatementError::Input(format!(
            "open-items table for account `{}` has {total_rows} rows (including total), exceeding MAX_IR_ROWS ({MAX_IR_ROWS}); narrow the account or date scope",
            input.account_code
        )));
    }

    let mut rows = Vec::with_capacity(total_rows);
    let mut total_orig: i128 = 0;
    let mut total_settled: i128 = 0;
    let mut total_open: i128 = 0;

    for (idx, item) in input.items.iter().enumerate() {
        let expected_open = item
            .original_amount
            .checked_sub(item.settled_amount)
            .ok_or_else(|| StatementError::Overflow {
                line: item.item_vid_hex.clone(),
                column: "Open Balance".into(),
                unit_id: input.unit_id,
            })?;
        if expected_open != item.open_amount {
            return Err(StatementError::Input(format!(
                "open item `{}` open_amount ({}) != original ({}) - settled ({})",
                item.item_vid_hex, item.open_amount, item.original_amount, item.settled_amount
            )));
        }
        total_orig = total_orig
            .checked_add(item.original_amount)
            .ok_or_else(|| StatementError::Overflow {
                line: item.item_vid_hex.clone(),
                column: "Original".into(),
                unit_id: input.unit_id,
            })?;
        total_settled = total_settled
            .checked_add(item.settled_amount)
            .ok_or_else(|| StatementError::Overflow {
                line: item.item_vid_hex.clone(),
                column: "Settled".into(),
                unit_id: input.unit_id,
            })?;
        total_open =
            total_open
                .checked_add(item.open_amount)
                .ok_or_else(|| StatementError::Overflow {
                    line: item.item_vid_hex.clone(),
                    column: "Open Balance".into(),
                    unit_id: input.unit_id,
                })?;
        rows.push(MarkdownRow {
            line_code: format!("item_{idx}_{}", item.item_vid_hex),
            footing: FootingRule::None,
            cells: vec![
                format!("{} ({})", item.effective_date, item.item_vid_hex),
                item.counterparty_or_memo.clone(),
                format_scaled_i128(item.original_amount, spec.scale)?,
                format_scaled_i128(item.settled_amount, spec.scale)?,
                format_scaled_i128(item.open_amount, spec.scale)?,
            ],
        });
    }

    rows.push(MarkdownRow {
        line_code: "total_open_items".to_string(),
        footing: FootingRule::Double,
        cells: vec![
            "TOTAL".to_string(),
            format!("Total Open Items ({})", input.account_code),
            format_scaled_i128(total_orig, spec.scale)?,
            format_scaled_i128(total_settled, spec.scale)?,
            format_scaled_i128(total_open, spec.scale)?,
        ],
    });

    let table = MarkdownTable {
        unit_id: input.unit_id,
        unit_code: spec.code.clone(),
        unit_scale: spec.scale,
        headers,
        alignments,
        rows,
    };
    let markdown = format!(
        "# Statement: {} (v1)\n\n- Book: `{}`\n- Branch: `{}`\n- Known-At Sequence: `{}`\n- Account: `{} ({})`\n- Definition Digest: `{}`\n\n{}",
        definition_name,
        input.book_id.to_hex(),
        input.branch_id.to_hex(),
        input.known_at,
        input.account_code,
        input.account_name,
        hex_bytes(&definition_digest.0),
        render_table_markdown(&table),
    );

    Ok(StatementMarkdownIr {
        book_id: input.book_id,
        branch_id: input.branch_id,
        known_at: input.known_at,
        compared_known_at: None,
        definition_name,
        definition_version: 1,
        definition_digest,
        tables: vec![table],
        markdown,
    })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // fixtures with small literal amounts
mod tests {
    use super::*;
    use crate::{Account, AccountBalance, ColumnInput, StatementInput, evaluate};
    use fa_time::DateDay;

    fn sample_statement(
        known_at: u64,
        revenue_cents: i128,
        expense_cents: i128,
    ) -> (StatementDefinition, Statement) {
        let def = StatementDefinition::embedded("balance-sheet").unwrap();
        let net_cash = 100_000 + revenue_cents - expense_cents;
        let input = StatementInput {
            book_id: Id128([0x44; 16]),
            branch_id: Id128::TRUNK,
            known_at,
            accounts: vec![
                Account {
                    id: 1,
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: 1,
                    is_leaf: true,
                },
                Account {
                    id: 2,
                    code: "2000".into(),
                    name: "Payables".into(),
                    account_type: 2,
                    is_leaf: true,
                },
                Account {
                    id: 3,
                    code: "3000".into(),
                    name: "Equity".into(),
                    account_type: 3,
                    is_leaf: true,
                },
                Account {
                    id: 4,
                    code: "4000".into(),
                    name: "Revenue".into(),
                    account_type: 4,
                    is_leaf: true,
                },
                Account {
                    id: 5,
                    code: "5000".into(),
                    name: "Expense".into(),
                    account_type: 5,
                    is_leaf: true,
                },
            ],
            units: vec![1],
            columns: vec![ColumnInput {
                label: "FY2026-P03".into(),
                periods: vec!["FY2026-P03".into()],
                effective_from: None,
                effective_through: DateDay(90),
                balances: vec![
                    AccountBalance {
                        account_id: 1,
                        unit_id: 1,
                        debits: net_cash,
                        credits: 0,
                    },
                    AccountBalance {
                        account_id: 3,
                        unit_id: 1,
                        debits: 0,
                        credits: 100_000,
                    },
                    AccountBalance {
                        account_id: 4,
                        unit_id: 1,
                        debits: 0,
                        credits: revenue_cents,
                    },
                    AccountBalance {
                        account_id: 5,
                        unit_id: 1,
                        debits: expense_cents,
                        credits: 0,
                    },
                ],
            }],
        };
        let stmt = evaluate(&def, &input).unwrap();
        (def, stmt)
    }

    /// fa-r8zg.32: whoever gets the printed statement must learn that the firm
    /// also recorded hours, in every format, and nothing else may change.
    #[test]
    fn a_printed_statement_names_the_quantities_it_leaves_out() {
        let (def, mut statement) = sample_statement(9, 40_000, 10_000);
        let spec = |unit_id, code: &str, scale| UnitFormatSpec {
            unit_id,
            code: code.into(),
            scale,
        };
        let hours = [spec(11, "HOUR", 2)];
        let plain = render_statement_ir(&statement, &def, &[spec(1, "USD", 2)]).unwrap();
        for nothing in [None, Some(Vec::new())] {
            statement.excluded_quantity_units = nothing;
            assert_eq!(
                plain
                    .clone()
                    .with_left_out_quantities(&statement, &[])
                    .unwrap()
                    .canonical_bytes()
                    .unwrap(),
                plain.canonical_bytes().unwrap()
            );
        }
        let left_out = |column: &str| crate::ExcludedQuantityUnit {
            column: column.into(),
            unit: "HOUR".into(),
            legs: 12,
        };
        statement.excluded_quantity_units = Some(vec![left_out("FY2026-P03")]);
        let named = plain
            .clone()
            .with_left_out_quantities(&statement, &hours)
            .unwrap();
        assert_eq!(named.tables[0], plain.tables[0]);
        assert_eq!(named.tables.len(), 2);
        assert_eq!(
            named.tables[1].rows[0].cells,
            [
                "not_included",
                "Posting lines not included: no value in USD",
                "12"
            ]
        );
        assert_eq!(
            StatementMarkdownIr::decode(&named.canonical_bytes().unwrap()).unwrap(),
            named
        );
        for document in [
            named.markdown.clone(),
            String::from_utf8(crate::render::render_html(&named, 0).unwrap()).unwrap(),
            String::from_utf8(crate::render::render_svg(&named, 0).unwrap()).unwrap(),
        ] {
            assert!(document.contains("Unit: HOUR"), "{document}");
            assert!(
                document.contains("Posting lines not included: no value in USD"),
                "{document}"
            );
        }
        crate::render::render_pdf(&named, 0).unwrap();

        // A unit without its format, or a column the statement does not have,
        // must not print as if nothing had been left out.
        for (column, units) in [
            ("FY2026-P03", vec![spec(10, "SHARE", 6)]),
            ("FY2026-P04", hours.to_vec()),
        ] {
            statement.excluded_quantity_units = Some(vec![left_out(column)]);
            assert!(
                plain
                    .clone()
                    .with_left_out_quantities(&statement, &units)
                    .is_err(),
                "{column}"
            );
        }
    }

    #[test]
    fn generic_column_headers_disclose_periods_and_keep_rounded_scope() {
        use crate::custom::{
            CustomStatementDefinition, PresentationRoundingSpec, apply_presentation_rounding,
        };
        use fa_money::RoundingLaw;

        let (definition, mut statement) = sample_statement(10, 19_060, 3_540);
        statement.columns[0].label = "current".into();
        let source_bytes = statement.canonical_bytes().unwrap();
        let units = [UnitFormatSpec {
            unit_id: 1,
            code: "USD".into(),
            scale: 2,
        }];
        let exact = render_statement_ir(&statement, &definition, &units).unwrap();
        assert_eq!(exact.tables[0].headers[2], "current (FY2026-P03)");
        assert!(exact.markdown.contains("current (FY2026-P03)"));
        let mut other = statement.clone();
        other.columns[0].periods = vec!["FY2026-P02".into()];
        let other_ir = render_statement_ir(&other, &definition, &units).unwrap();
        assert_eq!(other_ir.tables[0].headers[2], "current (FY2026-P02)");
        assert_ne!(exact.digest().unwrap(), other_ir.digest().unwrap());
        assert_eq!(exact.tables[0].rows, other_ir.tables[0].rows);

        let presented = apply_presentation_rounding(
            &statement,
            &CustomStatementDefinition::from_builtin(&definition),
            &PresentationRoundingSpec {
                rounding_law: RoundingLaw::HalfEven,
                scale_reduction_digits: 2,
                residual_line_code: "presentation_rounding".into(),
                residual_line_label: "Presentation rounding".into(),
            },
        )
        .unwrap();
        let rounded = exact
            .clone()
            .with_presentation(std::slice::from_ref(&presented))
            .unwrap();
        assert_eq!(rounded.tables[0].headers, exact.tables[0].headers);
        let mut wrong = presented;
        wrong.columns[0].periods = vec!["FY2026-P02".into()];
        assert!(exact.with_presentation(&[wrong]).is_err());
        assert_eq!(statement.canonical_bytes().unwrap(), source_bytes);
    }

    #[test]
    fn statement_ir_refuses_contradictory_definition_identity() {
        let (definition, statement) = sample_statement(10, 19_060, 3_540);
        let units = [UnitFormatSpec {
            unit_id: 1,
            code: "USD".into(),
            scale: 2,
        }];
        let valid = render_statement_ir(&statement, &definition, &units).unwrap();
        assert_eq!(valid.definition_name, definition.name());
        assert_eq!(valid.definition_version, definition.version());
        assert_eq!(valid.definition_digest.0, definition.digest().unwrap());

        for field in ["name", "version", "digest"] {
            let mut changed = statement.clone();
            match field {
                "name" => changed.definition_name = "unrelated-statement".into(),
                "version" => changed.definition_version = 0,
                "digest" => changed.definition_digest = [0; 32],
                _ => unreachable!(),
            }
            let error = render_statement_ir(&changed, &definition, &units).unwrap_err();
            assert!(
                error.to_string().contains("StatementDefinition"),
                "{field}: {error}"
            );
        }
    }

    #[test]
    fn activated_layout_exhibits_retain_company_labels_footings_and_identity() {
        use crate::custom::{CustomStatementDefinition, evaluate_custom};

        let builtin = StatementDefinition::embedded("balance-sheet").unwrap();
        let mut layout = CustomStatementDefinition::from_builtin(&builtin);
        layout.name = "company-position".into();
        layout.version = 3;
        layout.lines[0].label = "Operating | assets".into();
        let mut input = StatementInput {
            book_id: Id128([4; 16]),
            branch_id: Id128::TRUNK,
            known_at: 10,
            accounts: vec![],
            units: vec![1],
            columns: vec![ColumnInput {
                label: "current".into(),
                periods: vec!["FY2026-P03".into()],
                effective_from: None,
                effective_through: DateDay(90),
                balances: vec![],
            }],
        };
        let before = evaluate_custom(&layout, &input).unwrap();
        input.known_at = 20;
        let after = evaluate_custom(&layout, &input).unwrap();
        let units = [UnitFormatSpec {
            unit_id: 1,
            code: "USD".into(),
            scale: 2,
        }];
        let snapshot = render_statement_ir(&before, &layout, &units).unwrap();
        let comparison = render_restatement_diff_ir(&before, &after, &layout, &units).unwrap();
        for ir in [snapshot, comparison] {
            assert_eq!(ir.definition_digest, layout.digest().unwrap());
            assert_eq!(ir.definition_version, 3);
            assert!(ir.markdown.contains("Operating \\| assets"));
            assert!(
                ir.tables[0]
                    .rows
                    .iter()
                    .any(|row| layout.check_lines.contains(&row.line_code)
                        && row.footing == FootingRule::Double)
            );
        }
        let mut next = layout;
        next.lines[0].label.push_str(" (revised)");
        assert!(render_statement_ir(&before, &next, &units).is_err());
        assert!(render_restatement_diff_ir(&before, &after, &builtin, &units).is_err());
    }

    #[test]
    fn restatement_ir_refuses_contradictory_definition_identity_on_either_side() {
        let (definition, original) = sample_statement(10, 19_060, 3_540);
        let (_, restated) = sample_statement(25, 19_060, 4_000);
        let units = [UnitFormatSpec {
            unit_id: 1,
            code: "USD".into(),
            scale: 2,
        }];
        let valid = render_restatement_diff_ir(&original, &restated, &definition, &units).unwrap();
        assert_eq!(valid.definition_name, definition.name());
        assert_eq!(valid.definition_version, definition.version());
        assert_eq!(valid.definition_digest.0, definition.digest().unwrap());

        for change_original in [false, true] {
            for field in ["name", "version", "digest"] {
                let mut before = original.clone();
                let mut after = restated.clone();
                let changed = if change_original {
                    &mut before
                } else {
                    &mut after
                };
                match field {
                    "name" => changed.definition_name = "unrelated-statement".into(),
                    "version" => changed.definition_version = 0,
                    "digest" => changed.definition_digest = [0; 32],
                    _ => unreachable!(),
                }
                let error =
                    render_restatement_diff_ir(&before, &after, &definition, &units).unwrap_err();
                assert!(
                    error.to_string().contains("StatementDefinition"),
                    "{field}, original={change_original}: {error}"
                );
            }
        }
    }

    #[test]
    fn restatement_diff_refuses_different_effective_bounds() {
        let (definition, original) = sample_statement(10, 19_060, 3_540);
        let (_, restated) = sample_statement(25, 19_060, 4_000);
        let units = [UnitFormatSpec {
            unit_id: 1,
            code: "USD".into(),
            scale: 2,
        }];
        render_restatement_diff_ir(&original, &restated, &definition, &units).unwrap();
        for change_start in [false, true] {
            let mut changed = restated.clone();
            if change_start {
                changed.columns[0].effective_from = Some(DateDay(1));
            } else {
                changed.columns[0].effective_through = DateDay(91);
            }
            let error =
                render_restatement_diff_ir(&original, &changed, &definition, &units).unwrap_err();
            assert!(
                error.to_string().contains("same effective bounds"),
                "{error}"
            );
        }
    }

    #[test]
    fn restatement_exhibits_show_changes_confined_to_a_comparative_period() {
        let (def, mut before) = sample_statement(10, 50_025, 12_005);
        let mut after = before.clone();
        after.known_at = 25;
        let (_, prior) = sample_statement(10, 20_000, 4_000);
        let (_, corrected_prior) = sample_statement(25, 20_000, 4_650);
        for (statement, comparative) in [(&mut before, prior), (&mut after, corrected_prior)] {
            let mut column = comparative.columns[0].clone();
            column.label = "comparative".into();
            column.periods = vec!["FY2026-P02".into()];
            column.effective_through = DateDay(59);
            statement.columns.push(column);
            for (line, comparative_line) in statement.lines.iter_mut().zip(comparative.lines) {
                line.amounts.push(comparative_line.amounts[0]);
            }
        }
        let units = [UnitFormatSpec {
            unit_id: 1,
            code: "USD".into(),
            scale: 2,
        }];
        let diff = render_restatement_diff_ir(&before, &after, &def, &units).unwrap();
        let rows: Vec<_> = diff.tables[0]
            .rows
            .iter()
            .filter(|r| r.line_code == "unclosed_earnings")
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].cells[2..],
            ["FY2026-P03", "380.20", "380.20", "0.00"]
        );
        assert_eq!(
            rows[1].cells[2..],
            ["comparative (FY2026-P02)", "160.00", "153.50", "-6.50"]
        );
        assert_eq!(
            StatementMarkdownIr::decode(&diff.canonical_bytes().unwrap()).unwrap(),
            diff
        );
        let html = String::from_utf8(crate::render::render_html(&diff, 0).unwrap()).unwrap();
        assert!(html.contains(
            "class=\"footing-single delta-nonzero\"><td class=\"align-left\">unclosed_earnings"
        ));
        let original_ir = render_statement_ir(&before, &def, &units).unwrap();
        let mut restated_ir = render_statement_ir(&after, &def, &units).unwrap();
        let html = String::from_utf8(
            crate::render::render_semantic_diff_html(&original_ir, &restated_ir, 0).unwrap(),
        )
        .unwrap();
        assert!(html.contains("comparative (FY2026-P02)</th>"));
        assert!(html.contains("<td class=\"align-left\">RESTATED</td><td class=\"align-right\">380.20</td><td class=\"align-right\"><del>160.00</del><ins>153.50</ins>"));
        restated_ir.tables[0].rows[0].cells.pop();
        assert!(crate::render::render_semantic_diff_html(&original_ir, &restated_ir, 0).is_err());

        after.columns[1].effective_through = DateDay(60);
        assert!(render_restatement_diff_ir(&before, &after, &def, &units).is_err());
        after.columns[1].effective_through = DateDay(59);
        after.lines[0].amounts.pop();
        assert!(render_restatement_diff_ir(&before, &after, &def, &units).is_err());
    }

    #[test]
    fn restatement_diff_refuses_missing_primary_amounts_without_panicking() {
        let (definition, original) = sample_statement(10, 19_060, 3_540);
        let (_, restated) = sample_statement(25, 19_060, 4_000);
        let units = [UnitFormatSpec {
            unit_id: 1,
            code: "USD".into(),
            scale: 2,
        }];
        for clear_original in [false, true] {
            let mut before = original.clone();
            let mut after = restated.clone();
            if clear_original {
                before.lines[0].amounts.clear();
            } else {
                after.lines[0].amounts.clear();
            }
            let error =
                render_restatement_diff_ir(&before, &after, &definition, &units).unwrap_err();
            assert!(
                error.to_string().contains("missing primary amount"),
                "{error}"
            );
        }
    }

    #[test]
    fn rounded_document_ir_preserves_residuals_units_and_exact_source() {
        use crate::custom::{
            CustomStatementDefinition, PresentationRoundingSpec, apply_presentation_rounding,
        };
        use fa_money::RoundingLaw;

        let (definition, statement) = sample_statement(10, 19_060, 3_540);
        let units = [UnitFormatSpec {
            unit_id: 1,
            code: "USD".into(),
            scale: 2,
        }];
        let exact = render_statement_ir(&statement, &definition, &units).unwrap();
        let exact_bytes = exact.canonical_bytes().unwrap();
        let presented = apply_presentation_rounding(
            &statement,
            &CustomStatementDefinition::from_builtin(&definition),
            &PresentationRoundingSpec {
                rounding_law: RoundingLaw::HalfEven,
                scale_reduction_digits: 2,
                residual_line_code: "presentation_rounding".into(),
                residual_line_label: "Presentation rounding".into(),
            },
        )
        .unwrap();
        let ir = exact
            .clone()
            .with_presentation(std::slice::from_ref(&presented))
            .unwrap();
        let table = &ir.tables[0];
        assert_eq!((table.unit_code.as_str(), table.unit_scale), ("USD", 2));
        assert_eq!(table.rows[0].cells[1], "USD units; HalfEven");
        assert_eq!(table.rows[1].cells[1], "Display only; cert exact");
        let at = |code| {
            table
                .rows
                .iter()
                .position(|row| row.line_code == code)
                .unwrap()
        };
        let residual = at("unclosed_earnings_presentation_rounding");
        assert_eq!(residual + 1, at("unclosed_earnings"));
        assert_eq!(table.rows[residual].cells[2], "-1");
        assert_eq!(table.rows[residual].footing, FootingRule::None);
        assert_eq!(table.rows[at("unclosed_revenue")].cells[2], "191");
        assert_eq!(table.rows[at("unclosed_expense")].cells[2], "35");
        assert_eq!(table.rows[at("unclosed_earnings")].cells[2], "155");
        assert!(
            ir.markdown
                .contains("accounting certificates bind the exact statement amounts")
        );
        assert!(ir.markdown.contains("Presentation rounding"));
        assert_eq!(
            StatementMarkdownIr::decode(&ir.canonical_bytes().unwrap()).unwrap(),
            ir
        );
        assert_eq!(exact.canonical_bytes().unwrap(), exact_bytes);
        assert_ne!(ir.digest().unwrap(), exact.digest().unwrap());

        let mut renamed = exact.clone();
        let original_second_code = renamed.tables[0].rows[1].line_code.clone();
        renamed.tables[0].rows[0].line_code = "presentation".into();
        renamed.tables[0].rows[0].cells[0] = "presentation".into();
        renamed.tables[0].rows[1].line_code = "presentation_scope".into();
        renamed.tables[0].rows[1].cells[0] = "presentation_scope".into();
        let mut named = presented.clone();
        named.lines[0].code = "presentation".into();
        named
            .lines
            .iter_mut()
            .find(|line| line.code == original_second_code)
            .unwrap()
            .code = "presentation_scope".into();
        let collision = renamed.with_presentation(&[named]).unwrap();
        assert_ne!(collision.tables[0].rows[0].line_code, "presentation");
        assert_ne!(collision.tables[0].rows[1].line_code, "presentation_scope");
        assert_eq!(
            collision.tables[0]
                .rows
                .iter()
                .filter(|row| row.line_code == "presentation_scope")
                .count(),
            1
        );
        assert_eq!(
            collision.tables[0]
                .rows
                .iter()
                .filter(|row| row.line_code == "presentation")
                .count(),
            1,
            "a valid source code survives without colliding with display metadata"
        );

        let mut wrong = presented.clone();
        wrong.columns[0].label.push_str(" changed");
        assert!(exact.clone().with_presentation(&[wrong]).is_err());
        let mut wrong = presented.clone();
        let source_code = wrong.lines[0].code.clone();
        wrong
            .lines
            .iter_mut()
            .find(|line| line.is_residual_line)
            .unwrap()
            .code = source_code;
        assert!(exact.clone().with_presentation(&[wrong]).is_err());
        let mut wrong = presented.clone();
        wrong.known_at += 1;
        assert!(exact.clone().with_presentation(&[wrong]).is_err());
        let mut wrong = presented.clone();
        wrong.lines[0].exact_amounts[0] += 1;
        assert!(exact.clone().with_presentation(&[wrong]).is_err());
        let mut wrong = presented.clone();
        wrong.lines[0].unit_id = 2;
        assert!(exact.clone().with_presentation(&[wrong]).is_err());
        let mut wrong = presented;
        wrong.lines.pop();
        assert!(exact.with_presentation(&[wrong]).is_err());
    }

    #[test]
    fn statement_and_restatement_markdown_ir_are_deterministic_and_round_trip() {
        let (def, orig) = sample_statement(10, 50_025, 12_005);
        let (_, restated) = sample_statement(25, 50_025, 18_505); // +65.00 expense restatement
        let units = vec![UnitFormatSpec {
            unit_id: 1,
            code: "USD".into(),
            scale: 2,
        }];

        let ir = render_statement_ir(&orig, &def, &units).unwrap();
        assert!(ir.markdown.contains("==1380.20=="));
        assert!(ir.markdown.contains("_380.20_"));
        assert_eq!(ir.tables[0].rows[6].footing, FootingRule::Double);
        let encoded = ir.canonical_bytes().unwrap();
        let decoded = StatementMarkdownIr::decode(&encoded).unwrap();
        assert_eq!(ir, decoded);
        assert_eq!(ir.digest().unwrap(), decoded.digest().unwrap());

        let diff_ir = render_restatement_diff_ir(&orig, &restated, &def, &units).unwrap();
        assert_eq!(diff_ir.compared_known_at, Some(10));
        assert_eq!(diff_ir.known_at, 25);
        assert_eq!(
            diff_ir.tables[0].headers[2],
            "As Originally Reported (seq 10) (FY2026-P03)"
        );
        assert_eq!(
            diff_ir.tables[0].headers[3],
            "As Currently Stated (seq 25) (FY2026-P03)"
        );
        let mut other_original = orig.clone();
        let mut other_restated = restated.clone();
        other_original.columns[0].periods = vec!["FY2026-P02".into()];
        other_restated.columns[0].periods = vec!["FY2026-P02".into()];
        let other_diff =
            render_restatement_diff_ir(&other_original, &other_restated, &def, &units).unwrap();
        assert_eq!(
            other_diff.tables[0].headers[2],
            "As Originally Reported (seq 10) (FY2026-P02)"
        );
        assert_eq!(other_diff.tables[0].rows, diff_ir.tables[0].rows);
        assert_ne!(other_diff.digest().unwrap(), diff_ir.digest().unwrap());
        // Unclosed earnings changed from 380.20 to 315.20 -> delta = -65.00
        let earnings_row = diff_ir.tables[0]
            .rows
            .iter()
            .find(|r| r.line_code == "unclosed_earnings")
            .unwrap();
        assert_eq!(
            earnings_row.cells,
            vec![
                "unclosed_earnings",
                "Unclosed earnings, all years",
                "380.20",
                "315.20",
                "-65.00"
            ]
        );
        let diff_bytes = diff_ir.canonical_bytes().unwrap();
        assert_eq!(StatementMarkdownIr::decode(&diff_bytes).unwrap(), diff_ir);
    }

    #[test]
    fn exact_scaled_formatting_handles_i128_extremes_and_refuses_invalid_scale() {
        assert_eq!(format_scaled_i128(0, 2).unwrap(), "0.00");
        assert_eq!(format_scaled_i128(-5, 2).unwrap(), "-0.05");
        assert_eq!(format_scaled_i128(123_456, 4).unwrap(), "12.3456");
        assert_eq!(
            format_scaled_i128(i128::MIN, 2).unwrap(),
            "-1701411834604692317316873037158841057.28"
        );
        assert!(format_scaled_i128(100, 39).is_err());
    }

    /// An account name is table data. A `|` or a line break in it used to
    /// split its row, so every later amount sat under another column's
    /// header (the Debits column showed part of the name).
    #[test]
    fn account_names_cannot_split_a_markdown_table_row() {
        let row = |code: &str, name: &str, debits: i128, credits: i128| TrialBalanceIrRow {
            account_code: code.into(),
            account_name: name.into(),
            unit_id: 1,
            debits,
            credits,
        };
        let ir = render_trial_balance_ir(
            &TrialBalanceIrInput {
                book_id: Id128([0x44; 16]),
                branch_id: Id128::TRUNK,
                known_at: 25,
                effective_label: "FY2026-P03".into(),
                activity_only: false,
                rows: vec![
                    row("1300", "Due to | affiliates", 10_000, 0),
                    row("1400", "Line\nbreak \\| kept", 0, 10_000),
                ],
            },
            &[UnitFormatSpec {
                unit_id: 1,
                code: "USD".into(),
                scale: 2,
            }],
        )
        .unwrap();
        // A delimiter is a `|` not escaped by a backslash.
        let delimiters = |line: &str| {
            let mut count = 0;
            let mut escaped = false;
            for c in line.chars() {
                match (escaped, c) {
                    (false, '\\') => escaped = true,
                    (false, '|') => count += 1,
                    _ => escaped = false,
                }
            }
            count
        };
        let header = ir.markdown.lines().find(|l| l.starts_with("| ")).unwrap();
        let columns = delimiters(header);
        let rows: Vec<&str> = ir
            .markdown
            .lines()
            .filter(|l| l.contains("1300") || l.contains("1400"))
            .collect();
        assert_eq!(rows.len(), 2, "{}", ir.markdown);
        for line in rows {
            assert_eq!(delimiters(line), columns, "{line}");
        }
        assert!(
            ir.markdown.contains("Due to \\| affiliates"),
            "{}",
            ir.markdown
        );
        assert!(
            ir.markdown.contains("Line break \\\\\\| kept"),
            "{}",
            ir.markdown
        );
    }

    #[test]
    fn markdown_ir_decode_refuses_mismatched_table_shape_and_excessive_unit_scale() {
        let base = StatementMarkdownIr {
            book_id: Id128([0x44; 16]),
            branch_id: Id128::TRUNK,
            known_at: 1,
            compared_known_at: None,
            definition_name: "trial-balance".into(),
            definition_version: 1,
            definition_digest: Oid([0x11; 32]),
            tables: vec![MarkdownTable {
                unit_id: 1,
                unit_code: "USD".into(),
                unit_scale: 2,
                headers: vec!["Code".into(), "Account".into(), "Debit".into()],
                alignments: vec![
                    ColumnAlignment::Left,
                    ColumnAlignment::Left,
                    ColumnAlignment::Right,
                ],
                rows: vec![MarkdownRow {
                    line_code: "1000".into(),
                    footing: FootingRule::None,
                    cells: vec!["1000".into(), "Cash".into(), "10.00".into()],
                }],
            }],
            markdown: String::new(),
        };
        let valid_bytes = base.canonical_bytes().unwrap();
        assert_eq!(StatementMarkdownIr::decode(&valid_bytes).unwrap(), base);

        let mut bad_align = base.clone();
        bad_align.tables[0].alignments.pop();
        assert!(StatementMarkdownIr::decode(&bad_align.canonical_bytes().unwrap()).is_err());

        let mut bad_cells = base.clone();
        bad_cells.tables[0].rows[0].cells.pop();
        assert!(StatementMarkdownIr::decode(&bad_cells.canonical_bytes().unwrap()).is_err());

        let mut bad_scale = base;
        bad_scale.tables[0].unit_scale = MAX_SCALE + 1;
        assert!(StatementMarkdownIr::decode(&bad_scale.canonical_bytes().unwrap()).is_err());
    }

    #[test]
    fn headers_escape_table_delimiters_and_restatement_refuses_dropped_units_or_duplicates() {
        let (def, mut orig) = sample_statement(10, 50_000, 10_000);
        let (_, restated) = sample_statement(25, 50_000, 15_000);
        let units = vec![
            UnitFormatSpec {
                unit_id: 1,
                code: "USD".into(),
                scale: 2,
            },
            UnitFormatSpec {
                unit_id: 2,
                code: "EUR".into(),
                scale: 2,
            },
        ];

        // Column header with `|`, `\`, and `\n` must be escaped so header delimiter count matches.
        let mut special_hdr = orig.clone();
        special_hdr.columns[0].label = "Q1 | A\n\\B".into();
        let ir = render_statement_ir(&special_hdr, &def, &units[..1]).unwrap();
        let header_line = ir.markdown.lines().find(|l| l.starts_with("| ")).unwrap();
        assert!(
            header_line.contains("Q1 \\| A \\\\B"),
            "escaped header missing in: {header_line}"
        );
        assert_eq!(
            ir.markdown
                .lines()
                .filter(|l| l.starts_with("| Code"))
                .count(),
            1
        );

        // Duplicate (code, unit_id) line must be refused on both single and restatement renders.
        let mut dup_stmt = orig.clone();
        dup_stmt.lines.push(dup_stmt.lines[0].clone());
        assert!(
            render_statement_ir(&dup_stmt, &def, &units[..1])
                .unwrap_err()
                .to_string()
                .contains("repeats line")
        );
        assert!(
            render_restatement_diff_ir(&dup_stmt, &restated, &def, &units[..1])
                .unwrap_err()
                .to_string()
                .contains("repeats line")
        );

        // Unit present in originally_reported but dropped in currently_stated must be refused,
        // never silently omitted from the restatement diff.
        let eur_lines: Vec<_> = orig
            .lines
            .iter()
            .map(|line| {
                let mut eur = line.clone();
                eur.unit_id = 2;
                eur
            })
            .collect();
        orig.lines.extend(eur_lines);
        let err = render_restatement_diff_ir(&orig, &restated, &def, &units).unwrap_err();
        assert!(
            err.to_string()
                .contains("statement missing line `assets` in unit 2"),
            "unexpected error: {err}"
        );

        // A unit only the current statement carries was registered after the
        // original report, so its table compares it from zero (fa-caud); the
        // other units' tables are as without it.
        let (_, first) = sample_statement(10, 50_000, 10_000);
        let mut later = restated.clone();
        let later_eur: Vec<_> = restated
            .lines
            .iter()
            .map(|line| {
                let mut eur = line.clone();
                eur.unit_id = 2;
                eur
            })
            .collect();
        later.lines.extend(later_eur);
        let ir = render_restatement_diff_ir(&first, &later, &def, &units).unwrap();
        let zero = format_scaled_i128(0, 2).unwrap();
        let eur = ir.tables.iter().find(|t| t.unit_code == "EUR").unwrap();
        assert!(!eur.rows.is_empty());
        for row in &eur.rows {
            let [.., before, after, delta] = row.cells.as_slice() else {
                panic!("short row {row:?}");
            };
            assert_eq!(before, &zero, "{row:?}");
            assert_eq!(after, delta, "{row:?}");
        }
        let usd_only = render_restatement_diff_ir(&first, &restated, &def, &units[..1]).unwrap();
        assert_eq!(
            ir.tables.iter().find(|t| t.unit_code == "USD"),
            Some(&usd_only.tables[0])
        );

        // Residual presentation line codes (up to 64 + 1 + 64 = 129 bytes) must decode cleanly.
        let mut long_code_ir = render_statement_ir(&restated, &def, &units[..1]).unwrap();
        long_code_ir.tables[0].rows[0].line_code = format!("{}_{}", "a".repeat(50), "b".repeat(50));
        let encoded = long_code_ir.canonical_bytes().unwrap();
        assert_eq!(StatementMarkdownIr::decode(&encoded).unwrap(), long_code_ir);

        // Register and open-items IRs for a legal 64-byte account code must round-trip through decode.
        let max_account_code = "A".repeat(64);
        let reg_ir = render_register_ir(
            &RegisterIrInput {
                book_id: Id128([0x44; 16]),
                branch_id: Id128::TRUNK,
                known_at: 10,
                account_code: max_account_code.clone(),
                account_name: "Long Code Account".into(),
                unit_id: 1,
                opening_balance: 0,
                rows: Vec::new(),
            },
            &units[..1],
        )
        .unwrap();
        let reg_bytes = reg_ir.canonical_bytes().unwrap();
        assert_eq!(StatementMarkdownIr::decode(&reg_bytes).unwrap(), reg_ir);

        let oi_ir = render_open_items_ir(
            &OpenItemsIrInput {
                book_id: Id128([0x44; 16]),
                branch_id: Id128::TRUNK,
                known_at: 10,
                account_code: max_account_code,
                account_name: "Long Code Account".into(),
                unit_id: 1,
                items: Vec::new(),
            },
            &units[..1],
        )
        .unwrap();
        let oi_bytes = oi_ir.canonical_bytes().unwrap();
        assert_eq!(StatementMarkdownIr::decode(&oi_bytes).unwrap(), oi_ir);

        // Functional custom statements append " (functional <unit>; retained base amounts)"
        // to the definition name; the longest legal custom name (64 B) + unit spelling (71 B)
        // must round-trip cleanly through canonical_bytes and decode.
        let mut functional_ir = oi_ir.clone();
        functional_ir.definition_name = format!(
            "{} (functional {}@v65535; retained base amounts)",
            "C".repeat(64),
            "U".repeat(64)
        );
        assert_eq!(functional_ir.definition_name.len(), 172);
        assert!(functional_ir.definition_name.len() <= MAX_DEFINITION_NAME_BYTES);
        let functional_bytes = functional_ir.canonical_bytes().unwrap();
        assert_eq!(
            StatementMarkdownIr::decode(&functional_bytes).unwrap(),
            functional_ir
        );

        // Negative control: definition_name strictly above MAX_DEFINITION_NAME_BYTES still fails decode.
        let mut oversized_name_ir = oi_ir.clone();
        oversized_name_ir.definition_name = "x".repeat(MAX_DEFINITION_NAME_BYTES + 1);
        let oversized_bytes = oversized_name_ir.canonical_bytes().unwrap();
        assert!(StatementMarkdownIr::decode(&oversized_bytes).is_err());

        // Exact MAX_IR_ROWS / MAX_IR_TABLES boundary checks so render_*_ir never emits
        // an IR that StatementMarkdownIr::decode would reject.
        let tb_input = |count: usize| TrialBalanceIrInput {
            book_id: Id128([0x45; 16]),
            branch_id: Id128::TRUNK,
            known_at: 10,
            effective_label: "FY2026-P01".into(),
            activity_only: false,
            rows: (0..count)
                .map(|i| TrialBalanceIrRow {
                    account_code: format!("A{i:04}"),
                    account_name: "Leaf".into(),
                    unit_id: 1,
                    debits: 100,
                    credits: 100,
                })
                .collect(),
        };
        let exact_tb = render_trial_balance_ir(&tb_input(MAX_IR_ROWS - 1), &units[..1]).unwrap();
        assert_eq!(exact_tb.tables[0].rows.len(), MAX_IR_ROWS);
        assert_eq!(
            StatementMarkdownIr::decode(&exact_tb.canonical_bytes().unwrap()).unwrap(),
            exact_tb
        );
        let over_tb_err = render_trial_balance_ir(&tb_input(MAX_IR_ROWS), &units[..1]).unwrap_err();
        assert!(
            matches!(&over_tb_err, StatementError::Input(msg) if msg.contains("MAX_IR_ROWS")),
            "expected MAX_IR_ROWS refusal, got {over_tb_err:?}"
        );

        let many_units: Vec<UnitFormatSpec> = (1..=u32::try_from(MAX_IR_TABLES + 1).unwrap())
            .map(|id| UnitFormatSpec {
                unit_id: id,
                code: format!("U{id:03}"),
                scale: 2,
            })
            .collect();
        let tb_units_input = |unit_count: usize| TrialBalanceIrInput {
            book_id: Id128([0x46; 16]),
            branch_id: Id128::TRUNK,
            known_at: 10,
            effective_label: "FY2026-P01".into(),
            activity_only: false,
            rows: (1..=u32::try_from(unit_count).unwrap())
                .map(|unit_id| TrialBalanceIrRow {
                    account_code: "1000".into(),
                    account_name: "Cash".into(),
                    unit_id,
                    debits: 100,
                    credits: 100,
                })
                .collect(),
        };
        let exact_tables =
            render_trial_balance_ir(&tb_units_input(MAX_IR_TABLES), &many_units[..MAX_IR_TABLES])
                .unwrap();
        assert_eq!(exact_tables.tables.len(), MAX_IR_TABLES);
        assert_eq!(
            StatementMarkdownIr::decode(&exact_tables.canonical_bytes().unwrap()).unwrap(),
            exact_tables
        );
        let over_tables_err =
            render_trial_balance_ir(&tb_units_input(MAX_IR_TABLES + 1), &many_units).unwrap_err();
        assert!(
            matches!(&over_tables_err, StatementError::Input(msg) if msg.contains("MAX_IR_TABLES")),
            "expected MAX_IR_TABLES refusal, got {over_tables_err:?}"
        );

        let over_reg_err = render_register_ir(
            &RegisterIrInput {
                book_id: Id128([0x47; 16]),
                branch_id: Id128::TRUNK,
                known_at: 10,
                account_code: "1000".into(),
                account_name: "Cash".into(),
                unit_id: 1,
                opening_balance: 0,
                rows: vec![
                    RegisterIrRow {
                        recorded_at: 1,
                        effective_date: "2026-01-01".into(),
                        entry_vid_hex: "0001".into(),
                        description: "tx".into(),
                        debit: 1,
                        credit: 0,
                    };
                    MAX_IR_ROWS - 1
                ],
            },
            &units[..1],
        )
        .unwrap_err();
        assert!(
            matches!(&over_reg_err, StatementError::Input(msg) if msg.contains("MAX_IR_ROWS")),
            "expected register MAX_IR_ROWS refusal, got {over_reg_err:?}"
        );

        let over_oi_err = render_open_items_ir(
            &OpenItemsIrInput {
                book_id: Id128([0x48; 16]),
                branch_id: Id128::TRUNK,
                known_at: 10,
                account_code: "1200".into(),
                account_name: "AR".into(),
                unit_id: 1,
                items: vec![
                    OpenItemIrRow {
                        item_vid_hex: "0001".into(),
                        effective_date: "2026-01-01".into(),
                        counterparty_or_memo: "inv".into(),
                        original_amount: 10,
                        settled_amount: 0,
                        open_amount: 10,
                    };
                    MAX_IR_ROWS
                ],
            },
            &units[..1],
        )
        .unwrap_err();
        assert!(
            matches!(&over_oi_err, StatementError::Input(msg) if msg.contains("MAX_IR_ROWS")),
            "expected open-items MAX_IR_ROWS refusal, got {over_oi_err:?}"
        );

        // Legal 64-byte fa-money unit codes with @v<u16> version suffixes (up to 71 bytes)
        // must validate and round-trip through Markdown IR decode, while empty or > 72-byte
        // unit codes fail closed.
        let max_unit_spelling = format!("{}@v65535", "U".repeat(64));
        assert_eq!(max_unit_spelling.len(), 71);
        let long_unit_spec = [UnitFormatSpec {
            unit_id: 1,
            code: max_unit_spelling,
            scale: 2,
        }];
        let long_unit_ir = render_statement_ir(&restated, &def, &long_unit_spec).unwrap();
        let long_unit_bytes = long_unit_ir.canonical_bytes().unwrap();
        assert_eq!(
            StatementMarkdownIr::decode(&long_unit_bytes).unwrap(),
            long_unit_ir
        );
        let oversized_unit_spec = [UnitFormatSpec {
            unit_id: 1,
            code: "U".repeat(MAX_UNIT_CODE_BYTES + 1),
            scale: 2,
        }];
        assert!(render_statement_ir(&restated, &def, &oversized_unit_spec).is_err());
        let mut blank_unit_ir = oi_ir;
        blank_unit_ir.tables[0].unit_code = "   ".into();
        let blank_unit_bytes = blank_unit_ir.canonical_bytes().unwrap();
        assert!(StatementMarkdownIr::decode(&blank_unit_bytes).is_err());
    }
}
