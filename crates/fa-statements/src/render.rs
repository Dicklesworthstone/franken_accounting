//! Deterministic rendering of certified `StatementMarkdownIr` to HTML, SVG, PDF,
//! and PDF/A-2b (ISO 19005-2), plus semantic restatement diffs and lineage
//! flowcharts (plan §12.1, §12.5, beads `fa-cet` and `fa-949`).
//!
//! Constitutional guarantees:
//! - Accounting and layout arithmetic use integers. Fixed color calibration is
//!   quantized inside the foundation ICC builder, with no accounting inputs.
//! - Creation timestamps are derived exclusively from the caller-supplied
//!   `creation_epoch_secs` (from the certificate's `TimeEvidence`), never the wall clock.
//! - Right-aligned numeric columns and single/double accounting footing rules are
//!   preserved across Markdown IR, HTML, SVG, PDF, and PDF/A-2b outputs.
//! - Identical `(StatementMarkdownIr, creation_epoch_secs)` inputs produce
//!   byte-for-byte identical outputs across runs and machines.

use std::path::{Path, PathBuf};
use std::process::Command;

use fa_model::{Id128, Oid, domain_digest};
use fmd_font::Font;

use crate::StatementError;
use crate::markdown::{
    ColumnAlignment, FootingRule, MarkdownRow, MarkdownTable, StatementMarkdownIr,
};

/// Target output format for a rendered statement or exhibit (`fa-cet`, `fa-949`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementRenderFormat {
    Markdown,
    Html,
    Svg,
    Pdf,
    Pdfa2b,
}

impl StatementRenderFormat {
    pub fn parse(raw: &str) -> Result<Self, StatementError> {
        match raw {
            "md" | "markdown" => Ok(Self::Markdown),
            "html" => Ok(Self::Html),
            "svg" => Ok(Self::Svg),
            "pdf" => Ok(Self::Pdf),
            "pdfa" | "pdfa-2b" | "pdf-a-2b" => Ok(Self::Pdfa2b),
            other => Err(StatementError::Input(format!(
                "unsupported statement render format `{other}`; expected md|html|svg|pdf|pdfa"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Html => "html",
            Self::Svg => "svg",
            Self::Pdf => "pdf",
            Self::Pdfa2b => "pdfa",
        }
    }
}

/// Convert Unix epoch seconds into `(year, month, day, hour, minute, second)`
/// using Howard Hinnant's pure-integer civil-from-days algorithm (never reading wall clock).
// Each narrowing is bounded by the algorithm: the second of the day is below
// 86 400 and the day of the era is in [0, 146 096] (annotated inline).
#[allow(clippy::cast_possible_truncation)]
pub const fn civil_utc_from_epoch_secs(epoch_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (epoch_secs / 86_400) as i64;
    let rem = (epoch_secs % 86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d, hour, minute, second)
}

/// Format Unix epoch seconds as deterministic ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_epoch_iso8601(epoch_secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = civil_utc_from_epoch_secs(epoch_secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Format Unix epoch seconds as deterministic PDF date (`D:YYYYMMDDHHMMSSZ`).
pub fn format_utc_epoch_pdf_date(epoch_secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = civil_utc_from_epoch_secs(epoch_secs);
    format!("D:{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z")
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn escape_mermaid_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("&quot;"),
            '\r' | '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn short_prefix(raw: &str, max_chars: usize) -> &str {
    raw.char_indices()
        .nth(max_chars)
        .map_or(raw, |(idx, _)| &raw[..idx])
}

fn escape_pdf_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if c.is_ascii_graphic() || c == ' ' => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Render a `StatementMarkdownIr` into a deterministic, self-contained HTML5 document (`fa-cet`).
///
/// Right-aligned numeric columns use `.align-right` (`text-align: right; font-variant-numeric: tabular-nums;`),
/// intermediate subtotals use `.footing-single` (`border-bottom: 1px solid #111;`), and bottom-line totals
/// use `.footing-double` (`border-bottom: 3px double #111;`).
pub fn render_html(
    ir: &StatementMarkdownIr,
    creation_epoch_secs: u64,
) -> Result<Vec<u8>, StatementError> {
    let ir_digest = ir.digest()?;
    let ir_digest_hex = hex_bytes(&ir_digest.0);
    let created_iso = format_utc_epoch_iso8601(creation_epoch_secs);
    let is_restatement_diff = ir.compared_known_at.is_some();

    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str(&format!(
        "<meta name=\"dcterms.created\" content=\"{created_iso}\">\n"
    ));
    html.push_str(&format!(
        "<meta name=\"fa:ir-digest\" content=\"{ir_digest_hex}\">\n"
    ));
    html.push_str(&format!(
        "<title>FrankenAccounting Statement: {} (v{})</title>\n",
        escape_html(&ir.definition_name),
        ir.definition_version
    ));
    html.push_str(
        "<style>\n\
         body { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; margin: 24px; color: #111; }\n\
         table { border-collapse: collapse; width: 100%; margin-bottom: 24px; }\n\
         th, td { padding: 6px 10px; border-bottom: 1px solid #ddd; }\n\
         th.align-left, td.align-left { text-align: left; }\n\
         th.align-right, td.align-right { text-align: right; font-variant-numeric: tabular-nums; }\n\
         tr.footing-single td { border-top: 1px solid #111; border-bottom: 1px solid #111; font-weight: 600; }\n\
         tr.footing-double td { border-top: 1px solid #111; border-bottom: 3px double #111; font-weight: 700; }\n\
         tr.delta-nonzero { background-color: #fff8e6; }\n\
         </style>\n</head>\n<body>\n",
    );
    html.push_str(&format!(
        "<h1>Statement: {} (v{})</h1>\n",
        escape_html(&ir.definition_name),
        ir.definition_version
    ));
    html.push_str("<ul class=\"statement-metadata\">\n");
    html.push_str(&format!(
        "  <li>Book: <code>{}</code></li>\n",
        ir.book_id.to_hex()
    ));
    html.push_str(&format!(
        "  <li>Branch: <code>{}</code></li>\n",
        ir.branch_id.to_hex()
    ));
    if let Some(orig_seq) = ir.compared_known_at {
        html.push_str(&format!(
            "  <li>Originally Reported Sequence: <code>{orig_seq}</code></li>\n"
        ));
    }
    html.push_str(&format!(
        "  <li>Known-At Sequence: <code>{}</code></li>\n",
        ir.known_at
    ));
    html.push_str(&format!(
        "  <li>IR Digest: <code>{ir_digest_hex}</code></li>\n"
    ));
    html.push_str(&format!(
        "  <li>Created UTC: <code>{created_iso}</code></li>\n"
    ));
    html.push_str("</ul>\n");

    for table in &ir.tables {
        html.push_str(&format!(
            "<h2>Unit: {} (id={}, scale={})</h2>\n",
            escape_html(&table.unit_code),
            table.unit_id,
            table.unit_scale
        ));
        let table_class = if is_restatement_diff {
            "statement-table restatement-diff"
        } else {
            "statement-table"
        };
        html.push_str(&format!("<table class=\"{table_class}\">\n<thead>\n<tr>"));
        for (idx, header) in table.headers.iter().enumerate() {
            let align_cls = match table
                .alignments
                .get(idx)
                .copied()
                .unwrap_or(ColumnAlignment::Left)
            {
                ColumnAlignment::Left => "align-left",
                ColumnAlignment::Right => "align-right",
            };
            html.push_str(&format!(
                "<th class=\"{align_cls}\">{}</th>",
                escape_html(header)
            ));
        }
        html.push_str("</tr>\n</thead>\n<tbody>\n");
        for row in &table.rows {
            let mut row_classes = Vec::new();
            match row.footing {
                FootingRule::None => row_classes.push("footing-none"),
                FootingRule::Single => row_classes.push("footing-single"),
                FootingRule::Double => row_classes.push("footing-double"),
            }
            if is_restatement_diff
                && let Some(delta_cell) = row.cells.get(4)
                && delta_cell.chars().any(|c| matches!(c, '1'..='9'))
            {
                row_classes.push("delta-nonzero");
            }
            html.push_str(&format!(
                "<tr data-line=\"{}\" class=\"{}\">",
                escape_html(&row.line_code),
                row_classes.join(" ")
            ));
            for (idx, cell) in row.cells.iter().enumerate() {
                let align_cls = match table
                    .alignments
                    .get(idx)
                    .copied()
                    .unwrap_or(ColumnAlignment::Left)
                {
                    ColumnAlignment::Left => "align-left",
                    ColumnAlignment::Right => "align-right",
                };
                html.push_str(&format!(
                    "<td class=\"{align_cls}\">{}</td>",
                    escape_html(cell)
                ));
            }
            html.push_str("</tr>\n");
        }
        html.push_str("</tbody>\n</table>\n");
    }
    html.push_str("</body>\n</html>\n");
    Ok(html.into_bytes())
}

/// Render a semantic HTML visual diff between two `StatementMarkdownIr` snapshots
/// (`as_originally_reported` vs `as_currently_stated`, `fa-cet`).
pub fn render_semantic_diff_html(
    originally_reported: &StatementMarkdownIr,
    currently_stated: &StatementMarkdownIr,
    creation_epoch_secs: u64,
) -> Result<Vec<u8>, StatementError> {
    if originally_reported.book_id != currently_stated.book_id
        || originally_reported.branch_id != currently_stated.branch_id
    {
        return Err(StatementError::Input(
            "semantic diff requires both Markdown IRs to share book_id and branch_id".into(),
        ));
    }
    if originally_reported.definition_name != currently_stated.definition_name
        || originally_reported.definition_version != currently_stated.definition_version
        || originally_reported.definition_digest != currently_stated.definition_digest
    {
        return Err(StatementError::Input(format!(
            "semantic diff requires matching statement definitions (`{}` v{} vs `{}` v{})",
            originally_reported.definition_name,
            originally_reported.definition_version,
            currently_stated.definition_name,
            currently_stated.definition_version
        )));
    }
    if originally_reported.compared_known_at.is_some()
        || currently_stated.compared_known_at.is_some()
    {
        return Err(StatementError::Input(
            "semantic diff requires single-snapshot statement IRs, not restatement diff IRs".into(),
        ));
    }
    if originally_reported.known_at > currently_stated.known_at {
        return Err(StatementError::Input(format!(
            "originally_reported known_at ({}) cannot exceed currently_stated known_at ({})",
            originally_reported.known_at, currently_stated.known_at
        )));
    }
    for orig_table in &originally_reported.tables {
        if !currently_stated
            .tables
            .iter()
            .any(|t| t.unit_id == orig_table.unit_id)
        {
            return Err(StatementError::Input(format!(
                "currently_stated IR missing table for unit_id {}",
                orig_table.unit_id
            )));
        }
    }
    let orig_digest = hex_bytes(&originally_reported.digest()?.0);
    let curr_digest = hex_bytes(&currently_stated.digest()?.0);
    let created_iso = format_utc_epoch_iso8601(creation_epoch_secs);

    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str(&format!(
        "<meta name=\"dcterms.created\" content=\"{created_iso}\">\n"
    ));
    html.push_str(&format!(
        "<meta name=\"fa:orig-ir-digest\" content=\"{orig_digest}\">\n"
    ));
    html.push_str(&format!(
        "<meta name=\"fa:curr-ir-digest\" content=\"{curr_digest}\">\n"
    ));
    html.push_str(
        "<title>Semantic Restatement Diff</title>\n\
         <style>\n\
         body { font-family: ui-monospace, monospace; margin: 24px; color: #111; }\n\
         table { border-collapse: collapse; width: 100%; margin-bottom: 24px; }\n\
         th, td { padding: 6px 10px; border-bottom: 1px solid #ddd; }\n\
         .align-left { text-align: left; }\n\
         .align-right { text-align: right; font-variant-numeric: tabular-nums; }\n\
         .status-restated { background-color: #fff3cd; font-weight: 600; }\n\
         .status-unchanged { color: #555; }\n\
         del { color: #b00020; text-decoration: line-through; margin-right: 6px; }\n\
         ins { color: #006400; text-decoration: none; font-weight: 700; }\n\
         </style>\n</head>\n<body>\n",
    );
    html.push_str(&format!(
        "<h1>Semantic Restatement Diff: {} (seq {} &rarr; seq {})</h1>\n",
        escape_html(&currently_stated.definition_name),
        originally_reported.known_at,
        currently_stated.known_at
    ));

    for curr_table in &currently_stated.tables {
        let orig_table = originally_reported
            .tables
            .iter()
            .find(|t| t.unit_id == curr_table.unit_id)
            .ok_or_else(|| {
                StatementError::Input(format!(
                    "originally_reported IR missing table for unit_id {}",
                    curr_table.unit_id
                ))
            })?;
        if orig_table.unit_scale != curr_table.unit_scale {
            return Err(StatementError::Input(format!(
                "unit_id {} scale mismatch between originally_reported ({}) and currently_stated ({})",
                curr_table.unit_id, orig_table.unit_scale, curr_table.unit_scale
            )));
        }
        for orig_row in &orig_table.rows {
            if !curr_table
                .rows
                .iter()
                .any(|r| r.line_code == orig_row.line_code)
            {
                return Err(StatementError::Input(format!(
                    "currently_stated IR missing line `{}` in unit_id {}",
                    orig_row.line_code, curr_table.unit_id
                )));
            }
        }
        html.push_str(&format!(
            "<h2>Unit: {} (scale={})</h2>\n<table>\n<thead>\n<tr>\
             <th class=\"align-left\">Code</th>\
             <th class=\"align-left\">Line</th>\
             <th class=\"align-left\">Status</th>\
             <th class=\"align-right\">Semantic Comparison</th>\
             </tr>\n</thead>\n<tbody>\n",
            escape_html(&curr_table.unit_code),
            curr_table.unit_scale
        ));
        for curr_row in &curr_table.rows {
            let orig_row = orig_table
                .rows
                .iter()
                .find(|r| r.line_code == curr_row.line_code)
                .ok_or_else(|| {
                    StatementError::Input(format!(
                        "originally_reported IR missing line `{}` in unit_id {}",
                        curr_row.line_code, curr_table.unit_id
                    ))
                })?;
            let curr_val = curr_row.cells.get(2).map(String::as_str).ok_or_else(|| {
                StatementError::Input(format!(
                    "currently_stated IR line `{}` in unit_id {} missing primary amount cell",
                    curr_row.line_code, curr_table.unit_id
                ))
            })?;
            let orig_val = orig_row.cells.get(2).map(String::as_str).ok_or_else(|| {
                StatementError::Input(format!(
                    "originally_reported IR line `{}` in unit_id {} missing primary amount cell",
                    orig_row.line_code, curr_table.unit_id
                ))
            })?;
            let changed = orig_val != curr_val;
            let (status, row_cls, cell_html) = if changed {
                (
                    "RESTATED",
                    "status-restated",
                    format!(
                        "<del>{}</del><ins>{}</ins>",
                        escape_html(orig_val),
                        escape_html(curr_val)
                    ),
                )
            } else {
                ("UNCHANGED", "status-unchanged", escape_html(curr_val))
            };
            let label = curr_row.cells.get(1).map(String::as_str).unwrap_or("");
            html.push_str(&format!(
                "<tr data-line=\"{}\" class=\"{row_cls}\">\
                 <td class=\"align-left\">{}</td>\
                 <td class=\"align-left\">{}</td>\
                 <td class=\"align-left\">{status}</td>\
                 <td class=\"align-right\">{cell_html}</td>\
                 </tr>\n",
                escape_html(&curr_row.line_code),
                escape_html(&curr_row.line_code),
                escape_html(label),
            ));
        }
        html.push_str("</tbody>\n</table>\n");
    }
    html.push_str("</body>\n</html>\n");
    Ok(html.into_bytes())
}

fn svg_layout_error() -> StatementError {
    StatementError::Input("SVG table geometry has an invalid shape or integer range".into())
}

/// Declare a complete text run's extent, rather than relying on whichever
/// generic monospace font the viewer happens to select. SVG's textLength and
/// spacingAndGlyphs make this same extent govern the rendered endpoints.
fn svg_text_length(font: &Font, text: &str, size: i64) -> Result<i64, StatementError> {
    if text.chars().any(|ch| {
        !(matches!(ch, '\t' | '\n' | '\r') || ch >= ' ') || matches!(ch, '\u{fffe}' | '\u{ffff}')
    }) {
        return Err(StatementError::Input(
            "SVG text contains a character forbidden by XML 1.0; remove control characters from labels".into(),
        ));
    }
    let advance = text.chars().try_fold(0_i128, |advance, ch| {
        advance.checked_add(i128::from(font.advance_width(font.glyph_index(ch))))
    });
    let em = i128::from(font.units_per_em);
    let length = advance
        .and_then(|advance| advance.checked_mul(i128::from(size)))
        .and_then(|length| length.checked_add(em.checked_sub(1)?))
        .and_then(|length| length.checked_div(em))
        .ok_or_else(svg_layout_error)?;
    i64::try_from(length).map_err(|_| svg_layout_error())
}

fn svg_table_widths(table: &MarkdownTable, font: &Font) -> Result<Vec<i64>, StatementError> {
    let count = table.headers.len();
    if count == 0
        || table.alignments.len() != count
        || table.rows.iter().any(|row| row.cells.len() != count)
    {
        return Err(svg_layout_error());
    }
    let mut widths = vec![12_i64; count];
    for cells in std::iter::once(table.headers.as_slice())
        .chain(table.rows.iter().map(|row| row.cells.as_slice()))
    {
        for (width, text) in widths.iter_mut().zip(cells) {
            *width = (*width).max(
                svg_text_length(font, text, 12)?
                    .checked_add(12)
                    .ok_or_else(svg_layout_error)?,
            );
        }
    }
    Ok(widths)
}

fn svg_columns(widths: &[i64], page_width: i64) -> Result<Vec<(i64, i64)>, StatementError> {
    let needed = widths
        .iter()
        .try_fold(48_i64, |sum, width| sum.checked_add(*width))
        .ok_or_else(svg_layout_error)?;
    let slack = page_width
        .checked_sub(needed)
        .filter(|slack| *slack >= 0)
        .ok_or_else(svg_layout_error)?;
    let count = i64::try_from(widths.len()).map_err(|_| svg_layout_error())?;
    let extra = slack.checked_div(count).ok_or_else(svg_layout_error)?;
    let remainder = slack.checked_rem(count).ok_or_else(svg_layout_error)?;
    let mut left = 24_i64;
    let mut columns = Vec::with_capacity(widths.len());
    for (index, width) in widths.iter().enumerate() {
        let index = i64::try_from(index).map_err(|_| svg_layout_error())?;
        let width = width
            .checked_add(extra)
            .and_then(|width| width.checked_add(i64::from(index < remainder)))
            .ok_or_else(svg_layout_error)?;
        columns.push((left, width));
        left = left.checked_add(width).ok_or_else(svg_layout_error)?;
    }
    Ok(columns)
}

/// Render a `StatementMarkdownIr` into a deterministic, zero-float SVG 1.1 vector document (`fa-cet`).
pub fn render_svg(
    ir: &StatementMarkdownIr,
    creation_epoch_secs: u64,
) -> Result<Vec<u8>, StatementError> {
    let ir_digest = hex_bytes(&ir.digest()?.0);
    let created_iso = format_utc_epoch_iso8601(creation_epoch_secs);

    let font = Font::parse_static(fmd_font::bundled::CM_TYPEWRITER)
        .map_err(|error| StatementError::Input(format!("SVG font: {error:?}")))?;
    let title = format!(
        "Statement: {} (v{}, known_at={})",
        ir.definition_name, ir.definition_version, ir.known_at
    );
    let layouts: Vec<_> = ir
        .tables
        .iter()
        .map(|table| svg_table_widths(table, &font))
        .collect::<Result<_, _>>()?;
    let mut width = 960_i64.max(
        svg_text_length(&font, &title, 16)?
            .checked_add(48)
            .ok_or_else(svg_layout_error)?,
    );
    for (table, widths) in ir.tables.iter().zip(&layouts) {
        width = width.max(
            widths
                .iter()
                .try_fold(48_i64, |sum, width| sum.checked_add(*width))
                .ok_or_else(svg_layout_error)?,
        );
        let caption = format!("Unit: {} (scale={})", table.unit_code, table.unit_scale);
        width = width.max(
            svg_text_length(&font, &caption, 13)?
                .checked_add(48)
                .ok_or_else(svg_layout_error)?,
        );
    }
    let total_rows = ir
        .tables
        .iter()
        .try_fold(0_usize, |sum, table| {
            sum.checked_add(table.rows.len().checked_add(3)?)
        })
        .ok_or_else(svg_layout_error)?;
    let height = i64::try_from(total_rows)
        .ok()
        .and_then(|rows| rows.checked_mul(28))
        .and_then(|rows| rows.checked_add(120))
        .ok_or_else(svg_layout_error)?;

    let mut svg = String::new();
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\">\n"
    ));
    svg.push_str(&format!(
        "  <desc>fa:ir-digest={ir_digest}; created={created_iso}</desc>\n"
    ));
    svg.push_str("  <rect x=\"0\" y=\"0\" width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>\n");
    svg.push_str(&format!(
        "  <text x=\"24\" y=\"36\" font-family=\"monospace\" font-size=\"16\" font-weight=\"bold\" textLength=\"{}\" lengthAdjust=\"spacingAndGlyphs\">{}</text>\n",
        svg_text_length(&font, &title, 16)?,
        escape_html(&title),
    ));

    let mut y: i64 = 72;
    for (table, widths) in ir.tables.iter().zip(&layouts) {
        let caption = format!("Unit: {} (scale={})", table.unit_code, table.unit_scale);
        svg.push_str(&format!(
            "  <text x=\"24\" y=\"{y}\" font-family=\"monospace\" font-size=\"13\" font-weight=\"bold\" textLength=\"{}\" lengthAdjust=\"spacingAndGlyphs\">{}</text>\n",
            svg_text_length(&font, &caption, 13)?,
            escape_html(&caption),
        ));
        y += 24;

        let columns = svg_columns(widths, width)?;

        for (idx, header) in table.headers.iter().enumerate() {
            let align = table.alignments[idx];
            let (left, col_width) = columns[idx];
            let (x, anchor) = match align {
                ColumnAlignment::Left => (left, "start"),
                ColumnAlignment::Right => (left + col_width - 6, "end"),
            };
            svg.push_str(&format!(
                "  <text x=\"{x}\" y=\"{y}\" text-anchor=\"{anchor}\" font-family=\"monospace\" font-size=\"12\" font-weight=\"bold\" textLength=\"{}\" lengthAdjust=\"spacingAndGlyphs\">{}</text>\n",
                svg_text_length(&font, header, 12)?,
                escape_html(header)
            ));
        }
        svg.push_str(&format!(
            "  <line class=\"header-rule\" x1=\"24\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"#111111\" stroke-width=\"1\"/>\n",
            y + 6,
            width - 24,
            y + 6
        ));
        y += 24;

        for row in &table.rows {
            if matches!(row.footing, FootingRule::Single | FootingRule::Double) {
                let top_y = y - 14;
                svg.push_str(&format!(
                    "  <line class=\"footing-top\" x1=\"24\" y1=\"{top_y}\" x2=\"{}\" y2=\"{top_y}\" stroke=\"#111111\" stroke-width=\"1\"/>\n",
                    width - 24
                ));
            }
            let weight = match row.footing {
                FootingRule::None => "normal",
                FootingRule::Single | FootingRule::Double => "bold",
            };
            for (idx, cell) in row.cells.iter().enumerate() {
                let align = table.alignments[idx];
                let (left, col_width) = columns[idx];
                let (x, anchor) = match align {
                    ColumnAlignment::Left => (left, "start"),
                    ColumnAlignment::Right => (left + col_width - 6, "end"),
                };
                svg.push_str(&format!(
                    "  <text x=\"{x}\" y=\"{y}\" text-anchor=\"{anchor}\" font-family=\"monospace\" font-size=\"12\" font-weight=\"{weight}\" textLength=\"{}\" lengthAdjust=\"spacingAndGlyphs\">{}</text>\n",
                    svg_text_length(&font, cell, 12)?,
                    escape_html(cell)
                ));
            }
            match row.footing {
                FootingRule::None => {}
                FootingRule::Single => {
                    let bot_y = y + 5;
                    svg.push_str(&format!(
                        "  <line class=\"footing-single\" x1=\"24\" y1=\"{bot_y}\" x2=\"{}\" y2=\"{bot_y}\" stroke=\"#111111\" stroke-width=\"1\"/>\n",
                        width - 24
                    ));
                }
                FootingRule::Double => {
                    let bot1 = y + 4;
                    let bot2 = y + 7;
                    svg.push_str(&format!(
                        "  <line class=\"footing-double\" x1=\"24\" y1=\"{bot1}\" x2=\"{}\" y2=\"{bot1}\" stroke=\"#111111\" stroke-width=\"1\"/>\n",
                        width - 24
                    ));
                    svg.push_str(&format!(
                        "  <line class=\"footing-double\" x1=\"24\" y1=\"{bot2}\" x2=\"{}\" y2=\"{bot2}\" stroke=\"#111111\" stroke-width=\"1\"/>\n",
                        width - 24
                    ));
                }
            }
            y += 26;
        }
        y += 16;
    }

    svg.push_str("</svg>\n");
    Ok(svg.into_bytes())
}

/// The lowest baseline a table row is drawn at; a row below it starts a
/// new page.
const PDF_BOTTOM: i64 = 48;

/// Font resources shared by every page.
const PAGE_RESOURCES: &str = "/Resources << /Font << /F1 4 0 R >> >>";
const PDF_COORDINATE_SCALE: i128 = 100_000_000;

struct PdfTableLayout {
    /// Each column's left edge and width, in whole PDF points.
    columns: Vec<(i128, i128)>,
    right: i128,
}

fn pdf_layout_error() -> StatementError {
    StatementError::Input("PDF column geometry has an invalid scale or integer range".into())
}

/// Measure exactly the glyphs `escape_pdf_string` will put on the page.
fn pdf_text_width(font: &Font, text: &str, size: i128) -> Result<i128, StatementError> {
    let advance = text
        .chars()
        .try_fold(0_i128, |advance, ch| {
            let displayed = if ch.is_ascii_graphic() || ch == ' ' {
                ch
            } else {
                '?'
            };
            advance.checked_add(i128::from(font.advance_width(font.glyph_index(displayed))))
        })
        .ok_or_else(pdf_layout_error)?;
    advance
        .checked_mul(size)
        .and_then(|value| value.checked_mul(PDF_COORDINATE_SCALE))
        .and_then(|value| value.checked_div(i128::from(font.units_per_em)))
        .ok_or_else(pdf_layout_error)
}

fn pdf_text_width_points(font: &Font, text: &str, size: i128) -> Result<i128, StatementError> {
    pdf_text_width(font, text, size)?
        .checked_add(99_999_999)
        .and_then(|value| value.checked_div(PDF_COORDINATE_SCALE))
        .ok_or_else(pdf_layout_error)
}

fn pdf_page_width(content_right: i128) -> Result<i128, StatementError> {
    let width = content_right
        .checked_add(36)
        .ok_or_else(pdf_layout_error)?
        .max(612);
    // Adobe PDF Reference 1.7, Appendix C: default user-space dimensions
    // cannot exceed 14,400 units. This renderer does not set /UserUnit.
    if width > 14_400 {
        return Err(StatementError::Input(
            "PDF content exceeds the 14400-unit page limit; reduce columns or label length, or render HTML".into(),
        ));
    }
    Ok(width)
}

fn pdf_columns(widths: &[i128]) -> Result<PdfTableLayout, StatementError> {
    let mut left = 36_i128;
    let mut columns = Vec::with_capacity(widths.len());
    for &width in widths {
        columns.push((left, width));
        left = left.checked_add(width).ok_or_else(pdf_layout_error)?;
    }
    Ok(PdfTableLayout {
        columns,
        right: left.max(576),
    })
}

fn pdf_row_fits(
    table: &MarkdownTable,
    cells: &[String],
    layout: &PdfTableLayout,
    font: &Font,
) -> Result<bool, StatementError> {
    let mut previous_end = None;
    let limit = layout
        .right
        .checked_sub(6)
        .and_then(|value| value.checked_mul(PDF_COORDINATE_SCALE))
        .ok_or_else(pdf_layout_error)?;
    for (index, text) in cells
        .iter()
        .enumerate()
        .filter(|(_, text)| !text.is_empty())
    {
        let x = pdf_cell_x(table, index, text, font, layout)?;
        let end = x
            .checked_add(pdf_text_width(font, text, 8)?)
            .ok_or_else(pdf_layout_error)?;
        if end > limit || previous_end.is_some_and(|previous| x < previous) {
            return Ok(false);
        }
        if table.alignments.get(index) == Some(&ColumnAlignment::Right) {
            let &(left, width) = layout.columns.get(index).ok_or_else(pdf_layout_error)?;
            let right = left
                .checked_add(width)
                .and_then(|value| value.checked_sub(6))
                .and_then(|value| value.checked_mul(PDF_COORDINATE_SCALE))
                .ok_or_else(pdf_layout_error)?;
            if end > right {
                return Ok(false);
            }
        }
        previous_end = Some(end.checked_add(600_000_000).ok_or_else(pdf_layout_error)?);
    }
    Ok(true)
}

fn pdf_table_layout(table: &MarkdownTable, font: &Font) -> Result<PdfTableLayout, StatementError> {
    let count = table.headers.len();
    if count == 0
        || table.alignments.len() != count
        || table.rows.iter().any(|row| row.cells.len() != count)
    {
        return Err(StatementError::Input(
            "PDF table headers, alignments and row widths must agree".into(),
        ));
    }
    let count_wide = i128::try_from(count).map_err(|_| pdf_layout_error())?;
    let width = 540_i128
        .checked_div(count_wide)
        .ok_or_else(pdf_layout_error)?;
    let mut widths = vec![width; count];
    let initial = pdf_columns(&widths)?;
    let mut fits = true;
    for cells in std::iter::once(table.headers.as_slice())
        .chain(table.rows.iter().map(|row| row.cells.as_slice()))
    {
        if !pdf_row_fits(table, cells, &initial, font)? {
            fits = false;
            break;
        }
    }
    if fits {
        return Ok(initial);
    }
    // Retain existing geometry when the text fits. Crowded tables receive
    // full measured columns; no amount is clipped, shortened or scaled down.
    for cells in std::iter::once(table.headers.as_slice())
        .chain(table.rows.iter().map(|row| row.cells.as_slice()))
    {
        for (width, text) in widths.iter_mut().zip(cells) {
            *width = (*width).max(
                pdf_text_width_points(font, text, 8)?
                    .checked_add(12)
                    .ok_or_else(pdf_layout_error)?,
            );
        }
    }
    let expanded = pdf_columns(&widths)?;
    pdf_page_width(expanded.right)?;
    Ok(expanded)
}

/// PDF coordinates and font metrics use fixed decimal presentation units;
/// accounting amounts have already been formatted by the exact Markdown IR.
fn pdf_number(hundred_millionths: i128) -> String {
    let magnitude = hundred_millionths.unsigned_abs();
    format!(
        "{}{}.{:08}",
        if hundred_millionths < 0 { "-" } else { "" },
        magnitude / 100_000_000,
        magnitude % 100_000_000
    )
}

fn pdf_font_metric(font: &Font, value: i64) -> Result<String, StatementError> {
    let scaled = i128::from(value)
        .checked_mul(100_000_000_000)
        .and_then(|value| value.checked_div(i128::from(font.units_per_em)))
        .ok_or_else(|| {
            StatementError::Input("PDF font metric has an invalid scale or range".into())
        })?;
    Ok(pdf_number(scaled))
}

fn pdf_cell_x(
    table: &MarkdownTable,
    index: usize,
    text: &str,
    font: &Font,
    layout: &PdfTableLayout,
) -> Result<i128, StatementError> {
    let &(left_points, width) = layout.columns.get(index).ok_or_else(pdf_layout_error)?;
    let left = left_points
        .checked_mul(PDF_COORDINATE_SCALE)
        .ok_or_else(pdf_layout_error)?;
    let x = match table.alignments.get(index) {
        Some(ColumnAlignment::Right) => {
            let text_width = pdf_text_width(font, text, 8)?;
            let right = left_points
                .checked_add(width)
                .and_then(|value| value.checked_sub(6))
                .and_then(|value| value.checked_mul(PDF_COORDINATE_SCALE))
                .ok_or_else(pdf_layout_error)?;
            left.max(right.checked_sub(text_width).ok_or_else(pdf_layout_error)?)
        }
        _ => left,
    };
    Ok(x)
}

/// One content stream per page. A table that does not fit continues on the
/// next page with its unit line and column headers repeated: no row is ever
/// dropped, and a statement that fits one page renders exactly as before.
fn build_pdf_content_streams(
    ir: &StatementMarkdownIr,
    title: &str,
    metadata: &str,
    tables: &[(&MarkdownTable, PdfTableLayout)],
    font: &Font,
) -> Result<Vec<String>, StatementError> {
    let mut pages = Vec::new();
    let mut s = String::new();
    let mut y: i64 = 750;
    s.push_str("BT /F1 11 Tf 36 766 Td (");
    s.push_str(&escape_pdf_string(title));
    s.push_str(") Tj ET\n");

    s.push_str(&format!("BT /F1 8 Tf 36 {y} Td ("));
    s.push_str(&escape_pdf_string(metadata));
    s.push_str(") Tj ET\n");
    y -= 20;

    for (table, layout) in tables {
        y = render_pdf_table(&mut pages, &mut s, ir, table, y, font, layout)?;
        y -= 12;
    }
    pages.push(s);
    Ok(pages)
}

/// Close the current page and open the next one under a continuation line;
/// returns the first baseline below it.
fn next_pdf_page(pages: &mut Vec<String>, s: &mut String, ir: &StatementMarkdownIr) -> i64 {
    pages.push(std::mem::take(s));
    s.push_str("BT /F1 8 Tf 36 766 Td (");
    s.push_str(&escape_pdf_string(&format!(
        "{} (v{}), continued: page {}",
        ir.definition_name,
        ir.definition_version,
        pages.len() + 1
    )));
    s.push_str(") Tj ET\n");
    750
}

fn render_pdf_table(
    pages: &mut Vec<String>,
    s: &mut String,
    ir: &StatementMarkdownIr,
    table: &MarkdownTable,
    mut y: i64,
    font: &Font,
    layout: &PdfTableLayout,
) -> Result<i64, StatementError> {
    // Reserve the unit line and column headers even for an empty table;
    // any first data row also stays above the bottom margin.
    if y - 28 < PDF_BOTTOM {
        y = next_pdf_page(pages, s, ir);
    }
    y = render_pdf_table_heading(s, table, y, false, font, layout)?;
    for row in &table.rows {
        if y < PDF_BOTTOM {
            y = next_pdf_page(pages, s, ir);
            y = render_pdf_table_heading(s, table, y, true, font, layout)?;
        }
        render_pdf_row(s, table, row, y, font, layout)?;
        y -= 14;
    }
    Ok(y)
}

fn render_pdf_table_heading(
    s: &mut String,
    table: &MarkdownTable,
    mut y: i64,
    continued: bool,
    font: &Font,
    layout: &PdfTableLayout,
) -> Result<i64, StatementError> {
    s.push_str(&format!("BT /F1 9 Tf 36 {y} Td ("));
    s.push_str(&escape_pdf_string(&format!(
        "Unit: {} (id={}, scale={}){}",
        table.unit_code,
        table.unit_id,
        table.unit_scale,
        if continued { ", continued" } else { "" }
    )));
    s.push_str(") Tj ET\n");
    y -= 14;

    for (idx, header) in table.headers.iter().enumerate() {
        let x = pdf_number(pdf_cell_x(table, idx, header, font, layout)?);
        s.push_str(&format!(
            "BT /F1 8 Tf {x} {y} Td ({}) Tj ET\n",
            escape_pdf_string(header)
        ));
    }
    let header_line_y = y - 3;
    let right = layout.right;
    s.push_str(&format!(
        "1 w 36 {header_line_y} m {right} {header_line_y} l S\n"
    ));
    Ok(y - 14)
}

fn render_pdf_row(
    s: &mut String,
    table: &MarkdownTable,
    row: &MarkdownRow,
    y: i64,
    font: &Font,
    layout: &PdfTableLayout,
) -> Result<(), StatementError> {
    let right = layout.right;
    if matches!(row.footing, FootingRule::Single | FootingRule::Double) {
        let top_y = y + 9;
        s.push_str(&format!("1 w 36 {top_y} m {right} {top_y} l S\n"));
    }
    for (idx, cell) in row.cells.iter().enumerate() {
        let x = pdf_number(pdf_cell_x(table, idx, cell, font, layout)?);
        s.push_str(&format!(
            "BT /F1 8 Tf {x} {y} Td ({}) Tj ET\n",
            escape_pdf_string(cell)
        ));
    }
    match row.footing {
        FootingRule::None => {}
        FootingRule::Single => {
            let bot_y = y - 3;
            s.push_str(&format!(
                "% footing:single {}\n1 w 36 {bot_y} m {right} {bot_y} l S\n",
                escape_pdf_string(&row.line_code)
            ));
        }
        FootingRule::Double => {
            let bot1 = y - 2;
            let bot2 = y - 5;
            s.push_str(&format!(
                "% footing:double {}\n1 w 36 {bot1} m {right} {bot1} l 36 {bot2} m {right} {bot2} l S\n",
                escape_pdf_string(&row.line_code)
            ));
        }
    }
    Ok(())
}

fn render_pdf_internal(
    ir: &StatementMarkdownIr,
    creation_epoch_secs: u64,
    pdfa_2b: bool,
) -> Result<Vec<u8>, StatementError> {
    let font = Font::parse_static(fmd_font::bundled::CM_TYPEWRITER)
        .map_err(|error| StatementError::Input(format!("bundled PDF font: {error}")))?;
    if font.units_per_em == 0
        || !font.has_glyf_outlines()
        || (' '..='~').any(|ch| font.glyph_index(ch) == 0)
    {
        return Err(StatementError::Input(
            "bundled PDF font must contain TrueType outlines and every printable ASCII glyph"
                .into(),
        ));
    }
    let ir_digest = ir.digest()?;
    let ir_digest_hex = hex_bytes(&ir_digest.0);
    let created_iso = format_utc_epoch_iso8601(creation_epoch_secs);
    let created_pdf = format_utc_epoch_pdf_date(creation_epoch_secs);
    let title = format!(
        "FrankenAccounting Statement: {} (v{})",
        ir.definition_name, ir.definition_version
    );
    let metadata = format!(
        "Book: {}  Known-At: {}  Created: {}  IR: {}",
        ir.book_id.to_hex(),
        ir.known_at,
        created_iso,
        &ir_digest_hex[..16]
    );
    let mut page_width = 612_i128;
    for (text, size) in [(title.as_str(), 11), (metadata.as_str(), 8)] {
        let right = pdf_text_width_points(&font, text, size)?
            .checked_add(36)
            .ok_or_else(pdf_layout_error)?;
        page_width = page_width.max(pdf_page_width(right)?);
    }
    let mut tables = Vec::with_capacity(ir.tables.len());
    for table in &ir.tables {
        let layout = pdf_table_layout(table, &font)?;
        page_width = page_width.max(pdf_page_width(layout.right)?);
        let heading = format!(
            "Unit: {} (id={}, scale={}), continued",
            table.unit_code, table.unit_id, table.unit_scale
        );
        let right = pdf_text_width_points(&font, &heading, 9)?
            .checked_add(36)
            .ok_or_else(pdf_layout_error)?;
        page_width = page_width.max(pdf_page_width(right)?);
        tables.push((table, layout));
    }
    let content_streams = build_pdf_content_streams(ir, &title, &metadata, &tables, &font)?;
    let page_dict_tail = format!("/MediaBox [0 0 {page_width} 792] {PAGE_RESOURCES}");
    let content_stream = &content_streams[0];
    // Page 1 keeps objects 3 (page) and 8 (contents); every later page is a
    // (page, contents) pair numbered from 10, after the Info object.
    let more_pages = &content_streams[1..];
    let kids = std::iter::once("3 0 R".to_string())
        .chain((0..more_pages.len()).map(|i| format!("{} 0 R", 10 + 2 * i)))
        .collect::<Vec<_>>()
        .join(" ");

    let xmp_packet = format!(
        "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
         <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n\
           <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n\
             <rdf:Description rdf:about=\"\"\n\
                 xmlns:pdfaid=\"http://www.aiim.org/pdfa/ns/id/\"\n\
                 xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\"\n\
                 xmlns:dc=\"http://purl.org/dc/elements/1.1/\"\n\
                 xmlns:fa=\"https://frankenaccounting.dev/ns/1.0/\">\n\
               <pdfaid:part>2</pdfaid:part>\n\
               <pdfaid:conformance>B</pdfaid:conformance>\n\
               <xmp:CreateDate>{created_iso}</xmp:CreateDate>\n\
               <xmp:ModifyDate>{created_iso}</xmp:ModifyDate>\n\
               <xmp:CreatorTool>FrankenAccounting fa-statements</xmp:CreatorTool>\n\
               <dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">{}</rdf:li></rdf:Alt></dc:title>\n\
               <fa:irDigest>{ir_digest_hex}</fa:irDigest>\n\
             </rdf:Description>\n\
             <rdf:Description rdf:about=\"\"\n\
                 xmlns:pdfaExtension=\"http://www.aiim.org/pdfa/ns/extension/\"\n\
                 xmlns:pdfaSchema=\"http://www.aiim.org/pdfa/ns/schema#\"\n\
                 xmlns:pdfaProperty=\"http://www.aiim.org/pdfa/ns/property#\">\n\
               <pdfaExtension:schemas><rdf:Bag><rdf:li rdf:parseType=\"Resource\">\n\
                 <pdfaSchema:schema>FrankenAccounting statement provenance</pdfaSchema:schema>\n\
                 <pdfaSchema:namespaceURI>https://frankenaccounting.dev/ns/1.0/</pdfaSchema:namespaceURI>\n\
                 <pdfaSchema:prefix>fa</pdfaSchema:prefix>\n\
                 <pdfaSchema:property><rdf:Seq><rdf:li rdf:parseType=\"Resource\">\n\
                   <pdfaProperty:name>irDigest</pdfaProperty:name>\n\
                   <pdfaProperty:valueType>Text</pdfaProperty:valueType>\n\
                   <pdfaProperty:category>external</pdfaProperty:category>\n\
                   <pdfaProperty:description>Domain-separated digest of the canonical statement Markdown IR</pdfaProperty:description>\n\
                 </rdf:li></rdf:Seq></pdfaSchema:property>\n\
               </rdf:li></rdf:Bag></pdfaExtension:schemas>\n\
             </rdf:Description>\n\
           </rdf:RDF>\n\
         </x:xmpmeta>\n\
         <?xpacket end=\"w\"?>",
        escape_html(&ir.definition_name)
    );

    // The first-party builder supplies a complete tag directory and payloads.
    // Its fixed D50 RGB matrix uses a gamma-2.2 approximation, not the complete
    // IEC piecewise transfer function; the output intent names that distinction.
    let icc_bytes = franken_markdown::pdfa::compact_srgb_icc();

    let catalog_obj = if pdfa_2b {
        "<< /Type /Catalog /Pages 2 0 R /Metadata 5 0 R /OutputIntents [6 0 R] /Lang (en-US) >>"
            .to_string()
    } else {
        "<< /Type /Catalog /Pages 2 0 R /Metadata 5 0 R >>".to_string()
    };

    // Keep page/content identities stable; append the font's descriptor,
    // immutable program and Unicode map after every page.
    let descriptor_id = 10 + 2 * more_pages.len();
    let program_id = descriptor_id + 1;
    let unicode_id = descriptor_id + 2;
    let widths = (' '..='~')
        .map(|ch| pdf_font_metric(&font, i64::from(font.advance_width(font.glyph_index(ch)))))
        .collect::<Result<Vec<_>, _>>()?
        .join(" ");
    let mut objects: Vec<Vec<u8>> = vec![
        catalog_obj.into_bytes(),
        format!(
            "<< /Type /Pages /Kids [{kids}] /Count {} >>",
            content_streams.len()
        )
        .into_bytes(),
        format!("<< /Type /Page /Parent 2 0 R {page_dict_tail} /Contents 8 0 R >>").into_bytes(),
        format!("<< /Type /Font /Subtype /TrueType /BaseFont /CMUTypewriter-Regular /Encoding /WinAnsiEncoding /FirstChar 32 /LastChar 126 /Widths [{widths}] /FontDescriptor {descriptor_id} 0 R /ToUnicode {unicode_id} 0 R >>").into_bytes(),
        format!(
            "<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n{}\nendstream",
            xmp_packet.len(),
            xmp_packet
        )
        .into_bytes(),
        b"<< /Type /OutputIntent /S /GTS_PDFA1 /OutputConditionIdentifier (FrankenMarkdown compact D50 RGB) /Info (First-party compact RGB profile; gamma-2.2 approximation) /DestOutputProfile 7 0 R >>".to_vec(),
        {
            let mut v = format!("<< /N 3 /Length {} >>\nstream\n", icc_bytes.len()).into_bytes();
            v.extend_from_slice(&icc_bytes);
            v.extend_from_slice(b"\nendstream");
            v
        },
        format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            content_stream.len(),
            content_stream
        )
        .into_bytes(),
        format!(
            "<< /Title ({}) /Creator (FrankenAccounting fa-statements) /Producer (FrankenAccounting fa-statements) /CreationDate ({created_pdf}) /ModDate ({created_pdf}) >>",
            escape_pdf_string(&ir.definition_name)
        )
        .into_bytes(),
    ];
    for (i, stream) in more_pages.iter().enumerate() {
        let contents = 11 + 2 * i;
        objects.push(
            format!("<< /Type /Page /Parent 2 0 R {page_dict_tail} /Contents {contents} 0 R >>")
                .into_bytes(),
        );
        objects.push(
            format!(
                "<< /Length {} >>\nstream\n{}\nendstream",
                stream.len(),
                stream
            )
            .into_bytes(),
        );
    }
    let bbox = font
        .font_bbox()
        .ok_or_else(|| StatementError::Input("bundled PDF font has no bounding box".into()))?;
    let bbox = bbox
        .iter()
        .map(|&value| pdf_font_metric(&font, i64::from(value)))
        .collect::<Result<Vec<_>, _>>()?
        .join(" ");
    objects.push(format!(
        "<< /Type /FontDescriptor /FontName /CMUTypewriter-Regular /Flags 33 /FontBBox [{bbox}] /ItalicAngle 0 /Ascent {} /Descent {} /CapHeight {} /StemV 80 /FontFile2 {program_id} 0 R >>",
        pdf_font_metric(&font, i64::from(font.ascent))?,
        pdf_font_metric(&font, i64::from(font.descent))?,
        pdf_font_metric(&font, i64::from(font.ascent))?,
    ).into_bytes());
    let program = fmd_font::bundled::CM_TYPEWRITER;
    let mut embedded = format!(
        "<< /Length {} /Length1 {} >>\nstream\n",
        program.len(),
        program.len()
    )
    .into_bytes();
    embedded.extend_from_slice(program);
    embedded.extend_from_slice(b"\nendstream");
    objects.push(embedded);
    let unicode = b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /FAAscii def\n/CMapType 2 def\n1 begincodespacerange\n<00> <FF>\nendcodespacerange\n1 beginbfrange\n<20> <7E> <0020>\nendbfrange\nendcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n";
    let mut mapping = format!("<< /Length {} >>\nstream\n", unicode.len()).into_bytes();
    mapping.extend_from_slice(unicode);
    mapping.extend_from_slice(b"\nendstream");
    objects.push(mapping);

    let mut out = Vec::with_capacity(4096 + content_streams.iter().map(String::len).sum::<usize>());
    out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets = Vec::with_capacity(objects.len());
    for (idx, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        let obj_num = idx + 1;
        out.extend_from_slice(format!("{obj_num} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }

    let xref_offset = out.len();
    out.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for offset in &offsets {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    let id_token = &ir_digest_hex[..32];
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 9 0 R /ID [<{id_token}> <{id_token}>] >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    Ok(out)
}

/// Render a `StatementMarkdownIr` into deterministic PDF 1.7 bytes (`fa-cet`).
pub fn render_pdf(
    ir: &StatementMarkdownIr,
    creation_epoch_secs: u64,
) -> Result<Vec<u8>, StatementError> {
    render_pdf_internal(ir, creation_epoch_secs, false)
}

/// Render a `StatementMarkdownIr` into deterministic PDF/A-2b (ISO 19005-2) bytes (`fa-cet`).
pub fn render_pdfa(
    ir: &StatementMarkdownIr,
    creation_epoch_secs: u64,
) -> Result<Vec<u8>, StatementError> {
    render_pdf_internal(ir, creation_epoch_secs, true)
}

/// Validation receipt returned by `validate_pdfa2b` (`fa-cet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdfaValidationReceipt {
    pub pdf_version: String,
    pub pdfa_part: u8,
    pub pdfa_conformance: String,
    /// Expected RGB output-intent hooks are present. This structural receipt
    /// does not establish color-calibration accuracy or full ISO conformance.
    pub has_rgb_output_intent: bool,
    pub has_binary_comment_marker: bool,
    pub has_trailer_id: bool,
    pub embedded_ir_digest_hex: String,
    pub creation_date_iso: String,
    pub single_footing_count: usize,
    pub double_footing_count: usize,
}

/// Inspect this renderer's PDF/A structure and provenance metadata (`fa-cet`).
/// This is not an ISO conformance validator; external PDF/A validation remains
/// required. In particular, token presence does not authenticate a font program.
pub fn validate_pdfa2b(pdf_bytes: &[u8]) -> Result<PdfaValidationReceipt, StatementError> {
    if !pdf_bytes.starts_with(b"%PDF-1.7\n") {
        return Err(StatementError::Input(
            "PDF/A-2b validation failed: missing %PDF-1.7 header".into(),
        ));
    }
    let has_binary_comment_marker = pdf_bytes
        .get(9..15)
        .is_some_and(|slice| slice[0] == b'%' && slice[1..5].iter().all(|&b| b >= 0x80));
    if !has_binary_comment_marker {
        return Err(StatementError::Input(
            "PDF/A-2b validation failed: missing high-bit binary comment line after header".into(),
        ));
    }
    let text = String::from_utf8_lossy(pdf_bytes);
    if !text.contains("/Subtype /TrueType")
        || !text.contains("/FontFile2 ")
        || !text.contains("/ToUnicode ")
    {
        return Err(StatementError::Input(
            "PDF/A structure requires an embedded TrueType font and Unicode mapping".into(),
        ));
    }
    if !text.contains(
        "<pdfaSchema:namespaceURI>https://frankenaccounting.dev/ns/1.0/</pdfaSchema:namespaceURI>",
    ) || !text.contains("<pdfaSchema:prefix>fa</pdfaSchema:prefix>")
        || !text.contains("<pdfaProperty:name>irDigest</pdfaProperty:name>")
        || !text.contains("<pdfaProperty:valueType>Text</pdfaProperty:valueType>")
    {
        return Err(StatementError::Input(
            "PDF/A structure requires the declared Text-valued fa:irDigest extension".into(),
        ));
    }
    if !text.contains("<pdfaid:part>2</pdfaid:part>") {
        return Err(StatementError::Input(
            "PDF/A-2b validation failed: XMP metadata missing <pdfaid:part>2</pdfaid:part>".into(),
        ));
    }
    if !text.contains("<pdfaid:conformance>B</pdfaid:conformance>") {
        return Err(StatementError::Input(
            "PDF/A-2b validation failed: XMP metadata missing <pdfaid:conformance>B</pdfaid:conformance>".into(),
        ));
    }
    let has_rgb_output_intent = text.contains("/OutputIntents")
        && text.contains("/S /GTS_PDFA1")
        && text.contains("/DestOutputProfile");
    if !has_rgb_output_intent {
        return Err(StatementError::Input(
            "PDF/A-2b validation failed: missing /OutputIntents /GTS_PDFA1 with /DestOutputProfile"
                .into(),
        ));
    }
    let has_trailer_id = text.contains("/ID [<") && text.ends_with("%%EOF\n");
    if !has_trailer_id {
        return Err(StatementError::Input(
            "PDF/A-2b validation failed: missing trailer /ID or trailing %%EOF".into(),
        ));
    }
    let embedded_ir_digest_hex = extract_between(&text, "<fa:irDigest>", "</fa:irDigest>")
        .ok_or_else(|| {
            StatementError::Input("PDF/A-2b validation failed: missing <fa:irDigest> in XMP".into())
        })?
        .to_string();
    let creation_date_iso = extract_between(&text, "<xmp:CreateDate>", "</xmp:CreateDate>")
        .ok_or_else(|| {
            StatementError::Input(
                "PDF/A-2b validation failed: missing <xmp:CreateDate> in XMP".into(),
            )
        })?
        .to_string();
    let single_footing_count = text.matches("% footing:single ").count();
    let double_footing_count = text.matches("% footing:double ").count();

    Ok(PdfaValidationReceipt {
        pdf_version: "1.7".to_string(),
        pdfa_part: 2,
        pdfa_conformance: "B".to_string(),
        has_rgb_output_intent,
        has_binary_comment_marker,
        has_trailer_id,
        embedded_ir_digest_hex,
        creation_date_iso,
        single_footing_count,
        double_footing_count,
    })
}

fn extract_between<'a>(haystack: &'a str, start_tag: &str, end_tag: &str) -> Option<&'a str> {
    let start = haystack.find(start_tag)? + start_tag.len();
    let rest = &haystack[start..];
    let end = rest.find(end_tag)?;
    Some(&rest[..end])
}

/// Receipt returned by a supervised `franken_markdown` (`fmd`) subprocess render (`fa-cet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FmdRenderReceipt {
    pub format: StatementRenderFormat,
    pub ir_digest: Oid,
    pub output_digest: Oid,
    pub output_bytes: Vec<u8>,
    pub output_path: PathBuf,
    pub source_date_epoch: u64,
}

fn resolve_fmd_bin(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    let local_bin = Path::new("/home/ubuntu/.local/bin/fmd");
    if local_bin.exists() {
        return local_bin.to_path_buf();
    }
    PathBuf::from("fmd")
}

/// Invoke `franken_markdown` (`fmd render --no-config`) with `SOURCE_DATE_EPOCH` set to
/// `creation_epoch_secs` (`fa-cet`).
///
/// If `fmd` is not installed on the host, returns `StatementError::Input` naming the install hint.
pub fn invoke_fmd_render(
    ir: &StatementMarkdownIr,
    format: StatementRenderFormat,
    creation_epoch_secs: u64,
    out_path: &Path,
    fmd_bin: Option<&Path>,
) -> Result<FmdRenderReceipt, StatementError> {
    let ir_digest = ir.digest()?;
    if format == StatementRenderFormat::Markdown {
        let bytes = ir.markdown.as_bytes().to_vec();
        std::fs::write(out_path, &bytes).map_err(|e| {
            StatementError::Input(format!(
                "failed to write Markdown output to {out_path:?}: {e}"
            ))
        })?;
        let output_digest = Oid(domain_digest(b"fa:rendered-statement:v1", &[&bytes]));
        return Ok(FmdRenderReceipt {
            format,
            ir_digest,
            output_digest,
            output_bytes: bytes,
            output_path: out_path.to_path_buf(),
            source_date_epoch: creation_epoch_secs,
        });
    }

    let bin = resolve_fmd_bin(fmd_bin);
    let to_arg = match format {
        StatementRenderFormat::Html => "html",
        StatementRenderFormat::Svg => "svg",
        StatementRenderFormat::Pdf | StatementRenderFormat::Pdfa2b => "pdf",
        StatementRenderFormat::Markdown => unreachable!(),
    };
    let mut cmd = Command::new(&bin);
    cmd.env("SOURCE_DATE_EPOCH", creation_epoch_secs.to_string())
        .arg("render")
        .arg("--no-config")
        .arg("--no-remote-images")
        .arg("--text")
        .arg(&ir.markdown)
        .arg("--to")
        .arg(to_arg)
        .arg("--out")
        .arg(out_path);
    if format == StatementRenderFormat::Pdfa2b {
        cmd.arg("--pdf-a").arg("2b").arg("--pdf-a-strict");
    }

    let output = cmd.output().map_err(|err| {
        StatementError::Input(format!(
            "franken_markdown (`fmd`) binary `{}` unavailable ({err}); install from /data/projects/franken_markdown or use fa-statements native render_html/render_svg/render_pdf/render_pdfa",
            bin.display()
        ))
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(StatementError::Input(format!(
            "fmd render failed with status {:?}: {}",
            output.status.code(),
            stderr.trim()
        )));
    }
    let output_bytes = std::fs::read(out_path).map_err(|e| {
        StatementError::Input(format!(
            "failed to read fmd rendered output at {}: {e}",
            out_path.display()
        ))
    })?;
    let output_digest = Oid(domain_digest(b"fa:rendered-statement:v1", &[&output_bytes]));
    Ok(FmdRenderReceipt {
        format,
        ir_digest,
        output_digest,
        output_bytes,
        output_path: out_path.to_path_buf(),
        source_date_epoch: creation_epoch_secs,
    })
}

/// Directed edge kind in a lineage / flow-of-funds exhibit (`fa-949`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineageEdgeKind {
    Supersedes,
    Resolves,
    Settles,
    Unsettles,
}

impl LineageEdgeKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Supersedes => "SUPERSEDES",
            Self::Resolves => "RESOLVES",
            Self::Settles => "SETTLES",
            Self::Unsettles => "UNSETTLES",
        }
    }
}

/// One entry vertex in a lineage / flow-of-funds exhibit (`fa-949`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageDiagramNode {
    pub entry_vid_hex: String,
    pub entry_class: String,
    pub effective_date: String,
    pub recorded_at: u64,
    pub live: bool,
    pub amount_summary: String,
}

/// One directed edge in a lineage / flow-of-funds exhibit (`fa-949`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageDiagramEdge {
    pub from_entry_vid_hex: String,
    pub to_entry_vid_hex: String,
    pub kind: LineageEdgeKind,
    pub detail: String,
}

/// Deterministic Markdown IR and SVG flowchart for a supersession/settlement lineage graph (`fa-949`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageDiagramIr {
    pub book_id: Id128,
    pub known_at: u64,
    pub root_entry_vid_hex: String,
    pub markdown: String,
    pub svg: String,
    pub digest: Oid,
}

/// Render a deterministic lineage / flow-of-funds exhibit as both Markdown (with embedded
/// flowchart block) and zero-float SVG (`fa-949`).
pub fn render_lineage_diagram(
    book_id: Id128,
    known_at: u64,
    root_entry_vid_hex: &str,
    nodes: &[LineageDiagramNode],
    edges: &[LineageDiagramEdge],
) -> Result<LineageDiagramIr, StatementError> {
    if nodes.is_empty() {
        return Err(StatementError::Input(
            "lineage diagram requires at least one entry node".into(),
        ));
    }
    let mut sorted_nodes = nodes.to_vec();
    sorted_nodes.sort_by(|a, b| {
        a.recorded_at
            .cmp(&b.recorded_at)
            .then_with(|| a.entry_vid_hex.cmp(&b.entry_vid_hex))
    });
    let mut seen_nodes = std::collections::BTreeSet::new();
    for node in &sorted_nodes {
        if !seen_nodes.insert(node.entry_vid_hex.as_str()) {
            return Err(StatementError::Input(format!(
                "duplicate lineage node `{}`",
                node.entry_vid_hex
            )));
        }
    }
    let mut sorted_edges = edges.to_vec();
    sorted_edges.sort_by(|a, b| {
        a.from_entry_vid_hex
            .cmp(&b.from_entry_vid_hex)
            .then_with(|| a.to_entry_vid_hex.cmp(&b.to_entry_vid_hex))
            .then_with(|| a.kind.label().cmp(b.kind.label()))
            .then_with(|| a.detail.cmp(&b.detail))
    });

    let mut md = format!(
        "# Lineage Exhibit: `{root_entry_vid_hex}`\n\n- Book: `{}`\n- Known-At Sequence: `{known_at}`\n\n```mermaid\nflowchart LR\n",
        book_id.to_hex()
    );
    for (idx, n) in sorted_nodes.iter().enumerate() {
        let short_id = short_prefix(&n.entry_vid_hex, 8);
        let status = if n.live { "LIVE" } else { "SUPERSEDED" };
        md.push_str(&format!(
            "  N{idx}[\"{} ({}) | {} | seq {} | {} | {status}\"]\n",
            escape_mermaid_label(short_id),
            escape_mermaid_label(&n.entry_class),
            escape_mermaid_label(&n.effective_date),
            n.recorded_at,
            escape_mermaid_label(&n.amount_summary)
        ));
    }
    for e in &sorted_edges {
        let from_idx = sorted_nodes
            .iter()
            .position(|n| n.entry_vid_hex == e.from_entry_vid_hex)
            .ok_or_else(|| {
                StatementError::Input(format!(
                    "lineage edge references unknown source node `{}`",
                    e.from_entry_vid_hex
                ))
            })?;
        let to_idx = sorted_nodes
            .iter()
            .position(|n| n.entry_vid_hex == e.to_entry_vid_hex)
            .ok_or_else(|| {
                StatementError::Input(format!(
                    "lineage edge references unknown target node `{}`",
                    e.to_entry_vid_hex
                ))
            })?;
        md.push_str(&format!(
            "  N{from_idx} -->|\"{} ({})\"| N{to_idx}\n",
            e.kind.label(),
            escape_mermaid_label(&e.detail)
        ));
    }
    md.push_str("```\n");

    let node_count = sorted_nodes.len() as i64;
    let width: i64 = (node_count * 260 + 60).max(560);
    let height: i64 = 240;
    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\">\n\
         <defs><marker id=\"arrow\" viewBox=\"0 0 10 10\" refX=\"10\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto-start-reverse\"><path d=\"M 0 0 L 10 5 L 0 10 z\" fill=\"#222\"/></marker></defs>\n\
         <rect x=\"0\" y=\"0\" width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>\n\
         <text x=\"24\" y=\"32\" font-family=\"monospace\" font-size=\"14\" font-weight=\"bold\">Lineage Exhibit: {} (known_at={known_at})</text>\n",
        escape_html(root_entry_vid_hex)
    );
    for (idx, n) in sorted_nodes.iter().enumerate() {
        let x: i64 = 24 + (idx as i64) * 250;
        let y: i64 = 70;
        let stroke = if n.live { "#006400" } else { "#b00020" };
        let fill = if n.live { "#f0fff4" } else { "#fff5f5" };
        let short_id = short_prefix(&n.entry_vid_hex, 8);
        let status = if n.live { "LIVE" } else { "SUPERSEDED" };
        svg.push_str(&format!(
            "  <g class=\"lineage-node\" data-entry=\"{}\">\n\
               <rect x=\"{x}\" y=\"{y}\" width=\"190\" height=\"84\" rx=\"6\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"2\"/>\n\
               <text x=\"{}\" y=\"{}\" font-family=\"monospace\" font-size=\"11\" font-weight=\"bold\">{} [{status}]</text>\n\
               <text x=\"{}\" y=\"{}\" font-family=\"monospace\" font-size=\"10\">{} · seq {}</text>\n\
               <text x=\"{}\" y=\"{}\" font-family=\"monospace\" font-size=\"10\">{}</text>\n\
               <text x=\"{}\" y=\"{}\" font-family=\"monospace\" font-size=\"10\">{}</text>\n\
             </g>\n",
            escape_html(&n.entry_vid_hex),
            x + 10,
            y + 20,
            escape_html(short_id),
            x + 10,
            y + 38,
            escape_html(&n.entry_class),
            n.recorded_at,
            x + 10,
            y + 54,
            escape_html(&n.effective_date),
            x + 10,
            y + 70,
            escape_html(&n.amount_summary),
        ));
    }
    for e in &sorted_edges {
        let from_idx = sorted_nodes
            .iter()
            .position(|n| n.entry_vid_hex == e.from_entry_vid_hex)
            .unwrap();
        let to_idx = sorted_nodes
            .iter()
            .position(|n| n.entry_vid_hex == e.to_entry_vid_hex)
            .unwrap();
        let x1: i64 = 24 + (from_idx as i64) * 250 + 190;
        let x2: i64 = 24 + (to_idx as i64) * 250;
        let mid_x = (x1 + x2) / 2;
        svg.push_str(&format!(
            "  <g class=\"lineage-edge\" data-kind=\"{}\">\n\
               <line x1=\"{x1}\" y1=\"112\" x2=\"{x2}\" y2=\"112\" stroke=\"#222\" stroke-width=\"2\" marker-end=\"url(#arrow)\"/>\n\
               <text x=\"{mid_x}\" y=\"104\" text-anchor=\"middle\" font-family=\"monospace\" font-size=\"9\">{}</text>\n\
               <text x=\"{mid_x}\" y=\"128\" text-anchor=\"middle\" font-family=\"monospace\" font-size=\"9\">{}</text>\n\
             </g>\n",
            e.kind.label(),
            e.kind.label(),
            escape_html(&e.detail),
        ));
    }
    svg.push_str("</svg>\n");

    let digest = Oid(domain_digest(
        b"fa:lineage-diagram:v1",
        &[md.as_bytes(), svg.as_bytes()],
    ));
    Ok(LineageDiagramIr {
        book_id,
        known_at,
        root_entry_vid_hex: root_entry_vid_hex.to_string(),
        markdown: md,
        svg,
        digest,
    })
}

/// Account or party vertex in a flow-of-funds forensic exhibit (`fa-949`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowOfFundsNode {
    pub code: String,
    pub label: String,
    pub total_inflow: i128,
    pub total_outflow: i128,
}

/// Directed monetary flow edge between two accounts/parties in a flow-of-funds exhibit (`fa-949`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowOfFundsEdge {
    pub from_code: String,
    pub to_code: String,
    pub amount_mantissa: i128,
    pub entry_count: u64,
}

/// Deterministic Markdown flowchart IR and SVG exhibit for a flow-of-funds graph (`fa-949`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowOfFundsExhibit {
    pub book_id: Id128,
    pub known_at: u64,
    pub unit_code: String,
    pub unit_scale: u8,
    pub markdown: String,
    pub svg: String,
    pub digest: Oid,
}

/// Render a deterministic flow-of-funds exhibit (Markdown flowchart + zero-float SVG, `fa-949`).
pub fn render_flow_of_funds_diagram(
    book_id: Id128,
    known_at: u64,
    unit_code: &str,
    unit_scale: u8,
    nodes: &[FlowOfFundsNode],
    edges: &[FlowOfFundsEdge],
) -> Result<FlowOfFundsExhibit, StatementError> {
    if nodes.is_empty() {
        return Err(StatementError::Input(
            "flow-of-funds diagram requires at least one node".into(),
        ));
    }
    let mut sorted_nodes = nodes.to_vec();
    sorted_nodes.sort_by(|a, b| a.code.cmp(&b.code));
    if let Some(pair) = sorted_nodes.windows(2).find(|w| w[0].code == w[1].code) {
        return Err(StatementError::Input(format!(
            "duplicate flow-of-funds node `{}`",
            pair[0].code
        )));
    }
    let mut sorted_edges = edges.to_vec();
    sorted_edges.sort_by(|a, b| {
        a.from_code
            .cmp(&b.from_code)
            .then_with(|| a.to_code.cmp(&b.to_code))
            .then_with(|| a.amount_mantissa.cmp(&b.amount_mantissa))
            .then_with(|| a.entry_count.cmp(&b.entry_count))
    });
    let unit_code_md = escape_mermaid_label(unit_code);
    let unit_code_svg = escape_html(unit_code);

    let mut md = format!(
        "# Flow-of-Funds Exhibit ({unit_code}, scale={unit_scale})\n\n- Book: `{}`\n- Known-At Sequence: `{known_at}`\n\n```mermaid\nflowchart LR\n",
        book_id.to_hex()
    );
    for (idx, n) in sorted_nodes.iter().enumerate() {
        let inflow_str = crate::markdown::format_scaled_i128(n.total_inflow, unit_scale)?;
        let outflow_str = crate::markdown::format_scaled_i128(n.total_outflow, unit_scale)?;
        md.push_str(&format!(
            "  F{idx}[\"{} ({}) | In: {inflow_str} {unit_code_md} | Out: {outflow_str} {unit_code_md}\"]\n",
            escape_mermaid_label(&n.code),
            escape_mermaid_label(&n.label)
        ));
    }
    for e in &sorted_edges {
        if e.amount_mantissa <= 0 {
            return Err(StatementError::Input(
                "flow-of-funds edge amount_mantissa must be strictly positive".into(),
            ));
        }
        let from_idx = sorted_nodes
            .iter()
            .position(|n| n.code == e.from_code)
            .ok_or_else(|| {
                StatementError::Input(format!(
                    "flow-of-funds edge references unknown source `{}`",
                    e.from_code
                ))
            })?;
        let to_idx = sorted_nodes
            .iter()
            .position(|n| n.code == e.to_code)
            .ok_or_else(|| {
                StatementError::Input(format!(
                    "flow-of-funds edge references unknown target `{}`",
                    e.to_code
                ))
            })?;
        let amt_str = crate::markdown::format_scaled_i128(e.amount_mantissa, unit_scale)?;
        md.push_str(&format!(
            "  F{from_idx} -->|\"{amt_str} {unit_code_md} ({} entries)\"| F{to_idx}\n",
            e.entry_count
        ));
    }
    md.push_str("```\n");

    let width: i64 = (sorted_nodes.len() as i64 * 260 + 60).max(560);
    let height: i64 = 240;
    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\">\n\
         <defs><marker id=\"fof-arrow\" viewBox=\"0 0 10 10\" refX=\"10\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto-start-reverse\"><path d=\"M 0 0 L 10 5 L 0 10 z\" fill=\"#003366\"/></marker></defs>\n\
         <rect x=\"0\" y=\"0\" width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>\n\
         <text x=\"24\" y=\"32\" font-family=\"monospace\" font-size=\"14\" font-weight=\"bold\">Flow-of-Funds Exhibit ({unit_code_svg}, known_at={known_at})</text>\n"
    );
    for (idx, n) in sorted_nodes.iter().enumerate() {
        let x: i64 = 24 + (idx as i64) * 250;
        let y: i64 = 70;
        let inflow_str = crate::markdown::format_scaled_i128(n.total_inflow, unit_scale)?;
        let outflow_str = crate::markdown::format_scaled_i128(n.total_outflow, unit_scale)?;
        svg.push_str(&format!(
            "  <g class=\"fof-node\" data-code=\"{}\">\n\
               <rect x=\"{x}\" y=\"{y}\" width=\"190\" height=\"76\" rx=\"6\" fill=\"#f4f8fb\" stroke=\"#003366\" stroke-width=\"2\"/>\n\
               <text x=\"{}\" y=\"{}\" font-family=\"monospace\" font-size=\"11\" font-weight=\"bold\">{} · {}</text>\n\
               <text x=\"{}\" y=\"{}\" font-family=\"monospace\" font-size=\"10\">In:  {inflow_str} {unit_code_svg}</text>\n\
               <text x=\"{}\" y=\"{}\" font-family=\"monospace\" font-size=\"10\">Out: {outflow_str} {unit_code_svg}</text>\n\
             </g>\n",
            escape_html(&n.code),
            x + 10,
            y + 22,
            escape_html(&n.code),
            escape_html(&n.label),
            x + 10,
            y + 42,
            x + 10,
            y + 60,
        ));
    }
    for e in &sorted_edges {
        let from_idx = sorted_nodes
            .iter()
            .position(|n| n.code == e.from_code)
            .unwrap();
        let to_idx = sorted_nodes
            .iter()
            .position(|n| n.code == e.to_code)
            .unwrap();
        let x1: i64 = 24 + (from_idx as i64) * 250 + 190;
        let x2: i64 = 24 + (to_idx as i64) * 250;
        let mid_x = (x1 + x2) / 2;
        let amt_str = crate::markdown::format_scaled_i128(e.amount_mantissa, unit_scale)?;
        svg.push_str(&format!(
            "  <g class=\"fof-edge\">\n\
               <line x1=\"{x1}\" y1=\"108\" x2=\"{x2}\" y2=\"108\" stroke=\"#003366\" stroke-width=\"2\" marker-end=\"url(#fof-arrow)\"/>\n\
               <text x=\"{mid_x}\" y=\"100\" text-anchor=\"middle\" font-family=\"monospace\" font-size=\"9\">{amt_str} {unit_code_svg}</text>\n\
             </g>\n"
        ));
    }
    svg.push_str("</svg>\n");

    let digest = Oid(domain_digest(
        b"fa:flow-of-funds-diagram:v1",
        &[md.as_bytes(), svg.as_bytes()],
    ));
    Ok(FlowOfFundsExhibit {
        book_id,
        known_at,
        unit_code: unit_code.to_string(),
        unit_scale,
        markdown: md,
        svg,
        digest,
    })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // fixtures with small literal amounts
mod tests {
    use super::*;
    use crate::markdown::{
        OpenItemIrRow, OpenItemsIrInput, RegisterIrInput, RegisterIrRow, TrialBalanceIrInput,
        TrialBalanceIrRow, UnitFormatSpec, render_open_items_ir, render_register_ir,
        render_restatement_diff_ir, render_statement_ir, render_trial_balance_ir,
    };
    use crate::{
        Account, AccountBalance, ColumnInput, StatementDefinition, StatementInput, evaluate,
    };
    use fa_time::DateDay;

    fn sample_units() -> Vec<UnitFormatSpec> {
        vec![UnitFormatSpec {
            unit_id: 1,
            code: "USD".into(),
            scale: 2,
        }]
    }

    #[test]
    fn svg_comparatives_keep_amounts_and_labels_in_separate_columns() {
        fn attribute<'a>(line: &'a str, name: &str) -> Option<&'a str> {
            let prefix = format!(" {name}=\"");
            line.split_once(&prefix)?.1.split('"').next()
        }
        for large in [false, true] {
            let revenue = if large { i128::MAX / 2 } else { 50_025 };
            let (definition, mut statement) = sample_bs(10, revenue, 0);
            if large {
                let mut comparative = statement.columns[0].clone();
                comparative.label = "Comparative".into();
                statement.columns.push(comparative);
                for line in &mut statement.lines {
                    line.amounts.push(line.amounts[0]);
                }
            }
            let ir = render_statement_ir(&statement, &definition, &sample_units()).unwrap();
            let original = ir.canonical_bytes().unwrap();
            let bytes = render_svg(&ir, 1_792_454_400).unwrap();
            assert_eq!(bytes, render_svg(&ir, 1_792_454_400).unwrap());
            assert_eq!(ir.canonical_bytes().unwrap(), original);
            let svg = String::from_utf8(bytes).unwrap();
            assert!(svg.contains(&format!(">{}</text>", ir.tables[0].rows[0].cells[2])));
            let width = attribute(svg.lines().next().unwrap(), "width")
                .unwrap()
                .parse::<i64>()
                .unwrap();
            let mut rows = std::collections::BTreeMap::<i64, Vec<(i64, i64)>>::new();
            for line in svg
                .lines()
                .filter(|line| line.trim_start().starts_with("<text "))
            {
                let text = line
                    .split_once('>')
                    .unwrap()
                    .1
                    .strip_suffix("</text>")
                    .unwrap();
                if text.is_empty() {
                    continue;
                }
                // This fixture is ASCII; the bundled typewriter face has
                // 1075-unit advances at 2048 units/em. This oracle reads
                // the emitted coordinates rather than calling the layout.
                assert!(text.is_ascii() && !text.contains('&'));
                let size = attribute(line, "font-size")
                    .unwrap()
                    .parse::<i64>()
                    .unwrap();
                let intrinsic = (i64::try_from(text.len()).unwrap() * 1075 * size + 2047) / 2048;
                let length = attribute(line, "textLength")
                    .expect("SVG must declare its run extent independently of the viewer font")
                    .parse::<i64>()
                    .unwrap();
                assert_eq!(attribute(line, "lengthAdjust"), Some("spacingAndGlyphs"));
                assert_eq!(length, intrinsic);
                let x = attribute(line, "x").unwrap().parse::<i64>().unwrap();
                let y = attribute(line, "y").unwrap().parse::<i64>().unwrap();
                let (left, right) = if attribute(line, "text-anchor") == Some("end") {
                    (x - length, x)
                } else {
                    (x, x + length)
                };
                assert!(left >= 24 && right <= width - 24, "{line}");
                rows.entry(y).or_default().push((left, right));
            }
            for cells in rows.values_mut() {
                cells.sort_unstable();
                for pair in cells.windows(2) {
                    assert!(pair[0].1 + 6 <= pair[1].0, "SVG columns overlap: {pair:?}");
                }
            }
        }
    }

    #[test]
    fn svg_refuses_mismatched_table_shapes_and_keeps_empty_tables() {
        let (definition, statement) = sample_bs(10, 50_025, 12_005);
        let ir = render_statement_ir(&statement, &definition, &sample_units()).unwrap();
        let mut empty = ir.clone();
        empty.tables[0].rows.clear();
        let svg = String::from_utf8(render_svg(&empty, 1_792_454_400).unwrap()).unwrap();
        assert!(svg.contains("FY2026-P03</text>"));
        for kind in 0..3 {
            let mut malformed = ir.clone();
            let table = &mut malformed.tables[0];
            match kind {
                0 => table.headers.clear(),
                1 => {
                    table.alignments.pop();
                }
                _ => {
                    table.rows[0].cells.pop();
                }
            }
            assert!(matches!(
                render_svg(&malformed, 1_792_454_400),
                Err(StatementError::Input(_))
            ));
        }
    }

    #[test]
    fn svg_preserves_unicode_and_refuses_forbidden_xml_characters() {
        let (definition, statement) = sample_bs(10, 50_025, 12_005);
        let mut ir = render_statement_ir(&statement, &definition, &sample_units()).unwrap();
        ir.tables[0].rows[0].cells[1] = "Label & <value> café".into();
        let bytes = ir.canonical_bytes().unwrap();
        let svg = String::from_utf8(render_svg(&ir, 1_792_454_400).unwrap()).unwrap();
        assert!(svg.contains("Label &amp; &lt;value&gt; café</text>"));
        assert_eq!(ir.canonical_bytes().unwrap(), bytes);
        ir.tables[0].rows[0].cells[1] = "invalid\u{1}XML".into();
        assert!(matches!(
            render_svg(&ir, 1_792_454_400),
            Err(StatementError::Input(_))
        ));
    }

    #[test]
    fn pdf_numeric_columns_use_the_embedded_font_metrics() {
        let font = Font::parse_static(fmd_font::bundled::CM_TYPEWRITER).unwrap();
        // Independent literal coordinates: this pinned face uses 2048 units
        // per em and 1075-unit digit/dot advances. Four and five glyphs at
        // 8 points finish at the same 570-point right edge.
        assert_eq!(font.units_per_em, 2048);
        assert_eq!(font.advance_width(font.glyph_index('0')), 1075);
        let table = MarkdownTable {
            unit_id: 1,
            unit_code: "USD".into(),
            unit_scale: 2,
            headers: vec!["Amount".into()],
            alignments: vec![ColumnAlignment::Right],
            rows: Vec::new(),
        };
        let layout = pdf_table_layout(&table, &font).unwrap();
        let mut drawn = String::new();
        for (value, y) in [("1.00", 100), ("12.00", 86)] {
            render_pdf_row(
                &mut drawn,
                &table,
                &MarkdownRow {
                    line_code: value.into(),
                    footing: FootingRule::None,
                    cells: vec![value.into()],
                },
                y,
                &font,
                &layout,
            )
            .unwrap();
        }
        assert!(drawn.contains("553.20312500 100 Td (1.00) Tj"), "{drawn}");
        assert!(drawn.contains("549.00390625 86 Td (12.00) Tj"), "{drawn}");
    }

    #[test]
    fn pdf_comparatives_keep_large_amounts_and_labels_inside_the_page() {
        let (definition, mut statement) = sample_bs(10, i128::MAX / 2, 0);
        let mut comparative = statement.columns[0].clone();
        comparative.label = "Comparative".into();
        statement.columns.push(comparative);
        for line in &mut statement.lines {
            line.amounts.push(line.amounts[0]);
        }
        let ir = render_statement_ir(&statement, &definition, &sample_units()).unwrap();
        let before = ir.canonical_bytes().unwrap();
        let bytes = render_pdfa(&ir, 1_792_454_400).unwrap();
        assert_eq!(bytes, render_pdfa(&ir, 1_792_454_400).unwrap());
        assert_eq!(ir.canonical_bytes().unwrap(), before);
        let pdf = String::from_utf8_lossy(&bytes);
        let width: i128 = pdf
            .split_once("/MediaBox [0 0 ")
            .unwrap()
            .1
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let expected_amount = ir.tables[0].rows[0].cells[2].clone();
        assert!(pdf.contains(&format!("({expected_amount}) Tj")));

        // This pinned monospaced face has a 1075-unit advance at 2048 units
        // per em. At eight points, one glyph is exactly 4.19921875 points.
        // Read the emitted text operators, independently of the layout helper.
        let font = Font::parse_static(fmd_font::bundled::CM_TYPEWRITER).unwrap();
        let mut rows = std::collections::BTreeMap::<i64, Vec<(i128, String)>>::new();
        for line in pdf.lines().filter(|line| line.starts_with("BT /F1 8 Tf ")) {
            let (position, rest) = line.split_once(" Td (").unwrap();
            let encoded = rest.strip_suffix(") Tj ET").unwrap();
            let mut text = String::new();
            let mut chars = encoded.chars();
            while let Some(ch) = chars.next() {
                text.push(if ch == '\\' {
                    chars.next().unwrap()
                } else {
                    ch
                });
            }
            if text.is_empty() {
                continue;
            }
            for ch in text.chars() {
                assert_eq!(font.advance_width(font.glyph_index(ch)), 1075);
            }
            let mut fields = position.split_whitespace().skip(4);
            let x = fields.next().unwrap();
            let (whole, fraction) = x.split_once('.').unwrap_or((x, "00000000"));
            assert_eq!(fraction.len(), 8);
            let x =
                whole.parse::<i128>().unwrap() * 100_000_000 + fraction.parse::<i128>().unwrap();
            let y = fields.next().unwrap().parse::<i64>().unwrap();
            rows.entry(y).or_default().push((x, text));
        }
        for cells in rows.values() {
            for pair in cells.windows(2) {
                let end = pair[0].0 + pair[0].1.len() as i128 * 419_921_875;
                assert!(
                    end + 600_000_000 <= pair[1].0,
                    "overlapping cells: {pair:?}"
                );
            }
            let (x, text) = cells.last().unwrap();
            assert!(
                x + text.len() as i128 * 419_921_875 <= (width - 36) * 100_000_000,
                "text escapes the page: {text}"
            );
        }
    }

    #[test]
    fn pdf_footing_comments_cannot_inject_content_operators() {
        let (definition, statement) = sample_bs(10, 50_025, 12_005);
        let ir = render_statement_ir(&statement, &definition, &sample_units()).unwrap();
        let injection = "BT /F1 48 Tf 36 600 Td (INJECTED) Tj ET";
        for footing in [FootingRule::Single, FootingRule::Double] {
            let mut ir = ir.clone();
            let row = ir.tables[0]
                .rows
                .iter_mut()
                .find(|row| row.footing == footing)
                .unwrap();
            row.line_code = format!("row\r\n{injection}\n%");
            row.cells[0] = row.line_code.clone();
            let ir = StatementMarkdownIr::decode(&ir.canonical_bytes().unwrap()).unwrap();
            let before = ir.digest().unwrap();
            let bytes = render_pdfa(&ir, 1_792_454_400).unwrap();
            let pdf = String::from_utf8_lossy(&bytes);
            assert!(!pdf.lines().any(|line| line == injection));
            assert!(
                pdf.contains("INJECTED"),
                "the row's visible text is retained"
            );
            assert_eq!(ir.digest().unwrap(), before);
        }
    }

    #[test]
    fn pdf_refuses_tables_beyond_the_default_user_space_limit() {
        let (definition, statement) = sample_bs(10, 50_025, 12_005);
        let mut ir = render_statement_ir(&statement, &definition, &sample_units()).unwrap();
        ir.tables[0].headers = vec!["column".into(); 16];
        ir.tables[0].alignments = vec![ColumnAlignment::Left; 16];
        ir.tables[0].rows = vec![MarkdownRow {
            line_code: "wide".into(),
            footing: FootingRule::None,
            cells: vec!["W".repeat(512); 16],
        }];
        let ir = StatementMarkdownIr::decode(&ir.canonical_bytes().unwrap()).unwrap();
        for render in [render_pdf, render_pdfa] {
            let error = render(&ir, 1_792_454_400).expect_err("the table cannot fit a PDF page");
            assert!(
                matches!(&error, StatementError::Input(message) if message.contains("14400-unit page limit")),
                "wrong refusal: {error}"
            );
        }
    }

    #[test]
    fn pdfa_embeds_the_pinned_font_and_declares_its_ir_digest() {
        let (definition, statement) = sample_bs(10, 50_025, 12_005);
        let ir = render_statement_ir(&statement, &definition, &sample_units()).unwrap();
        let bytes = render_pdfa(&ir, 1_792_454_400).unwrap();
        let font = fmd_font::bundled::CM_TYPEWRITER;
        let header = format!(
            "<< /Length {} /Length1 {} >>\nstream\n",
            font.len(),
            font.len()
        );
        let start = bytes
            .windows(header.len())
            .position(|window| window == header.as_bytes())
            .expect("the PDF carries an explicit embedded font stream")
            + header.len();
        assert_eq!(&bytes[start..start + font.len()], font);
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("/BaseFont /Courier"));
        assert!(text.contains("/Subtype /TrueType /BaseFont /CMUTypewriter-Regular"));
        assert!(text.contains("/FontFile2 "));
        assert!(text.contains("/ToUnicode "));
        assert!(text.contains("<20> <7E> <0020>"));
        assert!(text.contains("<pdfaProperty:category>external</pdfaProperty:category>"));
        assert_eq!(
            validate_pdfa2b(&bytes).unwrap().embedded_ir_digest_hex,
            hex_bytes(&ir.digest().unwrap().0)
        );
    }

    #[test]
    fn pdfa_structure_refuses_missing_font_or_digest_schema() {
        let (definition, statement) = sample_bs(10, 50_025, 12_005);
        let ir = render_statement_ir(&statement, &definition, &sample_units()).unwrap();
        let bytes = render_pdfa(&ir, 1_792_454_400).unwrap();
        let mut without_font = bytes.clone();
        let at = without_font
            .windows(b"/FontFile2 ".len())
            .position(|window| window == b"/FontFile2 ")
            .unwrap();
        without_font[at..at + b"/FontFile2 ".len()].copy_from_slice(b"/XXXXXXXXX ");
        assert!(
            validate_pdfa2b(&without_font)
                .unwrap_err()
                .to_string()
                .contains("embedded TrueType")
        );
        let mut wrong_schema = bytes;
        let at = wrong_schema
            .windows(b"<pdfaProperty:valueType>Text".len())
            .position(|window| window == b"<pdfaProperty:valueType>Text")
            .unwrap();
        let start = at + b"<pdfaProperty:valueType>".len();
        wrong_schema[start..start + 4].copy_from_slice(b"Date");
        assert!(
            validate_pdfa2b(&wrong_schema)
                .unwrap_err()
                .to_string()
                .contains("declared Text-valued")
        );
    }

    #[test]
    fn pdf_output_profile_has_complete_tags_and_an_honest_identity() {
        let (definition, statement) = sample_bs(10, 50_025, 12_005);
        let ir = render_statement_ir(&statement, &definition, &sample_units()).unwrap();
        let bytes = render_pdfa(&ir, 1_792_454_400).unwrap();
        let marker = b"/N 3 /Length ";
        let at = bytes
            .windows(marker.len())
            .position(|part| part == marker)
            .unwrap()
            + marker.len();
        let length_end = bytes[at..].iter().position(|&byte| byte == b' ').unwrap() + at;
        let length: usize = std::str::from_utf8(&bytes[at..length_end])
            .unwrap()
            .parse()
            .unwrap();
        let stream = b"\nstream\n";
        let start = bytes[length_end..]
            .windows(stream.len())
            .position(|part| part == stream)
            .unwrap()
            + length_end
            + stream.len();
        let profile = &bytes[start..start + length];
        let u32_at =
            |offset| u32::from_be_bytes(profile[offset..offset + 4].try_into().unwrap()) as usize;
        assert!(length > 132, "a header alone is not an ICC profile");
        assert_eq!(u32_at(0), length);
        assert_eq!(&profile[16..20], b"RGB ");
        assert_eq!(&profile[20..24], b"XYZ ");
        assert_eq!(&profile[36..40], b"acsp");
        let count = u32_at(128);
        assert_eq!(count, 9);
        let mut tags = std::collections::BTreeSet::new();
        for index in 0..count {
            let row = 132 + index * 12;
            tags.insert(<[u8; 4]>::try_from(&profile[row..row + 4]).unwrap());
            let offset = u32_at(row + 4);
            let size = u32_at(row + 8);
            assert!(offset.is_multiple_of(4));
            assert!(offset >= 132 + count * 12);
            assert!(size >= 8 && offset + size <= length);
        }
        assert_eq!(
            tags,
            [
                *b"desc", *b"cprt", *b"wtpt", *b"rXYZ", *b"gXYZ", *b"bXYZ", *b"rTRC", *b"gTRC",
                *b"bTRC"
            ]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
        );
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("/OutputConditionIdentifier (FrankenMarkdown compact D50 RGB)"));
        assert!(text.contains("gamma-2.2 approximation"));
        assert!(!text.contains("/RegistryName (http://www.color.org)"));
    }

    fn sample_bs(
        known_at: u64,
        revenue_cents: i128,
        expense_cents: i128,
    ) -> (StatementDefinition, crate::Statement) {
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

    #[test]
    fn statement_fixture_proves_right_aligned_numeric_columns_and_footing_rules_across_all_formats()
    {
        let (def, orig) = sample_bs(10, 50_025, 12_005);
        let units = sample_units();
        let ir = render_statement_ir(&orig, &def, &units).unwrap();
        let epoch: u64 = 1_792_454_400; // 2026-10-20T00:00:00Z

        // 1. HTML: right-aligned numeric columns + single/double footing rules
        let html_bytes_1 = render_html(&ir, epoch).unwrap();
        let html_bytes_2 = render_html(&ir, epoch).unwrap();
        assert_eq!(html_bytes_1, html_bytes_2);
        let html = String::from_utf8(html_bytes_1).unwrap();
        assert!(html.contains("<td class=\"align-right\">1380.20</td>"));
        assert!(html.contains("class=\"footing-single\""));
        assert!(html.contains("class=\"footing-double\""));
        assert!(html.contains("2026-10-20T00:00:00Z"));

        // 2. SVG: text-anchor="end" for numeric columns + footing-single/footing-double lines
        let svg_bytes_1 = render_svg(&ir, epoch).unwrap();
        let svg_bytes_2 = render_svg(&ir, epoch).unwrap();
        assert_eq!(svg_bytes_1, svg_bytes_2);
        let svg = String::from_utf8(svg_bytes_1).unwrap();
        assert!(svg.contains("text-anchor=\"end\""));
        assert!(svg.contains("class=\"footing-single\""));
        assert!(svg.contains("class=\"footing-double\""));

        // 3. PDF & PDF/A-2b: byte-for-byte deterministic across renders + PDF/A-2b validation
        let pdf_1 = render_pdf(&ir, epoch).unwrap();
        let pdf_2 = render_pdf(&ir, epoch).unwrap();
        assert_eq!(pdf_1, pdf_2);

        let pdfa_1 = render_pdfa(&ir, epoch).unwrap();
        let pdfa_2 = render_pdfa(&ir, epoch).unwrap();
        assert_eq!(pdfa_1, pdfa_2);

        let receipt = validate_pdfa2b(&pdfa_1).unwrap();
        assert_eq!(receipt.pdfa_part, 2);
        assert_eq!(receipt.pdfa_conformance, "B");
        assert!(receipt.has_rgb_output_intent);
        assert!(receipt.has_binary_comment_marker);
        assert!(receipt.has_trailer_id);
        assert_eq!(receipt.creation_date_iso, "2026-10-20T00:00:00Z");
        assert_eq!(
            receipt.embedded_ir_digest_hex,
            hex_bytes(&ir.digest().unwrap().0)
        );
        assert!(receipt.single_footing_count >= 1);
        assert!(receipt.double_footing_count >= 1);
    }

    /// fa-cet: one statement and one date render to these exact bytes on every
    /// machine. The pins are the `fa:rendering-file:v1` digests a CLI
    /// `rendered` event reports; a renderer or IR change that moves them must
    /// re-pin them deliberately.
    #[test]
    fn rendered_documents_are_pinned_byte_for_byte_on_every_machine() {
        let (def, orig) = sample_bs(10, 50_025, 12_005);
        let units = sample_units();
        let ir = render_statement_ir(&orig, &def, &units).unwrap();
        let epoch: u64 = 1_792_454_400; // 2026-10-20T00:00:00Z
        let digest = |bytes: &[u8]| hex_bytes(&domain_digest(b"fa:rendering-file:v1", &[bytes]));
        let rendered: Vec<(&str, String, usize)> = [
            ("pdf", render_pdf(&ir, epoch).unwrap()),
            ("pdfa", render_pdfa(&ir, epoch).unwrap()),
            ("html", render_html(&ir, epoch).unwrap()),
            ("svg", render_svg(&ir, epoch).unwrap()),
            ("md", ir.markdown.as_bytes().to_vec()),
        ]
        .into_iter()
        .map(|(format, bytes)| {
            if matches!(format, "pdf" | "pdfa") {
                let text = String::from_utf8_lossy(&bytes);
                assert!(text.contains("FrankenAccounting Statement:"));
                assert!(
                    !text.contains("FrankenAccounting Certified Statement"),
                    "rendering alone does not issue an accounting certificate"
                );
            }
            (format, digest(&bytes), bytes.len())
        })
        .collect();
        // The PDF pins retain the embedded font/Unicode map, declared IR
        // metadata and complete RGB profile validated by Poppler and veraPDF.
        // GOLDEN-CHANGE (SVG): measured columns and declared text extents fix
        // actual wide-label/amount collisions, checked by native geometry
        // controls and Firefox. Keep the other four format pins unchanged.
        let pinned: Vec<(&str, String, usize)> = [
            (
                "pdf",
                "445695f7f44a2058cba7f320c1fc4f0aa77d6af8aea10f1be60162a47bce7d11",
                222584,
            ),
            (
                "pdfa",
                "ec5a5d10c56914e573dd1c9f359ec34df9b62f6cdbc3341e38eda39a0dd920d8",
                222621,
            ),
            (
                "html",
                "7165d2682d4fe4478a5c6e4ae70f2e2cbc100c172a710a2e31cfb2d96bd5570e",
                3320,
            ),
            (
                "svg",
                "d6e30c877b5079ee9479d7a1632fd5cdf280d51e116fe3d2d7541c175295624e",
                6925,
            ),
            (
                "md",
                "775d5d09460a4571e657284b2894e87ebc992e41527654b95c1025f94509afd0",
                1323,
            ),
        ]
        .into_iter()
        .map(|(format, digest, len)| (format, digest.to_string(), len))
        .collect();
        assert_eq!(rendered, pinned, "rendered bytes moved");
    }

    #[test]
    fn restatement_semantic_diff_and_tb_register_open_items_markdown_ir_work() {
        let (def, orig) = sample_bs(10, 50_025, 12_005);
        let (_, restated) = sample_bs(25, 50_025, 18_505);
        let units = sample_units();
        let orig_ir = render_statement_ir(&orig, &def, &units).unwrap();
        let restated_ir = render_statement_ir(&restated, &def, &units).unwrap();
        let diff_ir = render_restatement_diff_ir(&orig, &restated, &def, &units).unwrap();

        let epoch: u64 = 1_792_454_400;
        let diff_html = String::from_utf8(render_html(&diff_ir, epoch).unwrap()).unwrap();
        assert!(diff_html.contains("restatement-diff"));
        assert!(diff_html.contains("delta-nonzero"));

        let sem_diff =
            String::from_utf8(render_semantic_diff_html(&orig_ir, &restated_ir, epoch).unwrap())
                .unwrap();
        assert!(sem_diff.contains("status-restated"));
        assert!(sem_diff.contains("<del>380.20</del><ins>315.20</ins>"));

        // Trial Balance IR
        let tb_ir = render_trial_balance_ir(
            &TrialBalanceIrInput {
                book_id: Id128([0x44; 16]),
                branch_id: Id128::TRUNK,
                known_at: 25,
                effective_label: "FY2026-P03".into(),
                activity_only: false,
                rows: vec![
                    TrialBalanceIrRow {
                        account_code: "1000".into(),
                        account_name: "Cash".into(),
                        unit_id: 1,
                        debits: 131_520,
                        credits: 0,
                    },
                    TrialBalanceIrRow {
                        account_code: "3000".into(),
                        account_name: "Equity".into(),
                        unit_id: 1,
                        debits: 0,
                        credits: 131_520,
                    },
                ],
            },
            &units,
        )
        .unwrap();
        assert_eq!(
            tb_ir.tables[0].rows.last().unwrap().footing,
            FootingRule::Double
        );
        let tb_pdfa = render_pdfa(&tb_ir, epoch).unwrap();
        assert!(validate_pdfa2b(&tb_pdfa).is_ok());

        // Account Register IR
        let reg_ir = render_register_ir(
            &RegisterIrInput {
                book_id: Id128([0x44; 16]),
                branch_id: Id128::TRUNK,
                known_at: 25,
                account_code: "1000".into(),
                account_name: "Cash".into(),
                unit_id: 1,
                opening_balance: 100_000,
                rows: vec![RegisterIrRow {
                    recorded_at: 12,
                    effective_date: "2026-03-15".into(),
                    entry_vid_hex: "00000000000000000000000000000012".into(),
                    description: "Customer receipt".into(),
                    debit: 50_025,
                    credit: 0,
                }],
            },
            &units,
        )
        .unwrap();
        assert_eq!(reg_ir.tables[0].rows[0].footing, FootingRule::Single);
        assert_eq!(
            reg_ir.tables[0].rows.last().unwrap().footing,
            FootingRule::Double
        );

        // Open Items IR
        let oi_ir = render_open_items_ir(
            &OpenItemsIrInput {
                book_id: Id128([0x44; 16]),
                branch_id: Id128::TRUNK,
                known_at: 25,
                account_code: "1200".into(),
                account_name: "Accounts Receivable".into(),
                unit_id: 1,
                items: vec![OpenItemIrRow {
                    item_vid_hex: "00000000000000000000000000000099".into(),
                    effective_date: "2026-03-10".into(),
                    counterparty_or_memo: "Acme Corp INV-101".into(),
                    original_amount: 50_000,
                    settled_amount: 20_000,
                    open_amount: 30_000,
                }],
            },
            &units,
        )
        .unwrap();
        assert_eq!(
            oi_ir.tables[0].rows.last().unwrap().footing,
            FootingRule::Double
        );
    }

    #[test]
    fn lineage_diagram_renders_byte_identical_markdown_and_svg() {
        let nodes = vec![
            LineageDiagramNode {
                entry_vid_hex: "11111111111111111111111111111111".into(),
                entry_class: "Journal".into(),
                effective_date: "2026-03-10".into(),
                recorded_at: 5,
                live: false,
                amount_summary: "100.00 USD".into(),
            },
            LineageDiagramNode {
                entry_vid_hex: "22222222222222222222222222222222".into(),
                entry_class: "Reversal".into(),
                effective_date: "2026-03-10".into(),
                recorded_at: 8,
                live: true,
                amount_summary: "-100.00 USD".into(),
            },
            LineageDiagramNode {
                entry_vid_hex: "33333333333333333333333333333333".into(),
                entry_class: "Replacement".into(),
                effective_date: "2026-03-10".into(),
                recorded_at: 9,
                live: true,
                amount_summary: "95.00 USD".into(),
            },
        ];
        let edges = vec![
            LineageDiagramEdge {
                from_entry_vid_hex: "22222222222222222222222222222222".into(),
                to_entry_vid_hex: "11111111111111111111111111111111".into(),
                kind: LineageEdgeKind::Supersedes,
                detail: "Reverses (exact_annihilation)".into(),
            },
            LineageDiagramEdge {
                from_entry_vid_hex: "33333333333333333333333333333333".into(),
                to_entry_vid_hex: "11111111111111111111111111111111".into(),
                kind: LineageEdgeKind::Supersedes,
                detail: "Replaces (replacement_chain)".into(),
            },
        ];
        let d1 = render_lineage_diagram(
            Id128([0x44; 16]),
            10,
            "11111111111111111111111111111111",
            &nodes,
            &edges,
        )
        .unwrap();
        let d2 = render_lineage_diagram(
            Id128([0x44; 16]),
            10,
            "11111111111111111111111111111111",
            &nodes,
            &edges,
        )
        .unwrap();
        assert_eq!(d1, d2);
        assert!(d1.markdown.contains("flowchart LR"));
        assert!(d1.svg.contains("marker-end=\"url(#arrow)\""));
        assert!(d1.svg.contains("SUPERSEDES"));
    }

    #[test]
    fn golden_markdown_ir_and_fmd_subprocess_adapter_are_pinned_and_verifiable() {
        let (def, orig) = sample_bs(10, 50_025, 12_005);
        let units = sample_units();
        let ir = render_statement_ir(&orig, &def, &units).unwrap();

        let expected_table_fragment = "\
| Code                   | Line                                                 |  FY2026-P03 |\n\
| :--------------------- | :--------------------------------------------------- | ----------: |\n\
| assets                 | Assets                                               |     1380.20 |\n\
| liabilities            | Liabilities                                          |        0.00 |\n\
| equity                 | Posted equity                                        |     1000.00 |\n\
| unclosed_revenue       | Unclosed revenue, all years                          |      500.25 |\n\
| unclosed_expense       | Unclosed expenses, all years                         |      120.05 |\n\
| unclosed_earnings      | Unclosed earnings, all years                         |    _380.20_ |\n\
| total_equity           | Equity including unclosed earnings                   | ==1380.20== |\n\
| liabilities_and_equity | Liabilities and equity including unclosed earnings   |   _1380.20_ |\n\
| balance_check          | Assets less liabilities and equity (must equal zero) |    ==0.00== |";
        assert!(
            ir.markdown.contains(expected_table_fragment),
            "golden Markdown IR table drifted:\n{}",
            ir.markdown
        );

        let missing_bin = Path::new("/nonexistent/fmd-binary-does-not-exist");
        let tmp_out = std::env::temp_dir().join("fa_cet_test_out.html");
        let err = invoke_fmd_render(
            &ir,
            StatementRenderFormat::Html,
            1_792_454_400,
            &tmp_out,
            Some(missing_bin),
        )
        .unwrap_err();
        assert!(err.to_string().contains("unavailable"));

        let tmp_md = std::env::temp_dir().join("fa_cet_test_out.md");
        let md_receipt = invoke_fmd_render(
            &ir,
            StatementRenderFormat::Markdown,
            1_792_454_400,
            &tmp_md,
            Some(missing_bin),
        )
        .unwrap();
        assert_eq!(md_receipt.ir_digest, ir.digest().unwrap());
        assert_eq!(md_receipt.output_bytes, ir.markdown.as_bytes());
    }

    #[test]
    fn flow_of_funds_diagram_renders_deterministic_markdown_and_svg_and_refuses_non_positive_edges()
    {
        let nodes = vec![
            FlowOfFundsNode {
                code: "1000".into(),
                label: "Operating Cash".into(),
                total_inflow: 500_000,
                total_outflow: 180_000,
            },
            FlowOfFundsNode {
                code: "2100".into(),
                label: "Trade Payables".into(),
                total_inflow: 180_000,
                total_outflow: 0,
            },
        ];
        let edges = vec![FlowOfFundsEdge {
            from_code: "1000".into(),
            to_code: "2100".into(),
            amount_mantissa: 180_000,
            entry_count: 3,
        }];
        let f1 =
            render_flow_of_funds_diagram(Id128([0x44; 16]), 15, "USD", 2, &nodes, &edges).unwrap();
        let f2 =
            render_flow_of_funds_diagram(Id128([0x44; 16]), 15, "USD", 2, &nodes, &edges).unwrap();
        assert_eq!(f1, f2);
        assert!(f1.markdown.contains("1800.00 USD (3 entries)"));
        assert!(f1.svg.contains("marker-end=\"url(#fof-arrow)\""));

        let bad_edge = vec![FlowOfFundsEdge {
            from_code: "1000".into(),
            to_code: "2100".into(),
            amount_mantissa: 0,
            entry_count: 1,
        }];
        assert!(
            render_flow_of_funds_diagram(Id128([0x44; 16]), 15, "USD", 2, &nodes, &bad_edge,)
                .is_err()
        );
    }

    #[test]
    fn empty_pdf_tables_keep_every_heading_inside_the_page() {
        let (definition, statement) = sample_bs(10, 50_025, 12_005);
        let mut ir = render_statement_ir(&statement, &definition, &sample_units()).unwrap();
        let mut empty = ir.tables[0].clone();
        empty.rows.clear();
        ir.tables = vec![empty; 64];
        let ir = StatementMarkdownIr::decode(&ir.canonical_bytes().unwrap()).unwrap();
        let before = ir.canonical_bytes().unwrap();
        for render in [render_pdf, render_pdfa] {
            let bytes = render(&ir, 1_792_454_400).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            let headings: Vec<_> = text
                .lines()
                .filter(|line| line.starts_with("BT /F1 9 Tf "))
                .collect();
            assert_eq!(
                headings.len(),
                64,
                "every empty table has a visible heading"
            );
            for heading in headings {
                assert!(heading.contains("(Unit: USD "));
                let y: i64 = heading.split_whitespace().nth(5).unwrap().parse().unwrap();
                // The column baseline is fourteen points below the unit
                // caption and must remain above the 48-point margin.
                assert!((62..=750).contains(&y), "off-page heading: {heading}");
            }
            assert!(text.matches("/Type /Page /Parent").count() > 1);
        }
        assert_eq!(ir.canonical_bytes().unwrap(), before);
    }

    /// A trial balance longer than one page continues on later pages with
    /// its unit line and column headers repeated. Before, the PDF was one
    /// page and every row below its margin, the TOTAL row included, was
    /// silently dropped while the document still carried the full IR digest.
    #[test]
    fn a_pdf_longer_than_one_page_keeps_every_row_and_the_total() {
        let rows: Vec<TrialBalanceIrRow> = (0..120)
            .map(|n| TrialBalanceIrRow {
                account_code: format!("{}", 1000 + n),
                account_name: format!("Account {n}"),
                unit_id: 1,
                debits: if n % 2 == 0 { 100 } else { 0 },
                credits: if n % 2 == 0 { 0 } else { 100 },
            })
            .collect();
        let ir = render_trial_balance_ir(
            &TrialBalanceIrInput {
                book_id: Id128([0x44; 16]),
                branch_id: Id128::TRUNK,
                known_at: 25,
                effective_label: "FY2026-P03".into(),
                activity_only: false,
                rows,
            },
            &sample_units(),
        )
        .unwrap();
        let table = &ir.tables[0];
        assert_eq!(table.rows.len(), 121, "120 accounts and the TOTAL row");
        let epoch: u64 = 1_792_454_400;
        for pdfa in [false, true] {
            let bytes = if pdfa {
                render_pdfa(&ir, epoch)
            } else {
                render_pdf(&ir, epoch)
            }
            .unwrap();
            let text = String::from_utf8_lossy(&bytes);
            for row in &table.rows {
                for cell in &row.cells {
                    let drawn = format!("({}) Tj", escape_pdf_string(cell));
                    assert!(text.contains(&drawn), "pdfa={pdfa}: {cell} is not drawn");
                }
            }
            // 47 rows fit under the title, 49 on a continued page.
            assert!(text.contains("/Count 3 >>"), "pdfa={pdfa}");
            assert_eq!(text.matches("/Type /Page /Parent").count(), 3);
            let continued = format!(
                "({}) Tj",
                escape_pdf_string("Unit: USD (id=1, scale=2), continued")
            );
            assert_eq!(text.matches(&continued).count(), 2, "pdfa={pdfa}");
            assert_eq!(text.matches("% footing:double").count(), 1);
            if pdfa {
                validate_pdfa2b(&bytes).unwrap();
            }
        }
    }

    #[test]
    fn semantic_diff_lineage_and_flow_diagrams_harden_utf8_escaping_and_mismatched_inputs() {
        let (def, orig) = sample_bs(10, 50_025, 12_005);
        let (_, restated) = sample_bs(25, 50_025, 18_505);
        let units = sample_units();
        let orig_ir = render_statement_ir(&orig, &def, &units).unwrap();
        let restated_ir = render_statement_ir(&restated, &def, &units).unwrap();
        let epoch = 1_792_454_400;

        // 1. Semantic diff refuses definition mismatch (version or digest), reversed known_at,
        //    already-diffed IR, scale mismatch, dropped unit, dropped line, and missing amount cell.
        let mut wrong_def = restated_ir.clone();
        wrong_def.definition_version = 2;
        assert!(render_semantic_diff_html(&orig_ir, &wrong_def, epoch).is_err());

        let mut wrong_digest = restated_ir.clone();
        wrong_digest.definition_digest = Oid([0xaa; 32]);
        assert!(render_semantic_diff_html(&orig_ir, &wrong_digest, epoch).is_err());

        assert!(render_semantic_diff_html(&restated_ir, &orig_ir, epoch).is_err());

        let mut already_diff = restated_ir.clone();
        already_diff.compared_known_at = Some(orig_ir.known_at);
        assert!(render_semantic_diff_html(&orig_ir, &already_diff, epoch).is_err());

        let mut wrong_scale = restated_ir.clone();
        wrong_scale.tables[0].unit_scale = 3;
        assert!(render_semantic_diff_html(&orig_ir, &wrong_scale, epoch).is_err());

        let mut dropped_unit = restated_ir.clone();
        dropped_unit.tables.clear();
        assert!(render_semantic_diff_html(&orig_ir, &dropped_unit, epoch).is_err());

        let mut truncated_row = restated_ir.clone();
        truncated_row.tables[0].rows[0].cells.truncate(2);
        assert!(render_semantic_diff_html(&orig_ir, &truncated_row, epoch).is_err());

        let mut dropped_line = restated_ir;
        dropped_line.tables[0].rows.pop();
        assert!(render_semantic_diff_html(&orig_ir, &dropped_line, epoch).is_err());

        // 2. Lineage diagram handles multi-byte UTF-8 IDs without panicking, escapes Mermaid quotes,
        //    and refuses duplicate node IDs.
        let utf8_node = LineageDiagramNode {
            entry_vid_hex: "ééééééééé".into(),
            entry_class: "Journal \"A\"\nLine".into(),
            effective_date: "2026-03-10".into(),
            recorded_at: 1,
            live: true,
            amount_summary: "10.00 USD".into(),
        };
        let diagram = render_lineage_diagram(
            Id128([0x44; 16]),
            1,
            "ééééééééé",
            std::slice::from_ref(&utf8_node),
            &[],
        )
        .unwrap();
        assert!(diagram.markdown.contains("éééééééé"));
        assert!(diagram.markdown.contains("&quot;A&quot; Line"));
        assert!(
            render_lineage_diagram(
                Id128([0x44; 16]),
                1,
                "ééééééééé",
                &[utf8_node.clone(), utf8_node],
                &[],
            )
            .is_err()
        );

        // 3. Flow-of-funds diagram escapes XML-special unit_code in SVG and refuses duplicate nodes.
        let fof_nodes = vec![
            FlowOfFundsNode {
                code: "1000".into(),
                label: "Cash \"Main\"".into(),
                total_inflow: 10_000,
                total_outflow: 5_000,
            },
            FlowOfFundsNode {
                code: "2000".into(),
                label: "AP".into(),
                total_inflow: 5_000,
                total_outflow: 0,
            },
        ];
        let fof_edges = vec![FlowOfFundsEdge {
            from_code: "1000".into(),
            to_code: "2000".into(),
            amount_mantissa: 5_000,
            entry_count: 1,
        }];
        let exhibit = render_flow_of_funds_diagram(
            Id128([0x44; 16]),
            5,
            "A&B<1>",
            2,
            &fof_nodes,
            &fof_edges,
        )
        .unwrap();
        assert!(!exhibit.svg.contains("A&B<1>"));
        assert!(exhibit.svg.contains("A&amp;B&lt;1&gt;"));
        assert!(exhibit.markdown.contains("Cash &quot;Main&quot;"));

        let mut dup_fof = fof_nodes;
        dup_fof[1].code = "1000".into();
        assert!(
            render_flow_of_funds_diagram(Id128([0x44; 16]), 5, "USD", 2, &dup_fof, &[]).is_err()
        );
    }
}
