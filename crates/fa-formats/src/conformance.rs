//! Conformance matrix generation, TOML/Markdown rendering, and baseline
//! verification (plan §16.3, Gate G4, bead `fa-npi`).
//!
//! Any row that diverges from expected or changes from its baseline without a
//! non-empty documented `reason` fails `verify_matrix_laws`.

use crate::FormatError;

/// One row in a conformance matrix (`fixture`, `expected`, `observed`,
/// `divergence`, `reason`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceRow {
    pub fixture: String,
    pub expected: String,
    pub observed: String,
    /// `"none"` when `expected == observed`, or a documented divergence tag
    /// (`"documented_rounding"`, `"documented_mechanism"`, `"documented_n_leg"`).
    pub divergence: String,
    pub reason: String,
}

/// A conformance matrix for an external oracle or audit standard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceMatrix {
    pub schema_version: u32,
    pub oracle: String,
    pub proof_class: String,
    pub no_claim_boundary: String,
    /// Markdown prose rendered between the header and the table, without a
    /// trailing newline; empty renders nothing.
    pub notes: String,
    pub rows: Vec<ConformanceRow>,
}

impl ConformanceMatrix {
    /// Validate that every row in the matrix either matches (`expected == observed`
    /// with `divergence == "none"`) or carries both a documented divergence tag
    /// (`divergence != "none"`) and a non-empty `reason`.
    pub fn verify_matrix_laws(&self) -> Result<(), FormatError> {
        if self.rows.is_empty() {
            return Err(FormatError::Parse {
                format: "ConformanceMatrix",
                detail: format!("conformance matrix {:?} has zero rows", self.oracle),
            });
        }
        for row in &self.rows {
            if row.fixture.trim().is_empty() {
                return Err(FormatError::Parse {
                    format: "ConformanceMatrix",
                    detail: "conformance row has empty fixture name".to_owned(),
                });
            }
            if row.expected == row.observed {
                if row.divergence != "none" && row.reason.trim().is_empty() {
                    return Err(FormatError::Parse {
                        format: "ConformanceMatrix",
                        detail: format!(
                            "fixture {:?} declares divergence {:?} with empty reason",
                            row.fixture, row.divergence
                        ),
                    });
                }
            } else {
                if row.divergence == "none" || row.divergence.trim().is_empty() {
                    return Err(FormatError::Parse {
                        format: "ConformanceMatrix",
                        detail: format!(
                            "fixture {:?} differs (expected {:?}, observed {:?}) without a declared divergence tag",
                            row.fixture, row.expected, row.observed
                        ),
                    });
                }
                if row.reason.trim().is_empty() {
                    return Err(FormatError::Parse {
                        format: "ConformanceMatrix",
                        detail: format!(
                            "fixture {:?} diverges ({:?}) without a documented reason",
                            row.fixture, row.divergence
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    /// Render the conformance matrix as canonical TOML.
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "schema_version = {}\noracle = \"{}\"\nproof_class = \"{}\"\nno_claim_boundary = \"{}\"\n\n",
            self.schema_version,
            escape_toml(&self.oracle),
            escape_toml(&self.proof_class),
            escape_toml(&self.no_claim_boundary),
        ));
        for row in &self.rows {
            out.push_str("[[row]]\n");
            out.push_str(&format!("fixture = \"{}\"\n", escape_toml(&row.fixture)));
            out.push_str(&format!("expected = \"{}\"\n", escape_toml(&row.expected)));
            out.push_str(&format!("observed = \"{}\"\n", escape_toml(&row.observed)));
            out.push_str(&format!(
                "divergence = \"{}\"\n",
                escape_toml(&row.divergence)
            ));
            out.push_str(&format!("reason = \"{}\"\n\n", escape_toml(&row.reason)));
        }
        out
    }

    /// Render the conformance matrix as a GitHub-flavored Markdown document.
    pub fn to_markdown(&self, title: &str) -> String {
        let mut md = String::new();
        md.push_str(&format!("# {title}\n\n"));
        md.push_str(&format!("- **Oracle:** `{}`\n", self.oracle));
        md.push_str(&format!("- **Proof Class:** `{}`\n", self.proof_class));
        md.push_str(&format!(
            "- **No-Claim Boundary:** {}\n\n",
            self.no_claim_boundary
        ));
        if !self.notes.is_empty() {
            md.push_str(&self.notes);
            md.push_str("\n\n");
        }
        md.push_str("| Fixture | Expected | Observed | Divergence | Reason |\n");
        md.push_str("|---|---|---|---|---|\n");
        for row in &self.rows {
            md.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | {} |\n",
                md_cell(&row.fixture),
                md_cell(&row.expected),
                md_cell(&row.observed),
                md_cell(&row.divergence),
                md_cell(&row.reason),
            ));
        }
        md
    }
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn escape_toml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 || c == '\x7f' => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)))
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conformance_toml_and_markdown_escape_control_and_table_delimiters() {
        let matrix = ConformanceMatrix {
            schema_version: 1,
            oracle: "oracle\nline2\x7f".into(),
            proof_class: "differential".into(),
            no_claim_boundary: "bound \"quoted\"\tvalue".into(),
            notes: String::new(),
            rows: vec![ConformanceRow {
                fixture: "fx|1".into(),
                expected: "100".into(),
                observed: "100".into(),
                divergence: "none".into(),
                reason: "ok | exact\nchecked".into(),
            }],
        };
        let toml_text = matrix.to_toml();
        assert!(toml_text.contains("\\u007f"), "{toml_text}");
        assert!(fa_registry::toml::parse(&toml_text).is_ok(), "{toml_text}");
        let md = matrix.to_markdown("Test");
        let row_line = md.lines().find(|l| l.starts_with("| `fx")).unwrap();
        assert!(!row_line.contains('\n'));
        assert!(row_line.contains("ok \\| exact checked"), "{row_line}");
    }
}
