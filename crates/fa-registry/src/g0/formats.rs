//! Interop & Conformance Formats (`registries/formats.toml`, bead `fa-npi`).

use std::collections::BTreeSet;

use super::{FORMATS_TOML, opt_str_field, req_bool};
use crate::{RegistryError, invalid, load, req_int, req_str};

const VALID_FORMAT_KINDS: &[&str] = &[
    "plain_text_journal",
    "semantic_corpus",
    "audit_data_standard",
    "regulatory_filing",
    "tabular_extract",
    "bank_statement",
    "legacy_gl_export",
    "litigation_load_file",
];

const VALID_FORMAT_DIRECTIONS: &[&str] = &["import", "export", "both"];

/// One format row from `registries/formats.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatRow {
    pub id: u16,
    pub name: String,
    pub kind: String,
    pub direction: String,
    pub mime: String,
    pub extension: String,
    pub oracle_tool: String,
    pub oracle_status: String,
    pub artifact: Option<String>,
    pub round_trip_identity: bool,
    pub certified_coordinate: bool,
    pub plan_ref: String,
    pub summary: String,
}

/// The parsed `registries/formats.toml` registry (`fa-npi`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Formats {
    pub schema_version: u32,
    pub rows: Vec<FormatRow>,
}

impl Formats {
    pub fn embedded() -> Result<Self, RegistryError> {
        static CACHE: std::sync::OnceLock<Result<Formats, RegistryError>> =
            std::sync::OnceLock::new();
        CACHE.get_or_init(|| Self::parse(FORMATS_TOML)).clone()
    }

    pub fn parse(src: &str) -> Result<Self, RegistryError> {
        const R: &str = "formats.toml";
        let doc = load(R, src)?;
        let schema_version = u32::try_from(req_int(R, &doc.root, "schema_version")?)
            .map_err(|_| invalid(R, "schema_version out of u32 range"))?;
        if schema_version != 1 {
            return Err(invalid(
                R,
                format!("unsupported schema_version {schema_version}"),
            ));
        }

        let mut seen_ids = BTreeSet::new();
        let mut seen_names = BTreeSet::new();
        let mut rows = Vec::new();
        for sec in doc
            .arrays
            .get("format")
            .ok_or_else(|| invalid(R, "missing [[format]]"))?
        {
            let id = u16::try_from(req_int(R, sec, "id")?)
                .map_err(|_| invalid(R, "format id out of u16 range"))?;
            let name = req_str(R, sec, "name")?.to_string();
            let kind = req_str(R, sec, "kind")?.to_string();
            let direction = req_str(R, sec, "direction")?.to_string();
            let mime = req_str(R, sec, "mime")?.to_string();
            let extension = req_str(R, sec, "extension")?.to_string();
            let oracle_tool = req_str(R, sec, "oracle_tool")?.to_string();
            let oracle_status = match opt_str_field(R, sec, "oracle_status")? {
                Some(s) => {
                    if !matches!(s.as_str(), "none" | "unrun" | "verified") {
                        return Err(invalid(
                            R,
                            format!(
                                "format {name:?} has invalid oracle_status {s:?} (expected \"none\", \"unrun\", or \"verified\")"
                            ),
                        ));
                    }
                    s
                }
                None => {
                    if oracle_tool == "none" {
                        "none".to_string()
                    } else {
                        "verified".to_string()
                    }
                }
            };
            let artifact = opt_str_field(R, sec, "artifact")?;
            let round_trip_identity = req_bool(R, sec, "round_trip_identity")?;
            let certified_coordinate = req_bool(R, sec, "certified_coordinate")?;
            let plan_ref = req_str(R, sec, "plan_ref")?.to_string();
            let summary = req_str(R, sec, "summary")?.to_string();

            if id == 0 || !seen_ids.insert(id) {
                return Err(invalid(R, format!("duplicate or zero format id {id}")));
            }
            if name.trim().is_empty() || !seen_names.insert(name.clone()) {
                return Err(invalid(
                    R,
                    format!("duplicate or empty format name {name:?}"),
                ));
            }
            if !VALID_FORMAT_KINDS.contains(&kind.as_str()) {
                return Err(invalid(
                    R,
                    format!(
                        "format {name:?} has unknown kind {kind:?} (expected one of {VALID_FORMAT_KINDS:?})"
                    ),
                ));
            }
            if !VALID_FORMAT_DIRECTIONS.contains(&direction.as_str()) {
                return Err(invalid(
                    R,
                    format!(
                        "format {name:?} has unknown direction {direction:?} (expected one of {VALID_FORMAT_DIRECTIONS:?})"
                    ),
                ));
            }
            if round_trip_identity && direction != "both" {
                return Err(invalid(
                    R,
                    format!(
                        "format {name:?} declares round_trip_identity = true but direction = {direction:?} (requires \"both\")"
                    ),
                ));
            }
            if kind == "audit_data_standard" && (!round_trip_identity || !certified_coordinate) {
                return Err(invalid(
                    R,
                    format!(
                        "audit_data_standard format {name:?} must declare round_trip_identity = true and certified_coordinate = true"
                    ),
                ));
            }
            if mime.trim().is_empty()
                || extension.trim().is_empty()
                || oracle_tool.trim().is_empty()
                || plan_ref.trim().is_empty()
                || summary.trim().is_empty()
            {
                return Err(invalid(
                    R,
                    format!("format {name:?} has empty required string field"),
                ));
            }

            rows.push(FormatRow {
                id,
                name,
                kind,
                direction,
                mime,
                extension,
                oracle_tool,
                oracle_status,
                artifact,
                round_trip_identity,
                certified_coordinate,
                plan_ref,
                summary,
            });
        }

        for required in [
            "beancount_v3",
            "hledger_journal",
            "ledger_cli_journal",
            "tigerbeetle_corpus_v1",
            "aicpa_ads_gl_v2",
            "aicpa_ads_gl_v3",
            "aicpa_ads_gl_v4",
            "oecd_saft_v2",
            "xbrl_gl_instance_v1",
            "csv_gl_v1",
            "ndjson_gl_stream_v1",
            "iso20022_camt053",
            "bai2_v2",
            "ofx_qbo_v2",
            "quickbooks_iif_v1",
            "quickbooks_csv_v1",
            "xero_csv_v1",
            "netsuite_csv_v1",
            "sage_intacct_csv_v1",
            "sage_50_csv_v1",
        ] {
            if !seen_names.contains(required) {
                return Err(invalid(
                    R,
                    format!("missing required interop format {required:?}"),
                ));
            }
        }

        Ok(Self {
            schema_version,
            rows,
        })
    }

    pub fn by_name(&self, name: &str) -> Option<&FormatRow> {
        self.rows.iter().find(|r| r.name == name)
    }

    pub fn by_id(&self, id: u16) -> Option<&FormatRow> {
        self.rows.iter().find(|r| r.id == id)
    }
}
