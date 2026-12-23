//! `registries/procedure_oracles.toml`: independent naive-reference oracle
//! coverage table for every registered Lantern procedure (plan §16.2,
//! bead `fa-r8zg.45`).
//!
//! Every procedure in `registries/procedures.toml` must either declare a live
//! `naive_reference` function in `fa_reference::lantern` (written independently
//! from the registry text) or a `property_check` entry naming both its `reason`
//! and its `alternative_check`. Zero silent gaps.

use std::collections::{BTreeMap, BTreeSet};

use crate::procedures::Procedures;
use crate::toml::{self, Table, Value};

pub const PROCEDURE_ORACLES_TOML: &str = include_str!("../../../registries/procedure_oracles.toml");
const FILE: &str = "procedure_oracles.toml";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleKind {
    NaiveReference,
    PropertyCheck,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcedureOracleRow {
    pub procedure: String,
    pub kind: OracleKind,
    pub function: Option<String>,
    pub author: Option<String>,
    pub independent_from_engine: Option<bool>,
    pub reason: Option<String>,
    pub alternative_check: Option<String>,
    pub spec_source: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcedureOracles {
    pub rows: Vec<ProcedureOracleRow>,
    by_procedure: BTreeMap<String, usize>,
}

fn req_str(row: &Table, ctx: &str, key: &str) -> Result<String, String> {
    row.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("{FILE}: {ctx} missing non-empty string `{key}`"))
}

impl ProcedureOracles {
    pub fn embedded() -> Result<Self, String> {
        let procedures = Procedures::embedded().map_err(|e| e.to_string())?;
        Self::from_text(PROCEDURE_ORACLES_TOML, &procedures)
    }

    pub fn from_text(text: &str, procedures: &Procedures) -> Result<Self, String> {
        let doc = toml::parse(text).map_err(|e| format!("{FILE}: {e}"))?;
        let schema = doc
            .root
            .get("schema_version")
            .and_then(Value::as_int)
            .ok_or_else(|| format!("{FILE}: missing integer `schema_version`"))?;
        if schema != 1 {
            return Err(format!(
                "{FILE}: unsupported schema_version {schema} (expected 1)"
            ));
        }

        let tables = doc
            .arrays
            .get("oracle")
            .ok_or_else(|| format!("{FILE}: missing [[oracle]] tables"))?;

        let valid_procs: BTreeSet<&str> = procedures.rows.iter().map(|p| p.id.as_str()).collect();
        let mut rows = Vec::with_capacity(tables.len());
        let mut by_procedure = BTreeMap::new();

        for row in tables {
            let procedure = req_str(row, "[[oracle]]", "procedure")?;
            if !valid_procs.contains(procedure.as_str()) {
                return Err(format!(
                    "{FILE}: oracle row names unknown procedure `{procedure}`"
                ));
            }
            if by_procedure.contains_key(&procedure) {
                return Err(format!(
                    "{FILE}: duplicate [[oracle]] row for procedure `{procedure}`"
                ));
            }
            let ctx = format!("oracle `{procedure}`");
            let kind_str = req_str(row, &ctx, "kind")?;
            let spec_source = req_str(row, &ctx, "spec_source")?;

            let (kind, function, author, independent_from_engine, reason, alternative_check) =
                match kind_str.as_str() {
                    "naive_reference" => {
                        let func = req_str(row, &ctx, "function")?;
                        if !func.starts_with("fa_reference::lantern::") {
                            return Err(format!(
                                "{FILE}: {ctx} `function` `{func}` must live under `fa_reference::lantern::`"
                            ));
                        }
                        let author = req_str(row, &ctx, "author")?;
                        let independent = row
                            .get("independent_from_engine")
                            .and_then(Value::as_bool)
                            .ok_or_else(|| {
                                format!("{FILE}: {ctx} missing bool `independent_from_engine`")
                            })?;
                        if !independent {
                            return Err(format!(
                                "{FILE}: {ctx} naive_reference must declare `independent_from_engine = true`"
                            ));
                        }
                        (
                            OracleKind::NaiveReference,
                            Some(func),
                            Some(author),
                            Some(true),
                            None,
                            None,
                        )
                    }
                    "property_check" => {
                        let reason = req_str(row, &ctx, "reason")?;
                        let alt = req_str(row, &ctx, "alternative_check")?;
                        (
                            OracleKind::PropertyCheck,
                            None,
                            None,
                            None,
                            Some(reason),
                            Some(alt),
                        )
                    }
                    other => {
                        return Err(format!(
                            "{FILE}: {ctx} has unknown kind `{other}` (expected `naive_reference` or `property_check`)"
                        ));
                    }
                };

            let idx = rows.len();
            by_procedure.insert(procedure.clone(), idx);
            rows.push(ProcedureOracleRow {
                procedure,
                kind,
                function,
                author,
                independent_from_engine,
                reason,
                alternative_check,
                spec_source,
            });
        }

        let missing: Vec<&str> = procedures
            .rows
            .iter()
            .map(|p| p.id.as_str())
            .filter(|id| !by_procedure.contains_key(*id))
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "{FILE}: registered procedure(s) missing an [[oracle]] declaration: {}",
                missing.join(", ")
            ));
        }

        Ok(Self { rows, by_procedure })
    }

    #[must_use]
    pub fn get(&self, procedure: &str) -> Option<&ProcedureOracleRow> {
        self.by_procedure.get(procedure).map(|&idx| &self.rows[idx])
    }
}
