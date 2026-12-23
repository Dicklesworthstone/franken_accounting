//! Registered journal readers (`registries/readers.toml`, bead `fa-r8zg.21`).
//!
//! Lists every journal reader and its public report entry points so
//! `registry-check` and the reader-closure matrix fail whenever a public report
//! surface is added without declaring its support over every admitted entry
//! shape.

use std::collections::BTreeSet;

use crate::toml::{self, Table, Value};

pub const READERS_TOML: &str = include_str!("../../../registries/readers.toml");

const VALID_CATEGORIES: &[&str] = &[
    "trial_balance",
    "statement",
    "consolidation",
    "gl",
    "explain",
    "query",
    "registers",
    "verify",
    "close",
    "notary",
    "lantern",
    "export",
    "scenario",
    "bank",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaderRow {
    pub id: String,
    pub category: String,
    pub owner_crate: String,
    pub entry_points: Vec<String>,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadersRegistry {
    pub readers: Vec<ReaderRow>,
}

impl ReadersRegistry {
    pub fn embedded() -> Result<Self, String> {
        Self::parse(READERS_TOML)
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let doc = toml::parse(text).map_err(|e| format!("readers.toml: {e}"))?;
        let schema = doc
            .root
            .get("schema_version")
            .and_then(Value::as_int)
            .ok_or_else(|| "readers.toml: missing integer `schema_version`".to_string())?;
        if schema != 1 {
            return Err(format!(
                "readers.toml: unsupported schema_version {schema} (expected 1)"
            ));
        }
        let rows = doc
            .arrays
            .get("reader")
            .ok_or_else(|| "readers.toml: missing [[reader]] tables".to_string())?;
        if rows.is_empty() {
            return Err("readers.toml: [[reader]] must not be empty".into());
        }
        let mut seen_ids = BTreeSet::new();
        let mut seen_entry_points = BTreeSet::new();
        let mut readers = Vec::with_capacity(rows.len());
        for row in rows {
            let id = req_str(row, "id")?.to_string();
            if !seen_ids.insert(id.clone()) {
                return Err(format!("readers.toml: duplicate reader id `{id}`"));
            }
            let category = req_str(row, "category")?.to_string();
            if !VALID_CATEGORIES.contains(&category.as_str()) {
                return Err(format!(
                    "readers.toml: reader `{id}` has unknown category `{category}`"
                ));
            }
            let owner_crate = req_str(row, "owner_crate")?.to_string();
            let description = req_str(row, "description")?.to_string();
            let entry_points = req_str_array(row, "entry_points", &id)?;
            if entry_points.is_empty() {
                return Err(format!(
                    "readers.toml: reader `{id}` must list at least one entry_point"
                ));
            }
            for ep in &entry_points {
                if !seen_entry_points.insert(ep.clone()) {
                    return Err(format!(
                        "readers.toml: duplicate entry_point `{ep}` (also claimed by `{id}`)"
                    ));
                }
            }
            readers.push(ReaderRow {
                id,
                category,
                owner_crate,
                entry_points,
                description,
            });
        }
        Ok(Self { readers })
    }

    #[must_use]
    pub fn by_id(&self, id: &str) -> Option<&ReaderRow> {
        self.readers.iter().find(|r| r.id == id)
    }

    #[must_use]
    pub fn owner_of_entry_point(&self, entry_point: &str) -> Option<&ReaderRow> {
        self.readers
            .iter()
            .find(|r| r.entry_points.iter().any(|ep| ep == entry_point))
    }

    #[must_use]
    pub fn all_entry_points(&self) -> BTreeSet<&str> {
        self.readers
            .iter()
            .flat_map(|r| r.entry_points.iter().map(String::as_str))
            .collect()
    }
}

fn req_str<'a>(table: &'a Table, key: &str) -> Result<&'a str, String> {
    table
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("readers.toml: missing or empty string `{key}`"))
}

fn req_str_array(table: &Table, key: &str, id: &str) -> Result<Vec<String>, String> {
    let arr = table
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("readers.toml: reader `{id}` missing array `{key}`"))?;
    arr.iter()
        .map(|v| {
            v.as_str()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    format!(
                        "readers.toml: reader `{id}` `{key}` contains non-string or empty entry"
                    )
                })
        })
        .collect()
}
