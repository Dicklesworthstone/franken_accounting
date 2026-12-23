//! Company-year pairwise feature coverage registry
//! (`registries/company_years.toml`, bead `fa-r8zg.50`).
//!
//! Enforces that every unordered pair of declared routine features meets in at
//! least one full-year company operability suite, so no routine feature
//! interaction can go untested without `registry-check` naming the exact
//! missing pairs.

use std::collections::BTreeSet;

use crate::toml::{self, Table, Value};

pub const COMPANY_YEARS_TOML: &str = include_str!("../../../registries/company_years.toml");
const FILE: &str = "company_years.toml";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutineFeatureRow {
    pub id: String,
    pub label: String,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UniversalRequirementRow {
    pub id: String,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompanyYearRow {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub test_target: String,
    pub lane: String,
    pub features: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompanyYearsRegistry {
    pub features: Vec<RoutineFeatureRow>,
    pub universal_requirements: Vec<UniversalRequirementRow>,
    pub companies: Vec<CompanyYearRow>,
}

fn req_str(row: &Table, context: &str, key: &str) -> Result<String, String> {
    let val = row
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{FILE}: {context} missing non-empty string `{key}`"))?;
    Ok(val.to_string())
}

fn req_str_array(row: &Table, context: &str, key: &str) -> Result<Vec<String>, String> {
    let arr = row
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{FILE}: {context} missing array `{key}`"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                format!("{FILE}: {context} `{key}` contains non-string or empty entry")
            })?;
        out.push(s.to_string());
    }
    Ok(out)
}

impl CompanyYearsRegistry {
    pub fn embedded() -> Result<Self, String> {
        Self::parse(COMPANY_YEARS_TOML)
    }

    /// Parse `company_years.toml` and verify structural validity AND complete
    /// pairwise coverage across every declared routine feature.
    pub fn parse(text: &str) -> Result<Self, String> {
        let reg = Self::parse_unchecked_pairs(text)?;
        let missing = reg.missing_pairs();
        if !missing.is_empty() {
            let preview: Vec<String> = missing
                .iter()
                .take(12)
                .map(|(a, b)| format!("({a}, {b})"))
                .collect();
            let suffix = if missing.len() > 12 {
                format!(" (+{} more)", missing.len() - 12)
            } else {
                String::new()
            };
            return Err(format!(
                "{FILE}: {} of {} routine feature pair(s) never meet in any company year: {}{}",
                missing.len(),
                reg.total_pairs(),
                preview.join(", "),
                suffix
            ));
        }
        Ok(reg)
    }

    /// Parse structural rows without requiring pairwise coverage (used to
    /// inspect missing pairs programmatically).
    pub fn parse_unchecked_pairs(text: &str) -> Result<Self, String> {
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

        let feature_tables = doc
            .arrays
            .get("feature")
            .ok_or_else(|| format!("{FILE}: missing [[feature]] tables"))?;
        if feature_tables.len() < 2 {
            return Err(format!(
                "{FILE}: [[feature]] must declare at least 2 features"
            ));
        }
        let mut features = Vec::with_capacity(feature_tables.len());
        let mut feature_ids = BTreeSet::new();
        for row in feature_tables {
            let id = req_str(row, "[[feature]]", "id")?;
            if !feature_ids.insert(id.clone()) {
                return Err(format!("{FILE}: duplicate feature id `{id}`"));
            }
            let ctx = format!("feature `{id}`");
            let label = req_str(row, &ctx, "label")?;
            let description = req_str(row, &ctx, "description")?;
            features.push(RoutineFeatureRow {
                id,
                label,
                description,
            });
        }

        let req_tables = doc
            .arrays
            .get("universal_requirement")
            .ok_or_else(|| format!("{FILE}: missing [[universal_requirement]] tables"))?;
        if req_tables.is_empty() {
            return Err(format!(
                "{FILE}: [[universal_requirement]] must not be empty"
            ));
        }
        let mut universal_requirements = Vec::with_capacity(req_tables.len());
        let mut req_ids = BTreeSet::new();
        for row in req_tables {
            let id = req_str(row, "[[universal_requirement]]", "id")?;
            if !req_ids.insert(id.clone()) {
                return Err(format!("{FILE}: duplicate universal_requirement id `{id}`"));
            }
            let ctx = format!("universal_requirement `{id}`");
            let description = req_str(row, &ctx, "description")?;
            universal_requirements.push(UniversalRequirementRow { id, description });
        }

        let company_tables = doc
            .arrays
            .get("company")
            .ok_or_else(|| format!("{FILE}: missing [[company]] tables"))?;
        if company_tables.is_empty() {
            return Err(format!("{FILE}: [[company]] must not be empty"));
        }
        let mut companies = Vec::with_capacity(company_tables.len());
        let mut company_ids = BTreeSet::new();
        let mut test_targets = BTreeSet::new();
        for row in company_tables {
            let id = req_str(row, "[[company]]", "id")?;
            if !company_ids.insert(id.clone()) {
                return Err(format!("{FILE}: duplicate company id `{id}`"));
            }
            let ctx = format!("company `{id}`");
            let name = req_str(row, &ctx, "name")?;
            let summary = req_str(row, &ctx, "summary")?;
            let test_target = req_str(row, &ctx, "test_target")?;
            if !test_targets.insert(test_target.clone()) {
                return Err(format!(
                    "{FILE}: duplicate test_target `{test_target}` on {ctx}"
                ));
            }
            let lane = req_str(row, &ctx, "lane")?;
            if !matches!(lane.as_str(), "test" | "company-years") {
                return Err(format!(
                    "{FILE}: {ctx} lane `{lane}` must be `test` or `company-years`"
                ));
            }
            let feat_list = req_str_array(row, &ctx, "features")?;
            if feat_list.is_empty() {
                return Err(format!("{FILE}: {ctx} features must not be empty"));
            }
            let mut seen_feats = BTreeSet::new();
            for f in &feat_list {
                if !feature_ids.contains(f) {
                    return Err(format!("{FILE}: {ctx} cites unknown feature `{f}`"));
                }
                if !seen_feats.insert(f.as_str()) {
                    return Err(format!("{FILE}: {ctx} lists duplicate feature `{f}`"));
                }
            }
            companies.push(CompanyYearRow {
                id,
                name,
                summary,
                test_target,
                lane,
                features: feat_list,
            });
        }

        Ok(Self {
            features,
            universal_requirements,
            companies,
        })
    }

    /// Total unordered pairs C(n, 2) among all declared routine features.
    pub fn total_pairs(&self) -> usize {
        let n = self.features.len();
        n.saturating_mul(n.saturating_sub(1)) / 2
    }

    /// Every unordered pair `(a, b)` of declared routine features that never
    /// appears together in any company year, in sorted deterministic order.
    pub fn missing_pairs(&self) -> Vec<(String, String)> {
        let company_sets: Vec<BTreeSet<&str>> = self
            .companies
            .iter()
            .map(|c| c.features.iter().map(String::as_str).collect())
            .collect();
        let mut ids: Vec<&str> = self.features.iter().map(|f| f.id.as_str()).collect();
        ids.sort_unstable();
        let mut missing = Vec::new();
        for (i, &a) in ids.iter().enumerate() {
            for &b in &ids[i + 1..] {
                let covered = company_sets
                    .iter()
                    .any(|set| set.contains(a) && set.contains(b));
                if !covered {
                    missing.push((a.to_string(), b.to_string()));
                }
            }
        }
        missing
    }

    /// Look up one company's declared feature set so a company-year test can
    /// assert it exercised every feature it claims.
    pub fn company(&self, id: &str) -> Option<&CompanyYearRow> {
        self.companies.iter().find(|c| c.id == id)
    }
}
