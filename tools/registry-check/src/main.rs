//! `registry-check` — validates all `registries/*.toml` schemas, cross-registry
//! foreign keys, `FA-REF-*` refusal catalog immutability, cross-document
//! `claims_lint`, and the G0 completeness report (plan §18.2, §19 G0, beads
//! `fa-ad8d`, `fa-szi`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode as ProcessExitCode};

use fa_registry::account_roles::AccountRoles;
use fa_registry::document_stores::DocumentStores;
use fa_registry::evidence_artifacts::{
    ArtifactVerificationLog, EvidenceArtifacts, verify_claim_artifact_cross_refs,
    verify_prose_claims_lint,
};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_registry::foundations::Ledger;
use fa_registry::g0::{
    CheckerIndex, ClaimsLintConfig, Constitution, ConversionLaws, EvidenceRegistry, Formats,
    FxLaws, LotLaws, OperationCosts, PeriodStatesRegistry, ProofLanes, RelationshipBases,
    SloRegistry, SupersessionKinds, TracingLaws,
};
use fa_registry::intake_sources::IntakeSources;
use fa_registry::invariants::{Invariants, Status as InvariantStatus};
use fa_registry::lantern_calibration::LanternCalibration;
use fa_registry::mutants::MutantLedger;
use fa_registry::procedures::Procedures;
use fa_registry::reason_codes::ReasonCodes;
use fa_registry::redaction_contracts::RedactionContracts;
use fa_registry::refusal_catalog::RefusalCatalog;
use fa_registry::scoreboard::Scoreboard;
use fa_registry::sod_policy::SodPolicy;
use fa_registry::threat_model::ThreatModel;
use fa_registry::toml::{self, Table, Value};
use fa_registry::topology::Topology;
use fa_registry::unwired_modules::UnwiredModules;
use fa_registry::{
    Admissibility, CapabilityCaveats, ControlKinds, EntryClasses, ExitCodes, IntentDependencies,
    Symbols, parse_units, rounding_laws_embedded,
};

/// Canonical durable `(code, name, exit_name)` tuples that may never be renumbered
/// or repurposed for a different meaning (`refusal_catalog.toml` additive law).
const IMMUTABLE_REFUSALS: &[(&str, &str, &str)] = &[
    ("FA-REF-001", "UNBALANCED", "refusal"),
    ("FA-REF-002", "NOT_A_LEAF", "refusal"),
    ("FA-REF-003", "UNIT_POLICY", "refusal"),
    ("FA-REF-004", "UNKNOWN_ACCOUNT", "refusal"),
    ("FA-REF-005", "DIMENSION_MISSING", "refusal"),
    ("FA-REF-007", "CONFIRMATION_REQUIRED", "safety"),
    ("FA-REF-008", "SOD", "safety"),
    ("FA-REF-010", "PERIOD_LAW", "safety"),
    ("FA-REF-011", "CAPABILITY", "safety"),
    ("FA-REF-012", "APPROVALS", "safety"),
    ("FA-REF-013", "AGENT_TRUNK", "safety"),
    ("FA-REF-020", "PERIOD_RESOLVE", "refusal"),
    ("FA-REF-030", "CONFLICT", "conflict"),
    ("FA-REF-032", "IDEMPOTENCY_CONFLICT", "conflict"),
    ("FA-REF-040", "TRANSITION", "safety"),
    ("FA-REF-050", "REVERSAL_TARGET", "refusal"),
    ("FA-REF-060", "RESOLUTION_TARGET", "refusal"),
    ("FA-REF-070", "SETTLE_TARGET", "refusal"),
    ("FA-REF-080", "EVIDENCE_MINIMUM", "refusal"),
    ("FA-REF-090", "AVAILABILITY_LOWER", "refusal"),
    ("FA-REF-129", "BUNDLE_LIMIT", "refusal"),
];

/// Closed capability-op vocabulary (`crates/fa-policy/src/op.rs`).
const REGISTERED_OPS: &[&str] = &[
    "read",
    "post",
    "post_softclosed",
    "post_closed",
    "approve",
    "reconcile",
    "close",
    "reopen",
    "restate",
    "migrate",
    "schema_change",
    "rule_change",
    "issue_capability",
    "witness",
    "verify",
    "produce",
    "hold",
    "erase",
    "privileged",
    "receivership",
    "partial_view",
    "maintain",
];

const EXPECTED_REGISTRIES: &[&str] = &[
    "account_roles.toml",
    "account_types.toml",
    "admissibility.toml",
    "allocation_laws.toml",
    "capability_caveats.toml",
    "checker_index.toml",
    "claims_lint.toml",
    "commodity_laws.toml",
    "constitution.toml",
    "conversion_laws.toml",
    "document_stores.toml",
    "entry_classes.toml",
    "evidence.toml",
    "evidence_artifacts.toml",
    "evidence_policy.toml",
    "exit_codes.toml",
    "formats.toml",
    "foundation_dependencies.toml",
    "fx_laws.toml",
    "intake_sources.toml",
    "intents.toml",
    "invariants.toml",
    "lantern_calibration.toml",
    "limits.toml",
    "lot_laws.toml",
    "mutants.toml",
    "operation_costs.toml",
    "period_states.toml",
    "procedures.toml",
    "proof_lanes.toml",
    "proportional_post_laws.toml",
    "reason_codes.toml",
    "redaction_contracts.toml",
    "refusal_catalog.toml",
    "relationship_bases.toml",
    "rounding_laws.toml",
    "scoreboard.toml",
    "slo.toml",
    "sod_policy.toml",
    "supersession_kinds.toml",
    "symbols.toml",
    "threat_model.toml",
    "tracing_laws.toml",
    "units.toml",
    "unwired_modules.toml",
    "verbs.toml",
    "workspace_topology.toml",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactFreshnessRow {
    pub artifact_id: String,
    pub artifact_commit: String,
    pub head_commit: String,
    pub commits_behind: Option<u64>,
    pub freshness_status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckSummary {
    pub files_checked: usize,
    pub invariants_live: usize,
    pub invariants_total: usize,
    pub refusals_checked: usize,
    pub verbs_checked: usize,
    pub mcp_tools_checked: usize,
    /// Tools on the default MCP surface (plan §15.4: at most 40); tools of
    /// on-demand clusters are checked but not exposed by default.
    pub mcp_default_tools: usize,
    pub mcp_excluded_permanent_host_only: usize,
    pub mcp_excluded_pending_confirm_plan: usize,
    pub bench_manifests_checked: usize,
    pub markers_checked: usize,
    pub evidence_logs: Vec<ArtifactVerificationLog>,
    pub artifact_freshness: Vec<ArtifactFreshnessRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum G0Status {
    Present,
    OwnedBy(String),
    Missing(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct G0Row {
    pub path: String,
    pub kind: String,
    pub owner_bead: String,
    pub status: G0Status,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct G0Report {
    pub total: usize,
    pub present: usize,
    pub owned: usize,
    pub missing: usize,
    pub rows: Vec<G0Row>,
}

fn req_str<'a>(file: &str, table: &'a Table, key: &str) -> Result<&'a str, String> {
    table
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("{file}: missing or empty string `{key}`"))
}

fn req_int(file: &str, table: &Table, key: &str) -> Result<i128, String> {
    table
        .get(key)
        .and_then(Value::as_int)
        .ok_or_else(|| format!("{file}: missing integer `{key}`"))
}

fn req_str_array(file: &str, table: &Table, key: &str) -> Result<Vec<String>, String> {
    let arr = table
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{file}: missing array `{key}`"))?;
    arr.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("{file}: `{key}` contains non-string"))
        })
        .collect()
}

/// One nested object/bundle/statement schema. A format's `major` starts at
/// 1; a breaking-major transition (plan Appendix A) is admissible only with
/// its explicit transition: `versions` names every supported version in
/// order, `["1:<name>", …, "<major>:<name>"]`. A bare major bump still fails.
fn check_nested_schema(file: &str, text: &str) -> Result<(), String> {
    let doc = toml::parse(text).map_err(|e| format!("{file}: {e}"))?;
    if req_int(file, &doc.root, "schema_version")? != 1 {
        return Err(format!("{file}: schema_version must be 1"));
    }
    let Some(raw_major) = doc.root.get("major") else {
        return Ok(());
    };
    let major = raw_major
        .as_int()
        .ok_or_else(|| format!("{file}: `major` must be an integer"))?;
    if major < 1 {
        return Err(format!("{file}: major version must be at least 1"));
    }
    if major == 1 {
        return Ok(());
    }
    let versions = doc
        .root
        .get("versions")
        .and_then(Value::as_array)
        .unwrap_or(&[]);
    let declared = usize::try_from(major).is_ok_and(|count| versions.len() == count)
        && versions.iter().enumerate().all(|(index, version)| {
            version
                .as_str()
                .and_then(|text| text.strip_prefix(&format!("{}:", index + 1)))
                .is_some_and(|name| !name.trim().is_empty())
        });
    if !declared {
        return Err(format!(
            "{file}: major version {major} requires its declared transition `versions = [\"1:<name>\", …, \"{major}:<name>\"]`"
        ));
    }
    Ok(())
}

pub fn check_account_types(text: &str) -> Result<usize, String> {
    const F: &str = "account_types.toml";
    let doc = toml::parse(text).map_err(|e| format!("{F}: {e}"))?;
    if req_int(F, &doc.root, "schema_version")? != 1 {
        return Err(format!("{F}: schema_version must be 1"));
    }
    let rows = doc
        .arrays
        .get("account_type")
        .ok_or_else(|| format!("{F}: missing [[account_type]]"))?;
    if rows.is_empty() {
        return Err(format!("{F}: [[account_type]] is empty"));
    }
    let mut tags = BTreeSet::new();
    let mut names = BTreeSet::new();
    for row in rows {
        let tag = req_int(F, row, "tag")?;
        let name = req_str(F, row, "name")?;
        let kind = req_str(F, row, "kind")?;
        let normal = req_int(F, row, "normal_balance")?;
        if !matches!(kind, "stock" | "flow" | "memo") {
            return Err(format!("{F}: `{name}` has invalid kind `{kind}`"));
        }
        if !matches!(normal, 0 | 1) {
            return Err(format!(
                "{F}: `{name}` has invalid normal_balance `{normal}`"
            ));
        }
        if !tags.insert(tag) {
            return Err(format!("{F}: duplicate tag `{tag}`"));
        }
        if !names.insert(name.to_string()) {
            return Err(format!("{F}: duplicate account_type `{name}`"));
        }
    }
    Ok(rows.len())
}

pub fn check_allocation_laws(text: &str) -> Result<usize, String> {
    const F: &str = "allocation_laws.toml";
    let doc = toml::parse(text).map_err(|e| format!("{F}: {e}"))?;
    if req_int(F, &doc.root, "schema_version")? != 1 {
        return Err(format!("{F}: schema_version must be 1"));
    }
    if req_int(F, &doc.root, "max_targets")? <= 0 {
        return Err(format!("{F}: max_targets must be positive"));
    }
    let rows = doc
        .arrays
        .get("law")
        .ok_or_else(|| format!("{F}: missing [[law]]"))?;
    if rows.is_empty() {
        return Err(format!("{F}: [[law]] is empty"));
    }
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for row in rows {
        let id = req_int(F, row, "id")?;
        let _version = req_int(F, row, "version")?;
        let name = req_str(F, row, "name")?;
        let _basis = req_str(F, row, "basis")?;
        let _ordering = req_str(F, row, "ordering")?;
        let _rounding = req_str(F, row, "rounding")?;
        let _signed = req_str(F, row, "signed")?;
        if !ids.insert(id) {
            return Err(format!("{F}: duplicate law id `{id}`"));
        }
        if !names.insert(name.to_string()) {
            return Err(format!("{F}: duplicate law name `{name}`"));
        }
    }
    Ok(rows.len())
}

pub fn check_proportional_post_laws(text: &str) -> Result<usize, String> {
    const F: &str = "proportional_post_laws.toml";
    let doc = toml::parse(text).map_err(|e| format!("{F}: {e}"))?;
    if doc.root.len() != 2
        || req_int(F, &doc.root, "schema_version")? != 1
        || !(2..=4096).contains(&req_int(F, &doc.root, "max_legs")?)
        || !doc.tables.is_empty()
        || doc.arrays.len() != 1
    {
        return Err(format!("{F}: unsupported schema or leg bound"));
    }
    let rows = doc
        .arrays
        .get("law")
        .ok_or_else(|| format!("{F}: missing [[law]]"))?;
    let [row] = rows.as_slice() else {
        return Err(format!(
            "{F}: BalancedLargestRemainder requires exactly one law row"
        ));
    };
    if row.len() != 9 || req_int(F, row, "id")? != 1 || req_int(F, row, "version")? != 1 {
        return Err(format!("{F}: unknown law identity, version or fields"));
    }
    for (field, expected) in [
        ("name", "BalancedLargestRemainder"),
        (
            "domain",
            "positive-native-monetary-legs; exact-rate-in-[0,1]",
        ),
        ("partition", "unit-and-normalized-legal-entity"),
        (
            "target",
            "common-pending-debit-credit-total-times-rate; HalfEven",
        ),
        (
            "allocation",
            "same-target-per-side; largest-remainder; ties-lowest-source-ordinal",
        ),
        (
            "zero",
            "omit-zero-posted-legs; empty-result-refuses-with-VoidReserve",
        ),
        (
            "remainder",
            "released-per-original-leg; never-a-new-posting",
        ),
    ] {
        if req_str(F, row, field)? != expected {
            return Err(format!("{F}: {field} differs from the executable law"));
        }
    }
    Ok(1)
}

pub fn check_limits(text: &str) -> Result<usize, String> {
    const F: &str = "limits.toml";
    let doc = toml::parse(text).map_err(|e| format!("{F}: {e}"))?;
    if req_int(F, &doc.root, "schema_version")? != 1 {
        return Err(format!("{F}: schema_version must be 1"));
    }
    let rows = doc
        .arrays
        .get("limit")
        .ok_or_else(|| format!("{F}: missing [[limit]]"))?;
    if rows.is_empty() {
        return Err(format!("{F}: [[limit]] is empty"));
    }
    let mut names = BTreeSet::new();
    for row in rows {
        let name = req_str(F, row, "name")?;
        let value = req_int(F, row, "value")?;
        if value <= 0 {
            return Err(format!("{F}: limit `{name}` must have positive value"));
        }
        if !names.insert(name.to_string()) {
            return Err(format!("{F}: duplicate limit `{name}`"));
        }
    }
    Ok(rows.len())
}

pub fn check_refusal_immutability(text: &str, exits: &ExitCodes) -> Result<usize, String> {
    let catalog = RefusalCatalog::from_text(text, exits).map_err(|e| e.to_string())?;
    let by_code: BTreeMap<&str, (&str, &str)> = catalog
        .rows
        .iter()
        .map(|r| (r.code.as_str(), (r.name.as_str(), r.exit_name.as_str())))
        .collect();
    for (code, expected_name, expected_exit) in IMMUTABLE_REFUSALS {
        let Some((actual_name, actual_exit)) = by_code.get(code) else {
            return Err(format!(
                "refusal_catalog.toml: durable refusal `{code}` (`{expected_name}`) was removed"
            ));
        };
        if actual_name != expected_name || actual_exit != expected_exit {
            return Err(format!(
                "refusal_catalog.toml: durable refusal `{code}` mutated from ({expected_name}, {expected_exit}) to ({actual_name}, {actual_exit})"
            ));
        }
    }
    Ok(catalog.rows.len())
}

/// `(verbs, every mcp.tool row, the default-surface tools)`.
pub fn check_verbs(text: &str, exits: &ExitCodes) -> Result<(usize, usize, usize), String> {
    const F: &str = "verbs.toml";
    let doc = toml::parse(text).map_err(|e| format!("{F}: {e}"))?;
    if req_int(F, &doc.root, "schema_version")? != 1 {
        return Err(format!("{F}: schema_version must be 1"));
    }
    let valid_exits: BTreeSet<i128> = exits.rows.iter().map(|r| i128::from(r.code)).collect();
    let valid_ops: BTreeSet<&str> = REGISTERED_OPS.iter().copied().collect();
    let events = doc
        .arrays
        .get("event")
        .ok_or_else(|| format!("{F}: missing [[event]]"))?;
    let mut event_names = BTreeSet::new();
    for ev in events {
        let name = req_str(F, ev, "name")?;
        if !event_names.insert(name.to_string()) {
            return Err(format!("{F}: duplicate event `{name}`"));
        }
    }
    let verbs = doc
        .arrays
        .get("verb")
        .ok_or_else(|| format!("{F}: missing [[verb]]"))?;
    let mut verb_subs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for v in verbs {
        let name = req_str(F, v, "name")?;
        let subs = req_str_array(F, v, "subcommands")?;
        let v_events = req_str_array(F, v, "events")?;
        for ev in &v_events {
            if !event_names.contains(ev) {
                return Err(format!(
                    "{F}: verb `{name}` references undeclared event `{ev}`"
                ));
            }
        }
        if v.contains_key("ops") {
            for op in req_str_array(F, v, "ops")? {
                if !valid_ops.contains(op.as_str()) {
                    return Err(format!(
                        "{F}: verb `{name}` references unregistered capability op `{op}`"
                    ));
                }
            }
        }
        let exits_arr = v
            .get("exits")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{F}: verb `{name}` missing `exits`"))?;
        for code_val in exits_arr {
            let code = code_val
                .as_int()
                .ok_or_else(|| format!("{F}: verb `{name}` has non-int exit code"))?;
            if !valid_exits.contains(&code) {
                return Err(format!(
                    "{F}: verb `{name}` references unregistered exit code `{code}` (not in exit_codes.toml)"
                ));
            }
        }
        if verb_subs.insert(name.to_string(), subs).is_some() {
            return Err(format!("{F}: duplicate verb `{name}`"));
        }
    }
    if let Some(dangerous_rows) = doc.arrays.get("dangerous") {
        for d in dangerous_rows {
            let verb = req_str(F, d, "verb")?;
            let Some(declared_subs) = verb_subs.get(verb) else {
                return Err(format!(
                    "{F}: [[dangerous]] references unknown verb `{verb}`"
                ));
            };
            if let Some(raw_sub) = d.get("subcommand") {
                let sub = raw_sub.as_str().ok_or_else(|| {
                    format!("{F}: [[dangerous]] on `{verb}` has non-string `subcommand`")
                })?;
                if !declared_subs.iter().any(|s| s == sub) {
                    return Err(format!(
                        "{F}: [[dangerous]] references unknown subcommand `{verb} {sub}`"
                    ));
                }
            }
            let cond = req_str(F, d, "condition")?;
            let _safe = req_str(F, d, "safe")?;
            if let Some(op) = cond.strip_prefix("grant:") {
                if !valid_ops.contains(op) {
                    return Err(format!(
                        "{F}: [[dangerous]] on `{verb}` cites unknown capability op `{op}`"
                    ));
                }
            } else if !matches!(cond, "always" | "disposition:voids" | "existing-cells") {
                return Err(format!(
                    "{F}: [[dangerous]] on `{verb}` has unknown condition `{cond}`"
                ));
            }
        }
    }
    let tools = doc
        .arrays
        .get("mcp.tool")
        .ok_or_else(|| format!("{F}: missing [[mcp.tool]]"))?;
    // Plan §15.4: at most 40 tools are exposed by default; an on-demand
    // cluster (`on_demand = true`, `fa-mcp --cluster <name>`) is outside
    // the default surface.
    let declared_clusters: BTreeSet<&str> = doc
        .arrays
        .get("mcp.cluster")
        .map(|clusters| {
            clusters
                .iter()
                .filter_map(|c| c.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    let on_demand: BTreeSet<&str> = doc
        .arrays
        .get("mcp.cluster")
        .map(|clusters| {
            clusters
                .iter()
                .filter(|c| c.get("on_demand").and_then(Value::as_bool) == Some(true))
                .filter_map(|c| c.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    let default_tools = tools
        .iter()
        .filter(|t| {
            t.get("cluster")
                .and_then(Value::as_str)
                .is_none_or(|c| !on_demand.contains(c))
        })
        .count();
    if default_tools > 40 {
        return Err(format!(
            "{F}: mcp.tool count {default_tools} on the default surface exceeds plan §15.4 limit of 40"
        ));
    }
    let max_per_cluster = doc
        .tables
        .get("mcp")
        .and_then(|t| t.get("max_tools_per_cluster"))
        .and_then(Value::as_int)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| *n > 0)
        .unwrap_or(7);
    let mut seen_tools = BTreeSet::new();
    let mut tools_per_cluster: BTreeMap<&str, usize> = BTreeMap::new();
    for t in tools {
        let cluster = req_str(F, t, "cluster")?;
        if !declared_clusters.contains(cluster) {
            return Err(format!(
                "{F}: mcp.tool references unknown mcp.cluster `{cluster}`"
            ));
        }
        let tool_name = req_str(F, t, "name")?;
        if !seen_tools.insert((cluster, tool_name)) {
            return Err(format!("{F}: duplicate mcp.tool `{cluster}.{tool_name}`"));
        }
        let count = tools_per_cluster.entry(cluster).or_insert(0);
        *count = count.saturating_add(1);
        if *count > max_per_cluster {
            return Err(format!(
                "{F}: mcp.cluster `{cluster}` has {count} tools; plan §15.4 limit is {max_per_cluster}"
            ));
        }
        let verb = req_str(F, t, "verb")?;
        let Some(declared_subs) = verb_subs.get(verb) else {
            return Err(format!(
                "{F}: mcp.tool `{tool_name}` references unknown verb `{verb}`"
            ));
        };
        let tool_subs = req_str_array(F, t, "subcommands")?;
        for sc in &tool_subs {
            if !declared_subs.contains(sc) {
                return Err(format!(
                    "{F}: mcp.tool `{tool_name}` references unknown subcommand `{verb} {sc}`"
                ));
            }
        }
    }
    Ok((verbs.len(), tools.len(), default_tools))
}

/// Validate the two-tier MCP exclusion security taxonomy in `registries/verbs.toml`
/// (plan §15.4, §14.2/§14.4/§14.5; bead `fa-r8zg.10`):
/// - every `[[mcp.excluded]]` carries `tier` in `permanent_host_only | pending_confirm_plan`;
/// - every exclusion carries a non-empty `reason`;
/// - `permanent_host_only` rows must NOT set `owner_bead`;
/// - `pending_confirm_plan` rows MUST set a non-empty `owner_bead`, and when
///   `open_beads` is available (`.beads/issues.jsonl`), that bead MUST be live (non-closed);
/// - no `(verb, subcommand)` appears in both `[[mcp.tool]]` and `[[mcp.excluded]]`,
///   and no `(verb, subcommand)` is excluded twice.
///
/// Returns `(permanent_host_only_count, pending_confirm_plan_count)`.
pub fn check_mcp_exclusions(
    text: &str,
    open_beads: Option<&BTreeSet<String>>,
) -> Result<(usize, usize), String> {
    const F: &str = "verbs.toml";
    let doc = toml::parse(text).map_err(|e| format!("{F}: {e}"))?;
    let mut exposed: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    if let Some(tools) = doc.arrays.get("mcp.tool") {
        for t in tools {
            let verb = req_str(F, t, "verb")?.to_string();
            let subs = req_str_array(F, t, "subcommands")?;
            if subs.is_empty() {
                exposed.insert((verb, None));
            } else {
                for sc in subs {
                    exposed.insert((verb.clone(), Some(sc)));
                }
            }
        }
    }
    let Some(excluded_rows) = doc.arrays.get("mcp.excluded") else {
        return Ok((0, 0));
    };
    let mut seen: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    let mut permanent_count: usize = 0;
    let mut pending_count: usize = 0;
    for row in excluded_rows {
        let verb = req_str(F, row, "verb")?;
        let sub = match row.get("subcommand") {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| {
                        format!("{F}: [[mcp.excluded]] on `{verb}` has non-string `subcommand`")
                    })?
                    .to_string(),
            ),
        };
        let label = match &sub {
            Some(s) => format!("{verb} {s}"),
            None => verb.to_string(),
        };
        let key = (verb.to_string(), sub);
        if !seen.insert(key.clone()) {
            return Err(format!("{F}: duplicate [[mcp.excluded]] entry `{label}`"));
        }
        if exposed.contains(&key) {
            return Err(format!(
                "{F}: `{label}` appears in both [[mcp.tool]] and [[mcp.excluded]]"
            ));
        }
        let reason = req_str(F, row, "reason")?;
        if reason.trim().is_empty() {
            return Err(format!(
                "{F}: [[mcp.excluded]] `{label}` has an empty `reason`"
            ));
        }
        let tier = req_str(F, row, "tier").map_err(|_| {
            format!(
                "{F}: [[mcp.excluded]] `{label}` missing required `tier` (`permanent_host_only` or `pending_confirm_plan`)"
            )
        })?;
        let owner_bead = match row.get("owner_bead") {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| {
                        format!("{F}: [[mcp.excluded]] `{label}` has non-string `owner_bead`")
                    })?
                    .to_string(),
            ),
        };
        match tier {
            "permanent_host_only" => {
                if owner_bead.is_some() {
                    return Err(format!(
                        "{F}: [[mcp.excluded]] `{label}` has tier `permanent_host_only` and must not specify `owner_bead`"
                    ));
                }
                permanent_count = permanent_count.saturating_add(1);
            }
            "pending_confirm_plan" => {
                let Some(owner) = owner_bead.filter(|s| !s.trim().is_empty()) else {
                    return Err(format!(
                        "{F}: [[mcp.excluded]] `{label}` has tier `pending_confirm_plan` and requires a non-empty `owner_bead`"
                    ));
                };
                if let Some(live) = open_beads
                    && !live.contains(&owner)
                {
                    return Err(format!(
                        "{F}: [[mcp.excluded]] `{label}` (`pending_confirm_plan`) cites closed or unknown `owner_bead` `{owner}` — promote to MCP tool or reclassify as `permanent_host_only`"
                    ));
                }
                pending_count = pending_count.saturating_add(1);
            }
            other => {
                return Err(format!(
                    "{F}: [[mcp.excluded]] `{label}` has unknown tier `{other}` (expected `permanent_host_only` or `pending_confirm_plan`)"
                ));
            }
        }
    }
    if let Some(verbs) = doc.arrays.get("verb") {
        for v in verbs {
            let name = req_str(F, v, "name")?;
            let subs = req_str_array(F, v, "subcommands")?;
            let units: Vec<(String, Option<String>)> = if subs.is_empty() {
                vec![(name.to_string(), None)]
            } else {
                subs.into_iter()
                    .map(|sc| (name.to_string(), Some(sc)))
                    .collect()
            };
            for unit in units {
                if !exposed.contains(&unit) && !seen.contains(&unit) {
                    let label = match &unit.1 {
                        Some(s) => format!("{} {s}", unit.0),
                        None => unit.0.clone(),
                    };
                    return Err(format!(
                        "{F}: `{label}` is neither an [[mcp.tool]] nor a registered [[mcp.excluded]] entry"
                    ));
                }
            }
        }
    }
    Ok((permanent_count, pending_count))
}

fn git_rev_parse_commit(git_root: &Path, rev: &str) -> Result<Option<String>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .arg("rev-parse")
        .arg("--verify")
        .arg("--quiet")
        .arg(format!("{rev}^{{commit}}"))
        .output()
        .map_err(|e| format!("git rev-parse in {}: {e}", git_root.display()))?;
    if !out.status.success() {
        return Ok(None);
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(if sha.is_empty() { None } else { Some(sha) })
}

fn git_is_ancestor(git_root: &Path, ancestor: &str, descendant: &str) -> Result<bool, String> {
    let status = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .arg("merge-base")
        .arg("--is-ancestor")
        .arg(ancestor)
        .arg(descendant)
        .status()
        .map_err(|e| format!("git merge-base in {}: {e}", git_root.display()))?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        other => Err(format!(
            "git merge-base --is-ancestor {ancestor} {descendant} failed with status {other:?}"
        )),
    }
}

fn git_commits_behind(
    git_root: &Path,
    from_commit: &str,
    head_commit: &str,
) -> Result<u64, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .arg("rev-list")
        .arg("--count")
        .arg(format!("{from_commit}..{head_commit}"))
        .output()
        .map_err(|e| format!("git rev-list in {}: {e}", git_root.display()))?;
    if !out.status.success() {
        return Err(format!(
            "git rev-list --count {from_commit}..{head_commit} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .map_err(|e| format!("parse git rev-list count: {e}"))
}

/// Verify every `bench/manifests/*.toml` pins `substrate_rev` to the exact
/// `frankengraphdb` revision in `franken-stack.lock`, and validates
/// `incumbent_sha` against live git history unless explicitly marked
/// `incumbent_status = "pending_bootstrap"` with an open owner bead (`fa-r8zg.14`).
pub fn check_bench_manifest_pins(root: &Path) -> Result<usize, String> {
    let open_beads = load_open_beads(root);
    check_bench_manifest_pins_with_beads(root, open_beads.as_ref())
}

pub fn check_bench_manifest_pins_with_beads(
    root: &Path,
    open_beads: Option<&BTreeSet<String>>,
) -> Result<usize, String> {
    let lock_path = root.join("franken-stack.lock");
    let manifests_dir = root.join("bench").join("manifests");
    if !lock_path.is_file() || !manifests_dir.is_dir() {
        return Ok(0);
    }
    let lock_text =
        fs::read_to_string(&lock_path).map_err(|e| format!("{}: {e}", lock_path.display()))?;
    let lock_doc = toml::parse(&lock_text).map_err(|e| format!("franken-stack.lock: {e}"))?;
    let expected_rev = lock_doc
        .arrays
        .get("foundation")
        .and_then(|rows| {
            rows.iter().find_map(|row| {
                let name = row.get("name").and_then(Value::as_str)?;
                if name == "frankengraphdb" {
                    row.get("rev").and_then(Value::as_str).map(str::to_string)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| {
            "franken-stack.lock: missing [[foundation]] entry for `frankengraphdb` with `rev`"
                .to_string()
        })?;

    let has_git = root.join(".git").exists();
    let mut manifest_paths: Vec<PathBuf> = Vec::new();
    for entry in
        fs::read_dir(&manifests_dir).map_err(|e| format!("{}: {e}", manifests_dir.display()))?
    {
        let entry = entry.map_err(|e| format!("{}: {e}", manifests_dir.display()))?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("toml") {
            manifest_paths.push(path);
        }
    }
    manifest_paths.sort();
    for path in &manifest_paths {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();
        let text = fs::read_to_string(path).map_err(|e| format!("{rel}: {e}"))?;
        let doc = toml::parse(&text).map_err(|e| format!("{rel}: {e}"))?;
        let rev = req_str(&rel, &doc.root, "substrate_rev")?;
        if rev != expected_rev {
            return Err(format!(
                "{rel}: stale substrate_rev `{rev}`; franken-stack.lock pins frankengraphdb at `{expected_rev}`"
            ));
        }
        let incumbent_sha = req_str(&rel, &doc.root, "incumbent_sha")?;
        let incumbent_status = doc
            .root
            .get("incumbent_status")
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| format!("{rel}: `incumbent_status` must be a string"))
            })
            .transpose()?;
        match incumbent_status {
            Some("pending_bootstrap") => {
                let owner = req_str(&rel, &doc.root, "incumbent_owner")?;
                if !owner.starts_with("fa-") {
                    return Err(format!(
                        "{rel}: incumbent_owner `{owner}` must be a valid `fa-*` bead ID"
                    ));
                }
                if let Some(open) = open_beads
                    && !open.contains(owner)
                {
                    return Err(format!(
                        "{rel}: incumbent_status = \"pending_bootstrap\" names closed/unknown owner bead `{owner}`"
                    ));
                }
                if doc.tables.contains_key("baseline") {
                    return Err(format!(
                        "{rel}: manifest with incumbent_status = \"pending_bootstrap\" cannot publish a [baseline] table"
                    ));
                }
            }
            None | Some("pinned") => {
                if !has_git {
                    return Err(format!(
                        "{rel}: incumbent_sha `{incumbent_sha}` cannot be verified without a git repository or explicit incumbent_status = \"pending_bootstrap\""
                    ));
                }
                if git_rev_parse_commit(root, incumbent_sha)?.is_none() {
                    return Err(format!(
                        "{rel}: nonexistent incumbent_sha `{incumbent_sha}` does not resolve in git history (pin a real commit or declare incumbent_status = \"pending_bootstrap\" with incumbent_owner)"
                    ));
                }
            }
            Some(other) => {
                return Err(format!(
                    "{rel}: invalid incumbent_status `{other}` (expected \"pinned\" or \"pending_bootstrap\")"
                ));
            }
        }
    }
    Ok(manifest_paths.len())
}

/// Compute exact commit distance from each registered `evidence_artifacts.toml`
/// row's `git_commit` to `HEAD` (`fa-r8zg.14`). When `max_commits_behind` is
/// `Some(limit)`, fails if any artifact is missing from git history or exceeds
/// `limit` commits behind `HEAD`.
pub fn check_evidence_artifact_freshness(
    root: &Path,
    artifacts: &EvidenceArtifacts,
    max_commits_behind: Option<u64>,
) -> Result<Vec<ArtifactFreshnessRow>, String> {
    if !root.join(".git").exists() {
        if max_commits_behind.is_some() {
            return Err(format!(
                "evidence_artifacts.toml freshness check requires a git repository at {}",
                root.display()
            ));
        }
        return Ok(artifacts
            .artifacts
            .iter()
            .map(|a| ArtifactFreshnessRow {
                artifact_id: a.id.clone(),
                artifact_commit: a.git_commit.clone(),
                head_commit: String::new(),
                commits_behind: None,
                freshness_status: "no_git".to_string(),
            })
            .collect());
    }
    let head = git_rev_parse_commit(root, "HEAD")?
        .ok_or_else(|| format!("unable to resolve HEAD commit in {}", root.display()))?;
    let mut rows = Vec::with_capacity(artifacts.artifacts.len());
    let mut violations = Vec::new();
    for art in &artifacts.artifacts {
        match git_rev_parse_commit(root, &art.git_commit)? {
            None => {
                rows.push(ArtifactFreshnessRow {
                    artifact_id: art.id.clone(),
                    artifact_commit: art.git_commit.clone(),
                    head_commit: head.clone(),
                    commits_behind: None,
                    freshness_status: "missing_commit".to_string(),
                });
                if max_commits_behind.is_some() {
                    violations.push(format!(
                        "{}: git_commit `{}` does not resolve in git history (HEAD={head})",
                        art.id, art.git_commit
                    ));
                }
            }
            Some(resolved) => {
                if !git_is_ancestor(root, &resolved, &head)? {
                    rows.push(ArtifactFreshnessRow {
                        artifact_id: art.id.clone(),
                        artifact_commit: art.git_commit.clone(),
                        head_commit: head.clone(),
                        commits_behind: None,
                        freshness_status: "not_ancestor".to_string(),
                    });
                    if max_commits_behind.is_some() {
                        violations.push(format!(
                            "{}: git_commit `{}` is not an ancestor of HEAD ({head})",
                            art.id, art.git_commit
                        ));
                    }
                    continue;
                }
                let behind = git_commits_behind(root, &resolved, &head)?;
                let status = match max_commits_behind {
                    Some(limit) => {
                        if behind > limit {
                            violations.push(format!(
                                "{}: stale by {behind} commits (max allowed {limit}; artifact_commit={}, HEAD={head})",
                                art.id, art.git_commit
                            ));
                            "stale"
                        } else {
                            "fresh"
                        }
                    }
                    None => {
                        if behind == 0 {
                            "fresh"
                        } else {
                            "stale"
                        }
                    }
                };
                rows.push(ArtifactFreshnessRow {
                    artifact_id: art.id.clone(),
                    artifact_commit: art.git_commit.clone(),
                    head_commit: head.clone(),
                    commits_behind: Some(behind),
                    freshness_status: status.to_string(),
                });
            }
        }
    }
    if !violations.is_empty() {
        return Err(format!(
            "evidence_artifacts.toml release freshness failed:\n  {}",
            violations.join("\n  ")
        ));
    }
    Ok(rows)
}

/// Parse `[package] autotests = false` and `[[test]] path = "..."` (or default
/// `tests/<name>.rs`) from a Cargo.toml manifest without relying on the strict
/// registry TOML subset (Cargo manifests use dotted keys like `edition.workspace`).
fn parse_cargo_test_targets(manifest: &str) -> (bool, BTreeSet<String>) {
    let mut section = String::new();
    let mut autotests_false = false;
    let mut wired = BTreeSet::new();
    let mut pending_name: Option<String> = None;
    let mut pending_path: Option<String> = None;
    let flush =
        |wired: &mut BTreeSet<String>, name: &mut Option<String>, path: &mut Option<String>| {
            if let Some(p) = path.take() {
                wired.insert(p);
            } else if let Some(n) = name.take() {
                wired.insert(format!("tests/{n}.rs"));
            }
            *name = None;
        };
    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if section == "[[test]]" {
                flush(&mut wired, &mut pending_name, &mut pending_path);
            }
            section = line.to_string();
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        if section == "[package]" && key == "autotests" && val == "false" {
            autotests_false = true;
        } else if section == "[[test]]"
            && let Some(unquoted) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        {
            if key == "path" {
                pending_path = Some(unquoted.to_string());
            } else if key == "name" {
                pending_name = Some(unquoted.to_string());
            }
        }
    }
    if section == "[[test]]" {
        flush(&mut wired, &mut pending_name, &mut pending_path);
    }
    (autotests_false, wired)
}

/// Verify that no crate with `autotests = false` leaves top-level `tests/*.rs`
/// integration test files unwired (neither declared in `[[test]]` nor included
/// via `#[path = "..."]` / `mod <name>;` from a wired test target).
pub fn check_no_orphaned_integration_tests(root: &Path) -> Result<usize, String> {
    let mut checked_crates = 0usize;
    for group in ["crates", "tools"] {
        let dir = root.join(group);
        if !dir.is_dir() {
            continue;
        }
        let mut crate_dirs: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir() && p.join("Cargo.toml").is_file())
            .collect();
        crate_dirs.sort();
        for crate_dir in crate_dirs {
            let manifest_path = crate_dir.join("Cargo.toml");
            let manifest_text = fs::read_to_string(&manifest_path)
                .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
            let (autotests_false, wired) = parse_cargo_test_targets(&manifest_text);
            if !autotests_false {
                continue;
            }
            let tests_dir = crate_dir.join("tests");
            if !tests_dir.is_dir() {
                continue;
            }
            checked_crates += 1;
            // Collect files included from any wired test hub via #[path = "..."] or `mod name;`.
            let mut covered = wired.clone();
            for rel_test in &wired {
                let test_file = crate_dir.join(rel_test);
                let Ok(src) = fs::read_to_string(&test_file) else {
                    continue;
                };
                for line in src.lines() {
                    let trimmed = line.trim();
                    if let Some(after) = trimmed.strip_prefix("#[path")
                        && let Some(start) = after.find('"')
                        && let Some(end) = after[start + 1..].find('"')
                    {
                        let target = &after[start + 1..start + 1 + end];
                        covered.insert(format!("tests/{target}"));
                    }
                    let mod_rest = trimmed
                        .strip_prefix("pub mod ")
                        .or_else(|| trimmed.strip_prefix("mod "));
                    if let Some(rest) = mod_rest
                        && let Some(name) = rest.strip_suffix(';')
                    {
                        let name = name.trim();
                        if !name.is_empty()
                            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            covered.insert(format!("tests/{name}.rs"));
                        }
                    }
                }
            }
            let mut entries: Vec<PathBuf> = fs::read_dir(&tests_dir)
                .map_err(|e| format!("{}: {e}", tests_dir.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("rs"))
                .collect();
            entries.sort();
            for entry in entries {
                let Some(fname) = entry.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let rel = format!("tests/{fname}");
                if !covered.contains(&rel) {
                    let display = entry.strip_prefix(root).unwrap_or(&entry).display();
                    return Err(format!(
                        "{display}: orphaned integration test under `autotests = false` — add a `[[test]]` entry in Cargo.toml or include it from consolidated_suite.rs"
                    ));
                }
            }
        }
    }
    Ok(checked_crates)
}

/// Extract all `FA-<FAMILY>-<DIGITS>` markers from `text` matching one of the
/// registered `prefixes` (e.g. `"FA-INV-"`, `"FA-REF-"`).
pub fn extract_markers(text: &str, prefixes: &[String]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 7 <= bytes.len() {
        if &bytes[i..i + 3] == b"FA-"
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let rest = &text[i..];
            for prefix in prefixes {
                if let Some(after_prefix) = rest.strip_prefix(prefix.as_str()) {
                    let digit_len = after_prefix
                        .bytes()
                        .take_while(|b| b.is_ascii_digit())
                        .count();
                    if digit_len >= 2 {
                        let next_byte = after_prefix.as_bytes().get(digit_len).copied();
                        // Exclude ellipsis ranges like `FA-CON-01…14` or `FA-INV-01..16` only on the right side,
                        // while still capturing the leading `FA-CON-01` / `FA-INV-01` marker itself!
                        if !next_byte.is_some_and(|b| b.is_ascii_alphabetic() || b == b'_') {
                            let marker = &rest[..prefix.len() + digit_len];
                            found.insert(marker.to_string());
                        }
                    }
                }
            }
        }
        i += 1;
    }
    found
}

pub fn check_claims_lint(
    config: &ClaimsLintConfig,
    known_markers: &BTreeSet<String>,
    docs: &[(&str, &str)],
) -> Result<usize, String> {
    let prefixes: Vec<String> = config
        .marker_families
        .iter()
        .map(|f| f.prefix.clone())
        .collect();
    let mut checked = 0usize;
    for (doc_name, content) in docs {
        let markers = extract_markers(content, &prefixes);
        for marker in markers {
            if !known_markers.contains(&marker) {
                return Err(format!(
                    "claims_lint: `{doc_name}` cites `{marker}`, which has no row in its owning registry"
                ));
            }
            checked += 1;
        }
    }
    Ok(checked)
}

fn load_open_beads(root: &Path) -> Option<BTreeSet<String>> {
    let path = root.join(".beads/issues.jsonl");
    let text = fs::read_to_string(path).ok()?;
    let mut open_ids = BTreeSet::new();
    for line in text.lines() {
        if (line.contains("\"status\":\"open\"") || line.contains("\"status\":\"in_progress\""))
            && let Some(pos) = line.find("\"id\":\"")
        {
            let rest = &line[pos + 6..];
            if let Some(end) = rest.find('"') {
                open_ids.insert(rest[..end].to_string());
            }
        }
    }
    Some(open_ids)
}

pub fn check_g0_report(root: &Path) -> Result<G0Report, String> {
    let reg_dir = root.join("registries");
    let claims_text = fs::read_to_string(reg_dir.join("claims_lint.toml"))
        .map_err(|e| format!("claims_lint.toml: {e}"))?;
    let config = ClaimsLintConfig::parse(&claims_text).map_err(|e| e.to_string())?;
    let open_beads = load_open_beads(root);

    let mut present = 0usize;
    let mut owned = 0usize;
    let mut missing = 0usize;
    let mut rows = Vec::with_capacity(config.g0_registries.len());

    for entry in &config.g0_registries {
        let target = reg_dir.join(&entry.path);
        let exists = match entry.kind.as_str() {
            "file" => target.is_file(),
            "dir" => {
                target.is_dir()
                    && fs::read_dir(&target)
                        .ok()
                        .into_iter()
                        .flatten()
                        .flatten()
                        .any(|f| {
                            f.path()
                                .extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|ext| matches!(ext, "toml" | "json" | "jsonl"))
                        })
            }
            _ => false,
        };
        let status = if exists {
            present += 1;
            G0Status::Present
        } else if entry.owner_bead == "fa-szi" {
            missing += 1;
            G0Status::Missing("unowned G0 constitutional registry missing on disk".to_string())
        } else if let Some(ref open) = open_beads
            && !open.contains(&entry.owner_bead)
        {
            missing += 1;
            G0Status::Missing(format!(
                "owner bead `{}` is not open in .beads/issues.jsonl",
                entry.owner_bead
            ))
        } else {
            owned += 1;
            G0Status::OwnedBy(entry.owner_bead.clone())
        };
        rows.push(G0Row {
            path: entry.path.clone(),
            kind: entry.kind.clone(),
            owner_bead: entry.owner_bead.clone(),
            status,
        });
    }

    let report = G0Report {
        total: rows.len(),
        present,
        owned,
        missing,
        rows,
    };
    if report.missing > 0 {
        let first_missing = report
            .rows
            .iter()
            .find_map(|r| match &r.status {
                G0Status::Missing(why) => Some(format!("`{}` ({why})", r.path)),
                _ => None,
            })
            .unwrap_or_default();
        return Err(format!(
            "g0 completeness failed: {} missing registry ({first_missing})",
            report.missing
        ));
    }
    Ok(report)
}

pub fn check_workspace_registries(root: &Path) -> Result<CheckSummary, String> {
    let reg_dir = root.join("registries");
    for expected in EXPECTED_REGISTRIES {
        let path = reg_dir.join(expected);
        if !path.is_file() {
            return Err(format!(
                "missing required registry file: {}",
                path.display()
            ));
        }
    }

    // 1. Embedded fa-registry strongly-typed checks.
    let exits = ExitCodes::embedded().map_err(|e| e.to_string())?;
    let classes = EntryClasses::embedded().map_err(|e| e.to_string())?;
    let _intents = IntentDependencies::embedded().map_err(|e| e.to_string())?;
    let _control_kinds = ControlKinds::embedded(&classes).map_err(|e| e.to_string())?;
    let _rounding = rounding_laws_embedded().map_err(|e| e.to_string())?;
    let _symbols = Symbols::embedded().map_err(|e| e.to_string())?;
    let _stores = DocumentStores::embedded().map_err(|e| e.to_string())?;
    let _evidence = EvidencePolicy::embedded().map_err(|e| e.to_string())?;
    let _intake = IntakeSources::embedded().map_err(|e| e.to_string())?;
    let _procedures = Procedures::embedded().map_err(|e| e.to_string())?;
    let _reasons = ReasonCodes::embedded().map_err(|e| e.to_string())?;
    let _roles = AccountRoles::embedded().map_err(|e| e.to_string())?;
    let _redaction = RedactionContracts::embedded().map_err(|e| e.to_string())?;
    let _capability_caveats = CapabilityCaveats::embedded().map_err(|e| e.to_string())?;

    // 2. Disk-backed checks (supports validating mutated registries in --root).
    let read = |name: &str| -> Result<String, String> {
        let p = reg_dir.join(name);
        fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
    };
    let cap_caveats =
        CapabilityCaveats::parse(&read("capability_caveats.toml")?).map_err(|e| e.to_string())?;
    let cap_ops: Vec<&str> = cap_caveats.ops.iter().map(|o| o.name.as_str()).collect();
    if cap_ops != REGISTERED_OPS {
        return Err(format!(
            "capability_caveats.toml: [[op]] list {cap_ops:?} disagrees with REGISTERED_OPS {REGISTERED_OPS:?}"
        ));
    }
    let classes = EntryClasses::parse(&read("entry_classes.toml")?).map_err(|e| e.to_string())?;
    let _intents =
        IntentDependencies::parse(&classes, &read("intents.toml")?).map_err(|e| e.to_string())?;
    let matrix =
        Admissibility::parse(&classes, &read("admissibility.toml")?).map_err(|e| e.to_string())?;
    let _sod = SodPolicy::parse(&read("sod_policy.toml")?, &classes, &matrix)
        .map_err(|e| e.to_string())?;
    let _units = parse_units(&read("units.toml")?).map_err(|e| e.to_string())?;
    let foundations =
        Ledger::parse(&read("foundation_dependencies.toml")?).map_err(|e| e.to_string())?;
    if root.join("crates").is_dir() {
        fa_registry::foundations::check_api_consumption(&foundations, root)
            .map_err(|e| e.to_string())?;
        fa_registry::foundations::check_conformance_tests(&foundations, root)
            .map_err(|e| e.to_string())?;
    }
    let invariants = Invariants::parse(&read("invariants.toml")?).map_err(|e| e.to_string())?;
    if root.join("crates").is_dir() {
        check_live_invariant_checkers(root, &invariants)?;
    }
    let _topology =
        Topology::parse(&read("workspace_topology.toml")?).map_err(|e| e.to_string())?;

    let constitution =
        Constitution::parse(&read("constitution.toml")?).map_err(|e| e.to_string())?;
    let evidence_reg =
        EvidenceRegistry::parse(&read("evidence.toml")?).map_err(|e| e.to_string())?;
    let _checker_index =
        CheckerIndex::parse(&read("checker_index.toml")?).map_err(|e| e.to_string())?;
    let proof_lanes =
        ProofLanes::parse(&read("proof_lanes.toml")?, &invariants).map_err(|e| e.to_string())?;
    check_proof_lane_artifacts(root, &proof_lanes)?;
    let period_states =
        PeriodStatesRegistry::parse(&read("period_states.toml")?).map_err(|e| e.to_string())?;
    for tr in &period_states.transitions {
        if !REGISTERED_OPS.contains(&tr.capability.as_str()) {
            return Err(format!(
                "period_states.toml: transition `{}` cites unknown capability `{}`",
                tr.action, tr.capability
            ));
        }
    }
    let _rel_bases =
        RelationshipBases::parse(&read("relationship_bases.toml")?).map_err(|e| e.to_string())?;
    let op_costs =
        OperationCosts::parse(&read("operation_costs.toml")?).map_err(|e| e.to_string())?;
    let slo_reg = SloRegistry::parse(&read("slo.toml")?, &op_costs).map_err(|e| e.to_string())?;
    let _lot_laws = LotLaws::parse(&read("lot_laws.toml")?).map_err(|e| e.to_string())?;
    let _conversion_laws =
        ConversionLaws::parse(&read("conversion_laws.toml")?).map_err(|e| e.to_string())?;
    let _supersession_kinds = SupersessionKinds::parse(&read("supersession_kinds.toml")?, &classes)
        .map_err(|e| e.to_string())?;
    let procedures = Procedures::from_text(&read("procedures.toml")?).map_err(|e| e.to_string())?;
    let calibration =
        LanternCalibration::from_text(&read("lantern_calibration.toml")?, &procedures)
            .map_err(|e| e.to_string())?;
    let _tracing_laws =
        TracingLaws::parse(&read("tracing_laws.toml")?, &procedures).map_err(|e| e.to_string())?;
    let _fx_laws = FxLaws::parse(&read("fx_laws.toml")?, &classes).map_err(|e| e.to_string())?;
    let formats = Formats::parse(&read("formats.toml")?).map_err(|e| e.to_string())?;
    let evidence_artifacts = EvidenceArtifacts::from_text(&read("evidence_artifacts.toml")?)
        .map_err(|e| e.to_string())?;
    let evidence_logs = if root.join("evidence").is_dir() {
        evidence_artifacts
            .verify_store(root)
            .map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };
    verify_claim_artifact_cross_refs(
        &evidence_artifacts,
        &slo_reg,
        &invariants,
        &proof_lanes,
        &formats,
        &evidence_reg,
        &procedures,
        &calibration,
    )
    .map_err(|e| e.to_string())?;
    let unwired =
        UnwiredModules::from_text(&read("unwired_modules.toml")?).map_err(|e| e.to_string())?;
    let open_beads = load_open_beads(root);
    if let Some(ref open_beads) = open_beads {
        check_open_bead_owners(open_beads, &unwired, &proof_lanes)?;
    }
    let claims_config =
        ClaimsLintConfig::parse(&read("claims_lint.toml")?).map_err(|e| e.to_string())?;

    check_account_types(&read("account_types.toml")?)?;
    check_allocation_laws(&read("allocation_laws.toml")?)?;
    check_proportional_post_laws(&read("proportional_post_laws.toml")?)?;
    check_limits(&read("limits.toml")?)?;
    let refusals_text = read("refusal_catalog.toml")?;
    let refusals_checked = check_refusal_immutability(&refusals_text, &exits)?;
    let refusals = RefusalCatalog::from_text(&refusals_text, &exits).map_err(|e| e.to_string())?;
    let threat_model = ThreatModel::parse(&read("threat_model.toml")?, &invariants, &refusals)
        .map_err(|e| e.to_string())?;
    let unresolved =
        threat_model.unresolved_test_refs(|rel| fs::read_to_string(root.join(rel)).ok());
    if let Some((owner_id, test_ref)) = unresolved.first() {
        return Err(format!(
            "threat_model.toml: {owner_id} references nonexistent test `{test_ref}`"
        ));
    }
    let scoreboard = Scoreboard::parse(&read("scoreboard.toml")?, &exits, &refusals)
        .map_err(|e| e.to_string())?;
    if let Some(ref open_beads) = open_beads {
        check_scoreboard_open_beads(open_beads, &scoreboard)?;
    }
    let mutants = MutantLedger::parse(&read("mutants.toml")?, &invariants, &refusals)
        .map_err(|e| e.to_string())?;
    if root.join("crates").is_dir() {
        mutants.verify_against_workspace(|rel| fs::read_to_string(root.join(rel)).ok())?;
    }
    let verbs_text = read("verbs.toml")?;
    let (verbs_checked, mcp_tools_checked, mcp_default_tools) = check_verbs(&verbs_text, &exits)?;
    let (mcp_excluded_permanent_host_only, mcp_excluded_pending_confirm_plan) =
        check_mcp_exclusions(&verbs_text, open_beads.as_ref())?;
    check_shipped_capabilities_verb_parity(&verbs_text, &invariants)?;
    let bench_manifests_checked = check_bench_manifest_pins_with_beads(root, open_beads.as_ref())?;
    let artifact_freshness = check_evidence_artifact_freshness(root, &evidence_artifacts, None)?;
    if root.join("crates").is_dir() {
        check_no_orphaned_integration_tests(root)?;
    }

    // 3. Cross-document claims_lint check.
    let mut known_markers = BTreeSet::new();
    for c in &constitution.constraints {
        known_markers.insert(c.id.clone());
    }
    for inv in &invariants.invariants {
        known_markers.insert(inv.id.clone());
    }
    for g in &evidence_reg.gates {
        known_markers.insert(g.id.clone());
    }
    for r in &refusals.rows {
        known_markers.insert(r.code.clone());
    }
    for res in &refusals.reserved {
        known_markers.insert(res.code.clone());
    }
    for th in &threat_model.threats {
        known_markers.insert(th.id.clone());
    }
    for b in &threat_model.trust_boundaries {
        known_markers.insert(b.id.clone());
    }
    for tv in &threat_model.tamper_vectors {
        known_markers.insert(tv.id.clone());
    }
    for lane in &proof_lanes.lanes {
        known_markers.insert(lane.id.clone());
    }
    for s in &slo_reg.rows {
        known_markers.insert(s.id.clone());
    }
    for art in &evidence_artifacts.artifacts {
        known_markers.insert(art.id.clone());
    }

    let mut loaded_docs = Vec::new();
    for rel_doc in &claims_config.scanned_docs {
        let doc_path = root.join(rel_doc);
        if doc_path.is_file() {
            let text = fs::read_to_string(&doc_path)
                .map_err(|e| format!("{}: {e}", doc_path.display()))?;
            loaded_docs.push((rel_doc.clone(), text));
        }
    }
    let doc_refs: Vec<(&str, &str)> = loaded_docs
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_str()))
        .collect();
    let markers_checked = check_claims_lint(&claims_config, &known_markers, &doc_refs)?;
    verify_prose_claims_lint(root, &evidence_artifacts, &invariants).map_err(|e| e.to_string())?;

    // 4. Parse nested TOML schemas under object_schemas/, bundle_schema/,
    //    statements/ and regulatory_edits/.
    let mut extra_files = 0usize;
    for sub in [
        "object_schemas",
        "bundle_schema",
        "statements",
        "regulatory_edits",
    ] {
        let sub_dir = reg_dir.join(sub);
        if sub_dir.is_dir() {
            let entries =
                fs::read_dir(&sub_dir).map_err(|e| format!("{}: {e}", sub_dir.display()))?;
            for entry in entries {
                let entry = entry.map_err(|e| e.to_string())?;
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                    let content = fs::read_to_string(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    check_nested_schema(&path.display().to_string(), &content)?;
                    extra_files += 1;
                }
            }
        }
    }

    // Verify bundle and certificate schemas are explicitly marked externally_verifiable = true.
    for req_ext in ["bundle_schema/fab.toml", "object_schemas/certificate.toml"] {
        let p = reg_dir.join(req_ext);
        let text = fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let doc = toml::parse(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        if doc
            .root
            .get("externally_verifiable")
            .and_then(Value::as_bool)
            != Some(true)
        {
            return Err(format!(
                "{req_ext}: must declare `externally_verifiable = true`"
            ));
        }
    }

    let _g0 = check_g0_report(root)?;
    let _derived_checked =
        check_operation_costs_derived_objects(root, &read("operation_costs.toml")?)?;
    let _producers_checked = check_artifact_producers(root, &evidence_artifacts)?;
    let fuzz_lib_path = root.join("crates/fa-fuzz/src/lib.rs");
    if fuzz_lib_path.is_file() {
        let fuzz_text = fs::read_to_string(&fuzz_lib_path)
            .map_err(|e| format!("{}: {e}", fuzz_lib_path.display()))?;
        let _fuzz_checked = check_fuzz_targets_cite_existing_beads(root, &fuzz_text)?;
    }
    let readme_path = root.join("README.md");
    let agents_path = root.join("AGENTS.md");
    let check_sh_path = root.join("scripts/check.sh");
    if readme_path.is_file() && agents_path.is_file() && check_sh_path.is_file() {
        let readme_text = fs::read_to_string(&readme_path)
            .map_err(|e| format!("{}: {e}", readme_path.display()))?;
        let agents_text = fs::read_to_string(&agents_path)
            .map_err(|e| format!("{}: {e}", agents_path.display()))?;
        let check_sh_text = fs::read_to_string(&check_sh_path)
            .map_err(|e| format!("{}: {e}", check_sh_path.display()))?;
        let prefixes: Vec<String> = claims_config
            .marker_families
            .iter()
            .map(|f| f.prefix.clone())
            .collect();
        let _sync_checked = check_readme_agents_sync(
            &readme_text,
            &agents_text,
            &check_sh_text,
            &read("verbs.toml")?,
            &known_markers,
            &prefixes,
        )?;
    }

    let invariants_live = invariants.clauses.iter().filter(|c| c.is_live()).count();
    Ok(CheckSummary {
        files_checked: EXPECTED_REGISTRIES.len() + extra_files,
        invariants_live,
        invariants_total: invariants.clauses.len(),
        refusals_checked,
        verbs_checked,
        mcp_tools_checked,
        mcp_default_tools,
        mcp_excluded_permanent_host_only,
        mcp_excluded_pending_confirm_plan,
        bench_manifests_checked,
        markers_checked,
        evidence_logs,
        artifact_freshness,
    })
}

/// Extract PascalCase and SCREAMING_SNAKE_CASE object/relation tokens from a
/// `derived_objects` description string.
fn extract_derived_object_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if raw.len() < 3 || matches!(raw, "CAS" | "MIN" | "MAX") {
            continue;
        }
        let is_screaming = raw
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            && raw.bytes().any(|b| b.is_ascii_uppercase())
            && raw.contains('_');
        let upper_count = raw.bytes().filter(|b| b.is_ascii_uppercase()).count();
        let has_lower = raw.bytes().any(|b| b.is_ascii_lowercase());
        let is_pascal_compound =
            raw.as_bytes()[0].is_ascii_uppercase() && upper_count >= 2 && has_lower;
        let is_core_vertex = matches!(
            raw,
            "Book"
                | "Entry"
                | "Leg"
                | "Period"
                | "Account"
                | "Document"
                | "Approval"
                | "Attestation"
                | "Certificate"
                | "Resolution"
                | "Register"
                | "Bundle"
                | "Migration"
                | "Finalize"
                | "Rehearse"
                | "Post"
                | "Expires"
        );
        if is_screaming || is_pascal_compound || is_core_vertex {
            out.push(raw.to_string());
        }
    }
    out
}

fn collect_write_path_identifiers(root: &Path) -> BTreeSet<String> {
    let mut known = BTreeSet::new();
    let sym_path = root.join("registries/symbols.toml");
    if let Ok(sym_text) = fs::read_to_string(&sym_path) {
        for line in sym_text.lines() {
            if let Some(rest) = line.trim().strip_prefix("name = \"")
                && let Some(name) = rest.strip_suffix('"')
            {
                known.insert(name.to_string());
            }
        }
    }
    let obj_dir = root.join("registries/object_schemas");
    if let Ok(entries) = fs::read_dir(&obj_dir) {
        for entry in entries.flatten() {
            if let Ok(text) = fs::read_to_string(entry.path()) {
                for tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                    if tok.len() >= 3 && tok.as_bytes()[0].is_ascii_uppercase() {
                        known.insert(tok.to_string());
                    }
                }
            }
        }
    }
    fn walk_rs(dir: &Path, out: &mut BTreeSet<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk_rs(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs")
                && let Ok(text) = fs::read_to_string(&path)
            {
                for tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                    if tok.len() >= 3 && tok.as_bytes()[0].is_ascii_uppercase() {
                        out.insert(tok.to_string());
                    }
                }
            }
        }
    }
    for crate_dir in [
        "crates/fa-model/src",
        "crates/fa-journal/src",
        "crates/fa-docket/src",
        "crates/fa-notary/src",
        "crates/fa-registers/src",
        "crates/fa-escrow/src",
        "crates/fa-palimpsest/src",
    ] {
        walk_rs(&root.join(crate_dir), &mut known);
    }
    known
}

/// The workspace package (under `crates/` or `tools/`) whose `[package]`
/// table is named `name`. Only that table counts: fa-cli's `[[bin]]` is
/// also named `fa`.
fn workspace_package_dir(root: &Path, name: &str) -> Option<PathBuf> {
    let wanted = format!("name = \"{name}\"");
    for parent in ["crates", "tools"] {
        let Ok(entries) = fs::read_dir(root.join(parent)) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(text) = fs::read_to_string(entry.path().join("Cargo.toml")) else {
                continue;
            };
            let package_name = text
                .lines()
                .map(str::trim)
                .skip_while(|l| *l != "[package]")
                .skip(1)
                .take_while(|l| !l.starts_with('['))
                .find(|l| l.starts_with("name ="));
            if package_name == Some(wanted.as_str()) {
                return Some(entry.path());
            }
        }
    }
    None
}

/// Whether any `.rs` file under `dir` contains one of `needles`.
fn defines_text(dir: &Path, needles: &[String]) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            defines_text(&path, needles)
        } else {
            path.extension().and_then(|s| s.to_str()) == Some("rs")
                && fs::read_to_string(&path)
                    .is_ok_and(|text| needles.iter().any(|n| text.contains(n.as_str())))
        }
    })
}

/// Every evidence artifact's `produced_by` names a computation that exists
/// (fa-vtzt): `cargo test -p <package> [--lib | --test <target>] <filter>`
/// where the package is a workspace member, a named test target exists, and
/// the filter's last path segment is a function the package defines. A
/// witness whose producer does not exist was not produced by it.
pub fn check_artifact_producers(
    root: &Path,
    artifacts: &EvidenceArtifacts,
) -> Result<usize, String> {
    for row in &artifacts.artifacts {
        let fail = |why: String| Err(format!("evidence_artifacts.toml {}: {why}", row.id));
        let words: Vec<&str> = row.produced_by.split_whitespace().collect();
        let Some(rest) = words.strip_prefix(&["cargo", "test"]) else {
            return fail(format!(
                "produced_by `{}` is not a `cargo test` command",
                row.produced_by
            ));
        };
        let mut package = None;
        let mut target = None;
        let mut filter = None;
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                "-p" | "--package" => {
                    package = rest.get(i + 1).copied();
                    i += 2;
                }
                "--test" => {
                    target = rest.get(i + 1).copied();
                    i += 2;
                }
                "--" => break,
                word if word.starts_with('-') => i += 1,
                word => {
                    filter = Some(word);
                    i += 1;
                }
            }
        }
        let (Some(package), Some(filter)) = (package, filter) else {
            return fail(format!(
                "produced_by `{}` names no `-p <package>` and test",
                row.produced_by
            ));
        };
        let Some(dir) = workspace_package_dir(root, package) else {
            return fail(format!("package `{package}` is not a workspace member"));
        };
        if let Some(target) = target {
            let tests = dir.join("tests");
            if !tests.join(format!("{target}.rs")).is_file()
                && !tests.join(target).join("main.rs").is_file()
            {
                return fail(format!("package `{package}` has no test target `{target}`"));
            }
        }
        // A filter whose modules do not exist matches no test, and cargo
        // reports zero tests run as success: every module segment must be
        // declared, as well as the test function itself.
        let mut segments: Vec<&str> = filter.split("::").collect();
        let name = segments.pop().unwrap_or(filter);
        for module in segments {
            if !defines_text(
                &dir,
                &[format!("mod {module};"), format!("mod {module} {{")],
            ) {
                return fail(format!("package `{package}` declares no module `{module}`"));
            }
        }
        if !defines_text(&dir, &[format!("fn {name}(")]) {
            return fail(format!("package `{package}` defines no test `{name}`"));
        }
    }
    Ok(artifacts.artifacts.len())
}

/// Every `live` clause in `registries/invariants.toml` must name `checkers`
/// and `negatives` that resolve to real `#[test]` functions in workspace
/// crates (`fa-0hs4.4`).
pub fn check_live_invariant_checkers(
    root: &Path,
    invariants: &Invariants,
) -> Result<usize, String> {
    let mut checked = 0usize;
    for clause in &invariants.clauses {
        let InvariantStatus::Live {
            checkers,
            negatives,
            ..
        } = &clause.status
        else {
            continue;
        };
        let clause_id = clause.full_id();
        for (kind, checker) in checkers
            .iter()
            .map(|c| ("checker", c))
            .chain(negatives.iter().map(|c| ("negative", c)))
        {
            if workspace_package_dir(root, &checker.krate).is_none() {
                return Err(format!(
                    "invariants.toml {clause_id}: {kind} `{checker}` names unknown workspace crate `{}`",
                    checker.krate
                ));
            }
            if !checker.resolves_with(|rel| fs::read_to_string(root.join(rel)).ok()) {
                return Err(format!(
                    "invariants.toml {clause_id}: {kind} `{checker}` does not resolve to a #[test] fn in workspace test inventory"
                ));
            }
            checked += 1;
        }
    }
    Ok(checked)
}

/// Verify that every object/relation kind named in `derived_objects` of
/// `registries/operation_costs.toml` exists in `symbols.toml`, `object_schemas`,
/// or the write-path crates (`fa-vz7e`).
pub fn check_operation_costs_derived_objects(
    root: &Path,
    op_costs_text: &str,
) -> Result<usize, String> {
    let known = collect_write_path_identifiers(root);
    let mut current_id = String::new();
    let mut checked = 0usize;
    for (idx, line) in op_costs_text.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("id = \"")
            && let Some(id) = rest.strip_suffix('"')
        {
            current_id = id.to_string();
        } else if let Some(rest) = trimmed.strip_prefix("derived_objects = \"")
            && let Some(derived) = rest.strip_suffix('"')
        {
            for tok in extract_derived_object_tokens(derived) {
                let singular = tok.strip_suffix('s').unwrap_or(&tok);
                if !known.contains(&tok) && !known.contains(singular) {
                    return Err(format!(
                        "registries/operation_costs.toml:{lineno}: operation_class `{current_id}` derived_objects names unknown object kind `{tok}` (not in symbols.toml, object_schemas, or write-path crates)"
                    ));
                }
                checked += 1;
            }
        }
    }
    Ok(checked)
}

fn is_valid_bead_suffix(suffix: &str) -> bool {
    let mut parts = suffix.split('.');
    let Some(root) = parts.next() else {
        return false;
    };
    if !(3..=6).contains(&root.len())
        || !root
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    parts.all(|child| (1..=4).contains(&child.len()) && child.bytes().all(|b| b.is_ascii_digit()))
}

fn scan_text_for_bead_ids(text: &str, ids: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if &bytes[i..i + 3] == b"fa-"
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-'))
        {
            let run_len = text[i + 3..]
                .bytes()
                .take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.')
                .count();
            let raw = &text[i + 3..i + 3 + run_len];
            let suffix = raw.trim_end_matches('.');
            let had_trailing_dot = suffix.len() < raw.len();
            if is_valid_bead_suffix(suffix) {
                let next = bytes.get(i + 3 + run_len).copied();
                let boundary_ok = had_trailing_dot
                    || !next.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if boundary_ok {
                    ids.insert(format!("fa-{suffix}"));
                }
            }
        }
        i += 1;
    }
}

fn collect_known_bead_ids(root: &Path) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let jsonl = root.join(".beads/issues.jsonl");
    if let Ok(text) = fs::read_to_string(&jsonl) {
        for line in text.lines() {
            if let Some(pos) = line.find("\"id\":\"") {
                let rest = &line[pos + 6..];
                if let Some(end) = rest.find('"') {
                    ids.insert(rest[..end].to_string());
                }
            }
        }
    }
    let reg_dir = root.join("registries");
    if let Ok(entries) = fs::read_dir(&reg_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("toml")
                && let Ok(text) = fs::read_to_string(&path)
            {
                scan_text_for_bead_ids(&text, &mut ids);
            }
        }
    }
    for doc_rel in [
        "COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md",
        "docs/NEGATIVE_EVIDENCE.md",
    ] {
        if let Ok(text) = fs::read_to_string(root.join(doc_rel)) {
            scan_text_for_bead_ids(&text, &mut ids);
        }
    }
    ids
}

/// Verify that every dormant fuzz target in `crates/fa-fuzz/src/lib.rs` cites an
/// existing bead ID (`fa-vz7e`).
pub fn check_fuzz_targets_cite_existing_beads(
    root: &Path,
    fuzz_lib_text: &str,
) -> Result<usize, String> {
    let known_beads = collect_known_bead_ids(root);
    let mut current_target = String::new();
    let mut checked = 0usize;
    for (idx, line) in fuzz_lib_text.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("name: \"")
            && let Some(name) = rest.strip_suffix("\",")
        {
            current_target = name.to_string();
        } else if let Some(rest) = trimmed.strip_prefix("activating_bead: \"")
            && let Some(bead) = rest.strip_suffix("\",")
        {
            if !known_beads.contains(bead) {
                return Err(format!(
                    "crates/fa-fuzz/src/lib.rs:{lineno}: dormant fuzz target `{current_target}` cites unknown bead `{bead}`"
                ));
            }
            checked += 1;
        }
    }
    Ok(checked)
}

fn parse_iso_date_days(ymd: &str) -> Result<i64, String> {
    let parts: Vec<&str> = ymd.split('-').collect();
    if parts.len() != 3
        || parts[0].len() != 4
        || parts[1].len() != 2
        || parts[2].len() != 2
        || !parts
            .iter()
            .all(|part| part.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("invalid ISO date `{ymd}`"));
    }
    let y: i64 = parts[0]
        .parse()
        .map_err(|_| format!("invalid year in `{ymd}`"))?;
    let m: i64 = parts[1]
        .parse()
        .map_err(|_| format!("invalid month in `{ymd}`"))?;
    let d: i64 = parts[2]
        .parse()
        .map_err(|_| format!("invalid day in `{ymd}`"))?;
    let max_day = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => 0,
    };
    if y < 1 || d < 1 || d > max_day {
        return Err(format!("out-of-range month/day in `{ymd}`"));
    }
    // Howard Hinnant civil-from-days formula (exact day difference for ISO dates).
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let m_adj = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * m_adj + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146097 + doe - 719468)
}

/// G0 `README.md` / `AGENTS.md` / `scripts/check.sh` / `verbs.toml` synchronization
/// check (`fa-vz7e`).
pub fn check_readme_agents_sync(
    readme_text: &str,
    agents_text: &str,
    check_sh_text: &str,
    verbs_text: &str,
    known_markers: &BTreeSet<String>,
    prefixes: &[String],
) -> Result<usize, String> {
    // (a) Every FA-* marker in README.md and AGENTS.md resolves, with file:line reporting.
    for (doc_name, doc_text) in [("README.md", readme_text), ("AGENTS.md", agents_text)] {
        for (idx, line) in doc_text.lines().enumerate() {
            let lineno = idx + 1;
            for marker in extract_markers(line, prefixes) {
                if !known_markers.contains(&marker) {
                    return Err(format!(
                        "{doc_name}:{lineno}: unresolved marker `{marker}` (not registered in registries/*.toml)"
                    ));
                }
            }
        }
    }

    // (b) Every `fa ` command above `## TL;DR` in README.md exists in verbs.toml.
    let verbs_doc = toml::parse(verbs_text).map_err(|e| format!("verbs.toml: {e}"))?;
    let mut verb_subs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(verbs) = verbs_doc.arrays.get("verb") {
        for v in verbs {
            let name = req_str("verbs.toml", v, "name")?.to_string();
            let subs: BTreeSet<String> = req_str_array("verbs.toml", v, "subcommands")?
                .into_iter()
                .collect();
            verb_subs.insert(name, subs);
        }
    }
    let mut aliases: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    if let Some(alias_rows) = verbs_doc.arrays.get("alias") {
        for a in alias_rows {
            let name = req_str("verbs.toml", a, "name")?;
            let from: Vec<String> = name.split_whitespace().map(str::to_string).collect();
            let expands = req_str_array("verbs.toml", a, "expands")?;
            aliases.push((from, expands));
        }
    }
    aliases.sort_by_key(|b| std::cmp::Reverse(b.0.len()));
    // The global flags (`[global]`), which the CLI parser accepts before the
    // verb as anywhere else (`fa --token t --book ./b period close …`).
    let (mut global_value_flags, mut global_switches): (BTreeSet<String>, BTreeSet<String>) =
        match verbs_doc.tables.get("global") {
            Some(global) => (
                req_str_array("verbs.toml", global, "flags")?
                    .into_iter()
                    .collect(),
                req_str_array("verbs.toml", global, "switches")?
                    .into_iter()
                    .collect(),
            ),
            None => (BTreeSet::new(), BTreeSet::new()),
        };
    if let Some(global) = verbs_doc.tables.get("global")
        && global.contains_key("flag_aliases")
    {
        for pair in req_str_array("verbs.toml", global, "flag_aliases")? {
            if let Some((alias, target)) = pair.split_once('=') {
                if global_value_flags.contains(target) {
                    global_value_flags.insert(alias.to_string());
                } else if global_switches.contains(target) {
                    global_switches.insert(alias.to_string());
                }
            }
        }
    }

    let (above_tldr, _) = readme_text
        .split_once("\n## TL;DR\n")
        .ok_or_else(|| "README.md:1: missing `## TL;DR` section delimiter".to_string())?;
    let mut in_fence: Option<bool> = None;
    let mut pending = String::new();
    let mut pending_line = 0usize;
    let mut commands_checked = 0usize;
    for (idx, raw) in above_tldr.lines().enumerate() {
        let lineno = idx + 1;
        if let Some(lang) = raw.strip_prefix("```") {
            in_fence = match in_fence {
                None => Some(matches!(
                    lang.trim(),
                    "" | "bash" | "sh" | "shell" | "console"
                )),
                Some(_) => None,
            };
            pending.clear();
            continue;
        }
        if in_fence != Some(true) {
            continue;
        }
        let part = raw.trim();
        if part.is_empty() || part.starts_with('#') {
            continue;
        }
        let joined = if pending.is_empty() {
            pending_line = lineno;
            part.to_string()
        } else {
            format!("{pending} {part}")
        };
        if let Some(head) = joined.strip_suffix('\\') {
            pending = head.trim_end().to_string();
            continue;
        }
        pending.clear();
        if !joined.starts_with("fa ") {
            continue;
        }
        commands_checked += 1;
        let mut words: Vec<String> = joined
            .split_whitespace()
            .skip(1)
            .map(str::to_string)
            .collect();
        // Leading global flags are skipped: a value flag with its value (or
        // `--flag=value`), a switch alone. An unregistered leading flag stays,
        // and is refused below as the verb it would be read as.
        while let Some(first) = words.first().cloned() {
            let (name, inline) = match first.split_once('=') {
                Some((name, _)) => (name.to_string(), true),
                None => (first, false),
            };
            let take = if global_value_flags.contains(&name) {
                if inline { 1 } else { 2 }
            } else if global_switches.contains(&name) && !inline {
                1
            } else {
                break;
            };
            words.drain(..take.min(words.len()));
        }
        if words.is_empty() {
            return Err(format!(
                "README.md:{pending_line}: command `{joined}` names no verb after its global flags (registries/verbs.toml:1)"
            ));
        }
        for (from, to) in &aliases {
            if words.len() >= from.len() && words[..from.len()] == from[..] {
                let mut expanded = to.clone();
                expanded.extend_from_slice(&words[from.len()..]);
                words = expanded;
                break;
            }
        }
        let Some(vname) = words.first() else {
            continue;
        };
        let Some(subs) = verb_subs.get(vname) else {
            return Err(format!(
                "README.md:{pending_line}: command `{joined}` uses unregistered verb `{vname}` (not in registries/verbs.toml:1)"
            ));
        };
        if !subs.is_empty() && !words.get(1).is_some_and(|sc| subs.contains(sc)) {
            return Err(format!(
                "README.md:{pending_line}: command `{joined}` missing valid subcommand for `{vname}` (registries/verbs.toml:1)"
            ));
        }
    }

    // (c) README status line carries a date within 7 days of the Verified-at verdict line.
    let mut status_date: Option<(usize, String)> = None;
    let mut verified_date: Option<(usize, String)> = None;
    for (idx, line) in readme_text.lines().enumerate() {
        let lineno = idx + 1;
        if status_date.is_none()
            && let Some(pos) = line.find("**Status (")
        {
            let rest = &line[pos + 10..];
            if let Some(end) = rest.find("):") {
                status_date = Some((lineno, rest[..end].to_string()));
            }
        }
        if verified_date.is_none()
            && let Some(pos) = line.find("Verified at ")
            && let Some(lparen) = line[pos..].find('(')
            && let Some(rparen) = line[pos + lparen + 1..].find(')')
        {
            let ymd = &line[pos + lparen + 1..pos + lparen + 1 + rparen];
            verified_date = Some((lineno, ymd.to_string()));
        }
    }
    let (status_line, status_ymd) = status_date
        .ok_or_else(|| "README.md:1: missing `> **Status (YYYY-MM-DD):` status line".to_string())?;
    let status_days =
        parse_iso_date_days(&status_ymd).map_err(|e| format!("README.md:{status_line}: {e}"))?;
    if let Some((ver_line, ver_ymd)) = verified_date {
        let ver_days =
            parse_iso_date_days(&ver_ymd).map_err(|e| format!("README.md:{ver_line}: {e}"))?;
        let diff = (ver_days - status_days).abs();
        if diff > 7 {
            return Err(format!(
                "README.md:{status_line}: status date `{status_ymd}` is {diff} days from verdict date `{ver_ymd}` at README.md:{ver_line} (max 7 days)"
            ));
        }
    }

    // (d) AGENTS.md list of check.sh steps equals check.sh's CANONICAL_STEPS header.
    let mut agents_steps: Option<(usize, Vec<String>)> = None;
    for (idx, line) in agents_text.lines().enumerate() {
        if let Some(start) = line.find("<!-- check-sh-steps:")
            && let Some(end) = line[start..].find("-->")
        {
            let inner = &line[start + "<!-- check-sh-steps:".len()..start + end];
            let list: Vec<String> = inner
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            agents_steps = Some((idx + 1, list));
            break;
        }
    }
    let mut check_steps: Option<(usize, Vec<String>)> = None;
    for (idx, line) in check_sh_text.lines().enumerate() {
        if let Some(rest) = line.trim().strip_prefix("# CANONICAL_STEPS:") {
            let list: Vec<String> = rest
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            check_steps = Some((idx + 1, list));
            break;
        }
    }
    let (agents_line, a_list) = agents_steps.ok_or_else(|| {
        "AGENTS.md:1: missing `<!-- check-sh-steps: ... -->` step list".to_string()
    })?;
    let (check_line, c_list) = check_steps
        .ok_or_else(|| "scripts/check.sh:1: missing `# CANONICAL_STEPS: ...` header".to_string())?;
    if a_list != c_list {
        return Err(format!(
            "AGENTS.md:{agents_line}: check.sh step list {a_list:?} disagrees with scripts/check.sh:{check_line} CANONICAL_STEPS {c_list:?}"
        ));
    }

    Ok(commands_checked)
}

/// Every proof and model lane names a formal file that exists (fa-0hs4.4).
/// A dormant lane still names real files: its artifact paths once pointed at
/// a `formal/lean/FaProofs/` tree and TLA+ files that were never written.
fn check_proof_lane_artifacts(root: &Path, lanes: &ProofLanes) -> Result<(), String> {
    let missing: Vec<String> = lanes
        .lanes
        .iter()
        .filter(|lane| !root.join(&lane.artifact_path).is_file())
        .map(|lane| format!("{} -> {}", lane.id, lane.artifact_path))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "proof_lanes.toml: artifact_path names no file: {}",
            missing.join(", ")
        ))
    }
}

/// Every unwired-module owner and every dormant proof/model lane owner must
/// name an `open` or `in_progress` bead in `.beads/issues.jsonl` (fa-0hs4.28).
fn check_open_bead_owners(
    open_beads: &BTreeSet<String>,
    unwired: &UnwiredModules,
    proof_lanes: &ProofLanes,
) -> Result<(), String> {
    for row in unwired.unwired.iter().chain(&unwired.unwired_items) {
        if !open_beads.contains(&row.owner_bead) {
            return Err(format!(
                "unwired_modules.toml: `{}` cites owner_bead `{}` which is not open or in_progress in .beads/issues.jsonl",
                row.path, row.owner_bead
            ));
        }
    }
    for lane in &proof_lanes.lanes {
        if lane.status != "live" && !open_beads.contains(&lane.owning_bead) {
            return Err(format!(
                "proof_lanes.toml: dormant lane `{}` cites owning_bead `{}` which is not open or in_progress in .beads/issues.jsonl",
                lane.id, lane.owning_bead
            ));
        }
    }
    Ok(())
}

/// Every unmet scoreboard gate criterion and governance row must name an
/// `open` or `in_progress` bead in `.beads/issues.jsonl` (fa-0hs4.28).
fn check_scoreboard_open_beads(
    open_beads: &BTreeSet<String>,
    scoreboard: &Scoreboard,
) -> Result<(), String> {
    for crit in &scoreboard.gate_criteria {
        if let Some(bead) = crit.expected.bead()
            && !open_beads.contains(bead)
        {
            return Err(format!(
                "scoreboard.toml: `{}` cites bead `{bead}` which is not open or in_progress in .beads/issues.jsonl",
                crit.id
            ));
        }
    }
    for gov in &scoreboard.governance_rows {
        if let Some(bead) = gov.expected.bead()
            && !open_beads.contains(bead)
        {
            return Err(format!(
                "scoreboard.toml: `{}` cites bead `{bead}` which is not open or in_progress in .beads/issues.jsonl",
                gov.id
            ));
        }
    }
    Ok(())
}

/// Every verb in `registries/verbs.toml` must be mapped in
/// `registries/invariants.toml [shipped_capabilities]` (exact name or `-` -> `_`)
/// and vice versa, so no shipped verb can silently bypass dormant invariant
/// enforcement (fa-0hs4.30).
fn check_shipped_capabilities_verb_parity(
    verbs_text: &str,
    invariants: &Invariants,
) -> Result<(), String> {
    let verbs_doc = toml::parse(verbs_text).map_err(|e| format!("verbs.toml: {e}"))?;
    let mut verb_keys: BTreeSet<String> = BTreeSet::new();
    let mut missing = Vec::new();
    if let Some(verbs) = verbs_doc.arrays.get("verb") {
        for v in verbs {
            let name = req_str("verbs.toml", v, "name")?;
            let normalized = name.replace('-', "_");
            verb_keys.insert(name.to_string());
            verb_keys.insert(normalized.clone());
            if !invariants.shipped_capabilities.contains_key(name)
                && !invariants.shipped_capabilities.contains_key(&normalized)
            {
                missing.push(name.to_string());
            }
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "invariants.toml [shipped_capabilities]: unmapped shipped verb(s) from verbs.toml: {}",
            missing.join(", ")
        ));
    }
    let unknown: Vec<String> = invariants
        .shipped_capabilities
        .keys()
        .filter(|cap| !verb_keys.contains(cap.as_str()))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "invariants.toml [shipped_capabilities]: capability key(s) do not match any verb in verbs.toml: {}",
            unknown.join(", ")
        ));
    }
    let mut seen_normalized = BTreeSet::new();
    for cap in invariants.shipped_capabilities.keys() {
        let normalized = cap.replace('-', "_");
        if !seen_normalized.insert(normalized.clone()) {
            return Err(format!(
                "invariants.toml [shipped_capabilities]: duplicate normalized verb key `{cap}` (`{normalized}`)"
            ));
        }
    }
    Ok(())
}

fn default_workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let mut root = default_workspace_root();
    let mut json = false;
    let mut g0 = false;
    let mut release_freshness_max: Option<u64> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                let val = args.next().ok_or_else(|| {
                    "registry-check: --root requires a directory path".to_string()
                })?;
                root = PathBuf::from(val);
            }
            "--release-freshness" => {
                let val = args.next().ok_or_else(|| {
                    "registry-check: --release-freshness requires a max commits-behind integer"
                        .to_string()
                })?;
                let parsed = val.parse::<u64>().map_err(|_| {
                    format!(
                        "registry-check: --release-freshness `{val}` is not a nonnegative integer"
                    )
                })?;
                release_freshness_max = Some(parsed);
            }
            "--json" => json = true,
            "--g0" => g0 = true,
            "-h" | "--help" => {
                println!(
                    "Usage: registry-check [--root <workspace-root>] [--g0] [--release-freshness <max-commits>] [--json]"
                );
                return Ok(());
            }
            other => {
                return Err(format!("registry-check: unknown argument `{other}`"));
            }
        }
    }
    let summary = check_workspace_registries(&root)?;
    if let Some(max_behind) = release_freshness_max {
        let artifacts_text = fs::read_to_string(root.join("registries/evidence_artifacts.toml"))
            .map_err(|e| format!("registries/evidence_artifacts.toml: {e}"))?;
        let artifacts = EvidenceArtifacts::from_text(&artifacts_text).map_err(|e| e.to_string())?;
        let rows = check_evidence_artifact_freshness(&root, &artifacts, Some(max_behind))?;
        if json {
            let mut rows_json = String::new();
            for (idx, row) in rows.iter().enumerate() {
                if idx > 0 {
                    rows_json.push(',');
                }
                let behind_val = row
                    .commits_behind
                    .map_or_else(|| "null".to_string(), |n| n.to_string());
                rows_json.push_str(&format!(
                    "{{\"artifact_id\":\"{}\",\"artifact_commit\":\"{}\",\"head_commit\":\"{}\",\"commits_behind\":{},\"freshness_status\":\"{}\"}}",
                    escape_json_str(&row.artifact_id),
                    escape_json_str(&row.artifact_commit),
                    escape_json_str(&row.head_commit),
                    behind_val,
                    escape_json_str(&row.freshness_status),
                ));
            }
            println!(
                "{{\"event\":\"evidence_artifact_freshness\",\"status\":\"ok\",\"max_commits_behind\":{},\"artifacts\":[{}]}}",
                max_behind, rows_json
            );
        } else {
            println!(
                "registry-check --release-freshness {max_behind}: ok ({} artifacts within threshold)",
                rows.len()
            );
            for row in &rows {
                println!(
                    "  {} status={} commits_behind={:?} commit={} head={}",
                    row.artifact_id,
                    row.freshness_status,
                    row.commits_behind,
                    row.artifact_commit,
                    row.head_commit
                );
            }
        }
        return Ok(());
    }
    if g0 {
        let report = check_g0_report(&root)?;
        if json {
            let mut rows_json = String::new();
            for (idx, r) in report.rows.iter().enumerate() {
                if idx > 0 {
                    rows_json.push(',');
                }
                let status_str = match &r.status {
                    G0Status::Present => "present".to_string(),
                    G0Status::OwnedBy(b) => format!("owned_by {b}"),
                    G0Status::Missing(m) => format!("missing: {m}"),
                };
                rows_json.push_str(&format!(
                    "{{\"path\":\"{}\",\"kind\":\"{}\",\"owner_bead\":\"{}\",\"status\":\"{}\"}}",
                    escape_json_str(&r.path),
                    escape_json_str(&r.kind),
                    escape_json_str(&r.owner_bead),
                    escape_json_str(&status_str)
                ));
            }
            println!(
                "{{\"event\":\"g0_registry_report\",\"status\":\"ok\",\"total\":{},\"present\":{},\"owned\":{},\"missing\":{},\"registries\":[{}]}}",
                report.total, report.present, report.owned, report.missing, rows_json
            );
        } else {
            println!(
                "registry-check --g0: ok ({}/{} present, {} owned by open beads, {} missing)",
                report.present, report.total, report.owned, report.missing
            );
            for r in &report.rows {
                let st = match &r.status {
                    G0Status::Present => "present".to_string(),
                    G0Status::OwnedBy(b) => format!("owned_by {b}"),
                    G0Status::Missing(m) => format!("missing ({m})"),
                };
                println!("  {:28} -> {}", r.path, st);
            }
        }
        return Ok(());
    }
    if json {
        let stale_count = summary
            .artifact_freshness
            .iter()
            .filter(|r| r.freshness_status != "fresh")
            .count();
        println!(
            "{{\"event\":\"registry_check\",\"status\":\"ok\",\"files_checked\":{},\"invariants_live\":{},\"invariants_total\":{},\"refusals_checked\":{},\"verbs_checked\":{},\"mcp_tools_checked\":{},\"mcp_excluded_permanent_host_only\":{},\"mcp_excluded_pending_confirm_plan\":{},\"bench_manifests_checked\":{},\"markers_checked\":{},\"evidence_artifacts_verified\":{},\"evidence_artifacts_stale\":{}}}",
            summary.files_checked,
            summary.invariants_live,
            summary.invariants_total,
            summary.refusals_checked,
            summary.verbs_checked,
            summary.mcp_tools_checked,
            summary.mcp_excluded_permanent_host_only,
            summary.mcp_excluded_pending_confirm_plan,
            summary.bench_manifests_checked,
            summary.markers_checked,
            summary.evidence_logs.len(),
            stale_count
        );
    } else {
        for log in &summary.evidence_logs {
            println!(
                "  evidence artifact_id={} kind={} witness_fields_checked={} verdict={}",
                log.artifact_id,
                log.kind.as_str(),
                log.witness_fields_checked,
                log.verdict
            );
        }
        println!(
            "registry-check: ok ({} TOML files, {}/{} live invariant clauses, {} refusals, {} verbs, {} MCP tools, {}+{} MCP exclusions, {} bench manifests, {} doc markers, {} evidence artifacts)",
            summary.files_checked,
            summary.invariants_live,
            summary.invariants_total,
            summary.refusals_checked,
            summary.verbs_checked,
            summary.mcp_tools_checked,
            summary.mcp_excluded_permanent_host_only,
            summary.mcp_excluded_pending_confirm_plan,
            summary.bench_manifests_checked,
            summary.markers_checked,
            summary.evidence_logs.len()
        );
    }
    Ok(())
}

fn main() -> ProcessExitCode {
    match run() {
        Ok(()) => ProcessExitCode::SUCCESS,
        Err(err) => {
            eprintln!("FAIL registry-check — {err}");
            ProcessExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_registry::evidence_artifacts::verify_prose_claims_lint_text;
    use fa_registry::invariants::Checker;

    #[test]
    fn real_workspace_registries_pass() {
        let root = default_workspace_root();
        let summary = check_workspace_registries(&root).expect("workspace registries valid");
        assert!(summary.files_checked >= EXPECTED_REGISTRIES.len());
        assert!(summary.invariants_live >= 18);
        assert!(summary.refusals_checked >= IMMUTABLE_REFUSALS.len());
        assert!(summary.verbs_checked >= 20);
        assert!(summary.mcp_default_tools <= 40);
        assert!(summary.mcp_tools_checked >= summary.mcp_default_tools);
        assert!(summary.markers_checked >= 45);

        let g0 = check_g0_report(&root).expect("g0 report valid");
        assert_eq!(g0.total, 38);
        assert_eq!(g0.missing, 0);
        assert_eq!(g0.present + g0.owned, 38);
    }

    #[test]
    fn planted_unmapped_verb_and_closed_proof_lane_owner_fail() {
        let root = default_workspace_root();
        let verbs_text =
            fs::read_to_string(root.join("registries/verbs.toml")).expect("read verbs.toml");
        let invariants = Invariants::embedded().expect("invariants.toml");
        check_shipped_capabilities_verb_parity(&verbs_text, &invariants)
            .expect("real workspace verbs and shipped_capabilities match");

        let mut pruned = invariants.clone();
        pruned.shipped_capabilities.remove("fx");
        let err = check_shipped_capabilities_verb_parity(&verbs_text, &pruned)
            .expect_err("omitting a shipped verb from [shipped_capabilities] must fail");
        assert!(
            err.contains("unmapped shipped verb") && err.contains("fx"),
            "{err}"
        );

        let mut extra = invariants.clone();
        extra
            .shipped_capabilities
            .insert("nonexistent_verb".into(), vec!["FA-INV-01.per-unit".into()]);
        let err = check_shipped_capabilities_verb_parity(&verbs_text, &extra)
            .expect_err("an orphan key in [shipped_capabilities] must fail");
        assert!(err.contains("nonexistent_verb"), "{err}");

        let unwired = UnwiredModules::from_text(
            &fs::read_to_string(root.join("registries/unwired_modules.toml"))
                .expect("read unwired_modules.toml"),
        )
        .expect("unwired_modules.toml");
        let mut lanes = ProofLanes::embedded(&invariants).expect("proof_lanes.toml");
        let mut open = BTreeSet::new();
        for row in unwired.unwired.iter().chain(&unwired.unwired_items) {
            open.insert(row.owner_bead.clone());
        }
        for lane in &lanes.lanes {
            open.insert(lane.owning_bead.clone());
        }
        check_open_bead_owners(&open, &unwired, &lanes).expect("all active owners accepted");
        lanes.lanes[0].status = "dormant".into();
        lanes.lanes[0].owning_bead = "fa-8x9".into();
        open.remove("fa-8x9");
        let err = check_open_bead_owners(&open, &unwired, &lanes)
            .expect_err("dormant proof lane pointing to closed bead must fail");
        assert!(
            err.contains("proof_lanes.toml") && err.contains("fa-8x9"),
            "{err}"
        );
    }

    #[test]
    fn planted_schema_majors_require_their_declared_transition() {
        let base = "schema_version = 1\nname = \"X\"\n";
        for admitted in [
            "minor = 0\n",
            "major = 1\n",
            "major = 2\nversions = [\"1:old\", \"2:new\"]\n",
        ] {
            check_nested_schema("x.toml", &format!("{base}{admitted}"))
                .unwrap_or_else(|err| panic!("{admitted}: {err}"));
        }
        for (planted, why) in [
            ("major = 0\n", "at least 1"),
            ("major = 2\n", "declared transition"),
            ("major = 2\nversions = [\"1:old\"]\n", "declared transition"),
            (
                "major = 2\nversions = [\"2:new\", \"1:old\"]\n",
                "declared transition",
            ),
            (
                "major = 2\nversions = [\"1:old\", \"2: \"]\n",
                "declared transition",
            ),
            (
                "major = 2\nversions = [\"1:old\", 2]\n",
                "declared transition",
            ),
            (
                "major = 3\nversions = [\"1:a\", \"2:b\"]\n",
                "declared transition",
            ),
        ] {
            let err =
                check_nested_schema("x.toml", &format!("{base}{planted}")).expect_err(planted);
            assert!(
                err.contains("x.toml") && err.contains(why),
                "{planted}: {err}"
            );
        }
        let err = check_nested_schema("x.toml", "schema_version = 2\n").expect_err("schema 2");
        assert!(err.contains("schema_version must be 1"), "{err}");
    }

    #[test]
    fn planted_refusal_mutation_and_broken_foreign_keys_fail() {
        let root = default_workspace_root();
        let exits = ExitCodes::embedded().expect("exit_codes.toml");
        let refusals = fs::read_to_string(root.join("registries/refusal_catalog.toml"))
            .expect("read refusals");
        let mutated = refusals.replacen("name = \"UNBALANCED\"", "name = \"RENAMED_001\"", 1);
        let err = check_refusal_immutability(&mutated, &exits).expect_err("mutated FA-REF-001");
        assert!(
            err.contains("refusal_catalog.toml") && err.contains("FA-REF-001"),
            "{err}"
        );

        // Planted negative 1 (fa-szi): a refusal code with an unknown exit fails.
        let bad_refusal_exit =
            refusals.replacen("exit = \"refusal\"", "exit = \"nonexistent_exit\"", 1);
        let err = check_refusal_immutability(&bad_refusal_exit, &exits)
            .expect_err("refusal with unknown exit");
        assert!(
            err.contains("refusal_catalog.toml") && err.contains("nonexistent_exit"),
            "{err}"
        );

        let verbs = fs::read_to_string(root.join("registries/verbs.toml")).expect("read verbs");
        let bad_exit = verbs.replacen("exits = [0, 2]", "exits = [0, 99]", 1);
        let err = check_verbs(&bad_exit, &exits).expect_err("broken exit foreign key");
        assert!(
            err.contains("verbs.toml") && err.contains("exit code `99`"),
            "{err}"
        );

        // Planted negative 2 (fa-szi): a verb citing an unknown capability op fails.
        let bad_op = verbs.replacen(
            "condition = \"grant:post_closed\"",
            "condition = \"grant:invented_op\"",
            1,
        );
        let err = check_verbs(&bad_op, &exits).expect_err("verb citing unknown op");
        assert!(
            err.contains("verbs.toml") && err.contains("invented_op"),
            "{err}"
        );

        let bad_event = verbs.replacen(
            "events = [\"capabilities\"]",
            "events = [\"no_such_event\"]",
            1,
        );
        let err = check_verbs(&bad_event, &exits).expect_err("broken event foreign key");
        assert!(
            err.contains("verbs.toml") && err.contains("no_such_event"),
            "{err}"
        );

        // Planted negative 3 (fa-szi): a marker in docs with no registry row fails claims_lint.
        let claims_config = ClaimsLintConfig::embedded().expect("claims_lint.toml");
        let known: BTreeSet<String> = ["FA-INV-01".to_string()].into_iter().collect();
        let err = check_claims_lint(
            &claims_config,
            &known,
            &[("README.md", "See FA-INV-01 and unregistered FA-INV-99.")],
        )
        .expect_err("unregistered marker must fail claims_lint");
        assert!(
            err.contains("claims_lint") && err.contains("FA-INV-99"),
            "{err}"
        );

        let invariants = Invariants::embedded().expect("invariants.toml");
        let catalog = RefusalCatalog::from_text(&refusals, &exits).expect("refusal catalog");
        let threat_text =
            fs::read_to_string(root.join("registries/threat_model.toml")).expect("threat_model");
        let bad_test_ref = threat_text.replacen(
            "fa-model::lib::entry::tests::tampered_bytes_are_refused",
            "fa-model::lib::entry::tests::nonexistent_test_function",
            1,
        );
        let parsed_tm =
            ThreatModel::parse(&bad_test_ref, &invariants, &catalog).expect("valid syntax");
        let unresolved =
            parsed_tm.unresolved_test_refs(|rel| fs::read_to_string(root.join(rel)).ok());
        assert_eq!(unresolved.len(), 1);
        assert_eq!(unresolved[0].0, "FA-THR-01");

        // Planted negative 4 (fa-i5s): an slo row typed `invariant` or below barrier floor fails.
        let op_costs = OperationCosts::embedded().expect("operation_costs.toml");
        let slo_text = fs::read_to_string(root.join("registries/slo.toml")).expect("slo.toml");
        let bad_slo_claim = slo_text.replacen(
            "claim_class = \"benchmark\"",
            "claim_class = \"invariant\"",
            1,
        );
        let err =
            SloRegistry::parse(&bad_slo_claim, &op_costs).expect_err("slo row typed invariant");
        assert!(
            err.to_string().contains("claims_lint") && err.to_string().contains("invariant"),
            "{err}"
        );
        let bad_slo_floor = slo_text.replacen("target_p50_us = 2000", "target_p50_us = 1500", 1);
        let err =
            SloRegistry::parse(&bad_slo_floor, &op_costs).expect_err("slo row below barrier floor");
        assert!(
            err.to_string().contains("derivability law violation"),
            "{err}"
        );
    }

    #[test]
    fn benchmark_artifact_requires_scale_witness() {
        let valid = r#"
schema_version = 1

[[artifact]]
id = "FA-ART-BENCH-01"
kind = "benchmark"
manifest_path = "evidence/benchmark/tb_100k.toml"
manifest_blake3 = "1111111111111111111111111111111111111111111111111111111111111111"
produced_by = "cargo bench -p fa-registers"
git_commit = "a8775e1ca39278488ec5711d241f3502ccddfd79"
summary = "Trial balance 100k benchmark"
scale_witness_entry_count = 100000
scale_witness_leg_count = 200000
iterations = 50
warmup = 10
quantile_samples_ns = [120000, 125000, 131000]
flamegraph_svg_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
host_cpu_model = "AMD EPYC 9654"
host_kernel = "Linux 6.8"
runner = "rch-worker"
"#;
        EvidenceArtifacts::from_text(valid).expect("valid benchmark artifact parses");

        let zero_scale = valid
            .replace("scale_witness_entry_count = 100000\n", "")
            .replace("scale_witness_leg_count = 200000\n", "");
        let err = EvidenceArtifacts::from_text(&zero_scale)
            .expect_err("benchmark without scale_witness must fail");
        assert!(err.to_string().contains("scale_witness"), "{err}");

        let unsorted = valid.replace(
            "quantile_samples_ns = [120000, 125000, 131000]",
            "quantile_samples_ns = [131000, 120000]",
        );
        let err = EvidenceArtifacts::from_text(&unsorted)
            .expect_err("unsorted quantile_samples_ns must fail");
        assert!(err.to_string().contains("sorted ascending"), "{err}");
    }

    #[test]
    fn oracle_artifact_requires_compared_cells() {
        let valid = r#"
schema_version = 1

[[artifact]]
id = "FA-ART-ORA-01"
kind = "external-oracle"
manifest_path = "evidence/external_oracle/beancount_v3.toml"
manifest_blake3 = "1111111111111111111111111111111111111111111111111111111111111111"
produced_by = "bean-check fixture.beancount"
git_commit = "a8775e1ca39278488ec5711d241f3502ccddfd79"
summary = "External bean-check balance comparison"
tool_binary_path = "/usr/bin/bean-check"
tool_version_stdout = "Beancount 3.0.0"
tool_binary_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
input_fixture_sha256 = "3333333333333333333333333333333333333333333333333333333333333333"
tool_stdout_sha256 = "4444444444444444444444444444444444444444444444444444444444444444"
tool_exit_code = 0
compared_cells = 42
"#;
        EvidenceArtifacts::from_text(valid).expect("valid external-oracle artifact parses");

        let zero_cells = valid.replace("compared_cells = 42", "compared_cells = 0");
        let err = EvidenceArtifacts::from_text(&zero_cells)
            .expect_err("compared_cells = 0 must be refused");
        assert!(err.to_string().contains("compared_cells"), "{err}");
    }

    #[test]
    fn lean_artifact_requires_theorem_inventory() {
        let valid = r#"
schema_version = 1

[[artifact]]
id = "FA-ART-LEAN-01"
kind = "lean"
manifest_path = "evidence/lean/abacus.toml"
manifest_blake3 = "1111111111111111111111111111111111111111111111111111111111111111"
produced_by = "lake build"
git_commit = "a8775e1ca39278488ec5711d241f3502ccddfd79"
summary = "Lean 4 Abacus theorems"
lean_version = "leanprover/lean4:v4.12.0"
lake_manifest_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
olean_tar_sha256 = "3333333333333333333333333333333333333333333333333333333333333333"
theorem_inventory = ["abacus_conservation:Fa.Abacus:0:propext"]
"#;
        EvidenceArtifacts::from_text(valid).expect("valid lean artifact parses");

        let with_sorry = valid.replace(
            "abacus_conservation:Fa.Abacus:0:propext",
            "abacus_conservation:Fa.Abacus:1:propext",
        );
        let err = EvidenceArtifacts::from_text(&with_sorry)
            .expect_err("Lean theorem with sorry_count > 0 must fail");
        assert!(err.to_string().contains("sorry_count"), "{err}");

        let with_classical_choice = valid.replace(
            "abacus_conservation:Fa.Abacus:0:propext",
            "abacus_conservation:Fa.Abacus:0:Classical.choice",
        );
        let err = EvidenceArtifacts::from_text(&with_classical_choice)
            .expect_err("Lean theorem with Classical.choice must fail");
        assert!(err.to_string().contains("Classical.choice"), "{err}");
    }

    #[test]
    fn tlc_artifact_requires_state_count() {
        let valid = r#"
schema_version = 1

[[artifact]]
id = "FA-ART-TLC-01"
kind = "tlc"
manifest_path = "evidence/tlc/period_law.toml"
manifest_blake3 = "1111111111111111111111111111111111111111111111111111111111111111"
produced_by = "tlc2.TLC PeriodLaw.tla"
git_commit = "a8775e1ca39278488ec5711d241f3502ccddfd79"
summary = "TLC model check of period transitions"
tlc_version = "TLC 2.18"
spec_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
cfg_sha256 = "3333333333333333333333333333333333333333333333333333333333333333"
distinct_states = 1840
states_generated = 5120
depth = 12
result = "pass"
"#;
        EvidenceArtifacts::from_text(valid).expect("valid tlc artifact parses");

        let zero_states = valid.replace("distinct_states = 1840", "distinct_states = 0");
        let err = EvidenceArtifacts::from_text(&zero_states)
            .expect_err("distinct_states = 0 must be refused");
        assert!(err.to_string().contains("distinct_states"), "{err}");

        let zero_depth = valid.replace("depth = 12", "depth = 0");
        let err = EvidenceArtifacts::from_text(&zero_depth).expect_err("depth = 0 must be refused");
        assert!(err.to_string().contains("depth"), "{err}");
    }

    #[test]
    fn calibration_artifact_requires_confusion_counts() {
        let valid = r#"
schema_version = 1

[[artifact]]
id = "FA-ART-CAL-99"
kind = "calibration"
manifest_path = "evidence/calibration/sample.toml"
manifest_blake3 = "1111111111111111111111111111111111111111111111111111111111111111"
produced_by = "cargo test -p fa-lantern"
git_commit = "a8775e1ca39278488ec5711d241f3502ccddfd79"
summary = "Sample calibration"
corpus_manifest_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
case_count = 30
per_procedure_confusion = ["jet.round_amounts:90:0:0:1200"]
"#;
        EvidenceArtifacts::from_text(valid).expect("valid calibration artifact parses");

        let zero_pos = valid.replace(
            "jet.round_amounts:90:0:0:1200",
            "jet.round_amounts:0:0:0:1200",
        );
        let err = EvidenceArtifacts::from_text(&zero_pos)
            .expect_err("calibration with TP + FN = 0 must fail");
        assert!(err.to_string().contains("TP + FN = 0"), "{err}");
    }

    #[test]
    fn claims_lint_covers_docs() {
        let artifacts = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");
        let invariants = Invariants::embedded().expect("invariants.toml");

        // Backed prose claims pass.
        let backed = "The 12 procedures were measured across 210 synthetic corpora (FA-ART-CAL-01).\n\nEvery balance fold is deterministic and exact (FA-INV-01).";
        verify_prose_claims_lint_text("docs/example.md", backed, &artifacts, &invariants)
            .expect("backed prose claims pass");

        // Unbacked prose claims fail.
        for unbacked in [
            "We measured 500k postings per second on the reference host.",
            "The ledger was verified against an external oracle on 50 fixtures.",
            "Every detector is calibrated on production financial statements.",
            "This formal proof establishes conservation across all currencies.",
            "From a clean, committed checkout, retain a full gate proof and then evaluate the G1 release criteria.",
            "Descriptions, source IDs and leg memos remain sealed in the public proof.",
            "Site-specific density requires a measured claim for any mass-to-volume conversion.",
            "Balance queries execute in constant-time regardless of history depth.",
            "We observed exact agreement across three independent CLI implementations.",
        ] {
            let err =
                verify_prose_claims_lint_text("docs/planted.md", unbacked, &artifacts, &invariants)
                    .expect_err(unbacked);
            assert!(err.to_string().contains("docs/planted.md"), "{err}");
        }

        // The live repository README.md and docs/ tree must satisfy claims_lint without weakening rules.
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        verify_prose_claims_lint(repo_root, &artifacts, &invariants)
            .expect("repository README.md and docs/ satisfy claims_lint.toml");
    }

    #[test]
    fn external_oracle_claim_requires_artifact() {
        let artifacts = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");
        let op_costs = OperationCosts::embedded().expect("operation_costs.toml");
        let slo = SloRegistry::embedded(&op_costs).expect("slo.toml");
        let invariants = Invariants::embedded().expect("invariants.toml");
        let proof_lanes = ProofLanes::embedded(&invariants).expect("proof_lanes.toml");
        let mut formats = Formats::embedded().expect("formats.toml");
        let evidence = EvidenceRegistry::embedded().expect("evidence.toml");
        let procedures = Procedures::embedded().expect("procedures.toml");
        let calibration = LanternCalibration::embedded().expect("lantern_calibration.toml");

        // Flipping `beancount_v3` from `oracle_status = "unrun"` to `"verified"` without
        // citing an external-oracle artifact must fail cross-check (fa-kkxl / fa-vtzt).
        formats
            .rows
            .iter_mut()
            .find(|r| r.name == "beancount_v3")
            .expect("beancount_v3")
            .oracle_status = "verified".to_string();
        let err = verify_claim_artifact_cross_refs(
            &artifacts,
            &slo,
            &invariants,
            &proof_lanes,
            &formats,
            &evidence,
            &procedures,
            &calibration,
        )
        .expect_err("external oracle claim without artifact must fail");
        assert!(
            err.to_string().contains("beancount_v3") && err.to_string().contains("external-oracle"),
            "{err}"
        );
    }

    #[test]
    fn proof_lane_artifact_paths_exist() {
        let root = default_workspace_root();
        let invariants = Invariants::embedded().expect("invariants.toml");
        let mut lanes = ProofLanes::embedded(&invariants).expect("proof_lanes.toml");
        check_proof_lane_artifacts(&root, &lanes).expect("every lane names a real formal file");
        // Planted negative: the path the registry carried before fa-0hs4.4.
        lanes.lanes[0].artifact_path = "formal/lean/FaProofs/Amount.lean".into();
        let err = check_proof_lane_artifacts(&root, &lanes).expect_err("a missing path must fail");
        assert!(
            err.contains(&lanes.lanes[0].id) && err.contains("FaProofs/Amount.lean"),
            "{err}"
        );
    }

    #[test]
    fn live_clause_checker_exists_in_test_inventory() {
        let root = default_workspace_root();
        let mut invariants = Invariants::embedded().expect("invariants.toml");
        let count = check_live_invariant_checkers(&root, &invariants)
            .expect("every live clause checker and negative resolves in workspace test inventory");
        assert!(
            count >= 100,
            "expected >= 100 resolved live checkers, got {count}"
        );

        let live_clause = invariants
            .clauses
            .iter_mut()
            .find(|c| c.is_live())
            .expect("at least one live clause");
        let clause_id = live_clause.full_id();
        if let InvariantStatus::Live { checkers, .. } = &mut live_clause.status {
            checkers[0] = Checker::parse(
                "fa-journal::tests/genesis.rs::nonexistent_planted_checker_fa_0hs4_4",
            )
            .expect("valid checker syntax");
        }
        let err = check_live_invariant_checkers(&root, &invariants)
            .expect_err("a missing checker test in invariants.toml must fail");
        assert!(
            err.contains(&clause_id) && err.contains("nonexistent_planted_checker_fa_0hs4_4"),
            "{err}"
        );
    }

    #[test]
    fn proof_class_requires_lean_build_artifact() {
        let artifacts = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");
        let op_costs = OperationCosts::embedded().expect("operation_costs.toml");
        let slo = SloRegistry::embedded(&op_costs).expect("slo.toml");
        let invariants = Invariants::embedded().expect("invariants.toml");
        let mut proof_lanes = ProofLanes::embedded(&invariants).expect("proof_lanes.toml");
        let formats = Formats::embedded().expect("formats.toml");
        let evidence = EvidenceRegistry::embedded().expect("evidence.toml");
        let procedures = Procedures::embedded().expect("procedures.toml");
        let calibration = LanternCalibration::embedded().expect("lantern_calibration.toml");

        // Activating a Lean proof lane (`FA-PROOF-01`) without a Lean build artifact
        // covering its theorems must fail cross-check (fa-2lsv / fa-vtzt).
        proof_lanes.lanes[0].status = "live".to_string();
        proof_lanes.lanes[0].artifact = None;
        let err = verify_claim_artifact_cross_refs(
            &artifacts,
            &slo,
            &invariants,
            &proof_lanes,
            &formats,
            &evidence,
            &procedures,
            &calibration,
        )
        .expect_err("live proof lane without Lean artifact must fail");
        assert!(
            err.to_string().contains("FA-PROOF-01") && err.to_string().contains("artifact"),
            "{err}"
        );
    }

    #[test]
    fn activated_slo_requires_measurement_artifact() {
        let artifacts = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");
        let op_costs = OperationCosts::embedded().expect("operation_costs.toml");
        let mut slo = SloRegistry::embedded(&op_costs).expect("slo.toml");
        let invariants = Invariants::embedded().expect("invariants.toml");
        let proof_lanes = ProofLanes::embedded(&invariants).expect("proof_lanes.toml");
        let formats = Formats::embedded().expect("formats.toml");
        let evidence = EvidenceRegistry::embedded().expect("evidence.toml");
        let procedures = Procedures::embedded().expect("procedures.toml");
        let calibration = LanternCalibration::embedded().expect("lantern_calibration.toml");

        // Flipping `activated = true` on any SLO row without a benchmark artifact
        // must fail cross-check (fa-e75k / fa-vtzt).
        slo.rows[0].activated = true;
        let err = verify_claim_artifact_cross_refs(
            &artifacts,
            &slo,
            &invariants,
            &proof_lanes,
            &formats,
            &evidence,
            &procedures,
            &calibration,
        )
        .expect_err("activated SLO without benchmark artifact must fail");
        assert!(
            err.to_string().contains(&slo.rows[0].id) && err.to_string().contains("benchmark"),
            "{err}"
        );
    }

    #[test]
    fn operation_costs_derived_objects_match_write_path() {
        let root = default_workspace_root();
        let op_costs_text = fs::read_to_string(root.join("registries/operation_costs.toml"))
            .expect("operation_costs.toml");

        let checked = check_operation_costs_derived_objects(&root, &op_costs_text)
            .expect("live operation_costs.toml derived_objects must resolve");
        assert!(
            checked >= 5,
            "expected >= 5 derived object tokens, got {checked}"
        );

        // Planted negative: non-existent EffectManifest / PhantomLedgerCell object kinds fail.
        for bad_kind in ["EffectManifest", "PhantomLedgerCell"] {
            let planted = format!(
                "{op_costs_text}\n[[operation_class]]\nid = \"planted_bad\"\nderived_objects = \"1 {bad_kind}\"\n"
            );
            let err = check_operation_costs_derived_objects(&root, &planted)
                .expect_err("unknown derived_objects kind must fail");
            assert!(
                err.contains("registries/operation_costs.toml:")
                    && err.contains("planted_bad")
                    && err.contains(bad_kind),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn readme_agents_sync() {
        let root = default_workspace_root();
        let readme_text = fs::read_to_string(root.join("README.md")).expect("README.md");
        let agents_text = fs::read_to_string(root.join("AGENTS.md")).expect("AGENTS.md");
        let check_sh_text =
            fs::read_to_string(root.join("scripts/check.sh")).expect("scripts/check.sh");
        let verbs_text =
            fs::read_to_string(root.join("registries/verbs.toml")).expect("verbs.toml");
        let claims_config = ClaimsLintConfig::embedded().expect("claims_lint.toml");
        let prefixes: Vec<String> = claims_config
            .marker_families
            .iter()
            .map(|f| f.prefix.clone())
            .collect();
        let mut known_markers = BTreeSet::new();
        for entry in fs::read_dir(root.join("registries")).expect("read registries") {
            let path = entry.expect("entry").path();
            if path.extension().and_then(|s| s.to_str()) == Some("toml")
                && let Ok(text) = fs::read_to_string(&path)
            {
                for m in extract_markers(&text, &prefixes) {
                    known_markers.insert(m);
                }
            }
        }

        let cmds = check_readme_agents_sync(
            &readme_text,
            &agents_text,
            &check_sh_text,
            &verbs_text,
            &known_markers,
            &prefixes,
        )
        .expect("live README.md / AGENTS.md / scripts/check.sh must be in sync");
        assert!(cmds >= 50, "expected >= 50 checked fa commands, got {cmds}");

        // (a) Unresolved marker in README.md or AGENTS.md fails with file:line.
        let bad_readme_marker = format!("{readme_text}\nSee FA-INV-99.\n");
        let err = check_readme_agents_sync(
            &bad_readme_marker,
            &agents_text,
            &check_sh_text,
            &verbs_text,
            &known_markers,
            &prefixes,
        )
        .expect_err("unresolved marker in README.md must fail");
        assert!(
            err.contains("README.md:") && err.contains("FA-INV-99"),
            "unexpected error: {err}"
        );

        // (b) Present-tense `fa ` command above `## TL;DR` not in verbs.toml fails with file:line.
        let bad_readme_cmd = readme_text.replacen(
            "\n## TL;DR\n",
            "\n```bash\nfa conjure --book demo.fa\n```\n\n## TL;DR\n",
            1,
        );
        let err = check_readme_agents_sync(
            &bad_readme_cmd,
            &agents_text,
            &check_sh_text,
            &verbs_text,
            &known_markers,
            &prefixes,
        )
        .expect_err("unregistered fa verb above TL;DR must fail");
        assert!(
            err.contains("README.md:") && err.contains("conjure"),
            "unexpected error: {err}"
        );
        // Global flags before the verb are skipped, as the CLI parser skips
        // them; the verb after them is still checked, an unregistered leading
        // flag is still refused, and a command of flags alone names no verb.
        for (planted, needle) in [
            ("fa --token t.token --book ./b conjure --json", "conjure"),
            ("fa --bogus x period close FY2026-P03", "--bogus"),
            ("fa --book ./b --json", "names no verb"),
        ] {
            let bad = readme_text.replacen(
                "\n## TL;DR\n",
                &format!("\n```bash\n{planted}\n```\n\n## TL;DR\n"),
                1,
            );
            let err = check_readme_agents_sync(
                &bad,
                &agents_text,
                &check_sh_text,
                &verbs_text,
                &known_markers,
                &prefixes,
            )
            .expect_err(planted);
            assert!(
                err.contains("README.md:") && err.contains(needle),
                "{planted}: unexpected error: {err}"
            );
        }

        // (c) Status date > 7 days from verdict date fails with file:line.
        let stale_readme = readme_text.replacen("Status (2026-", "Status (2025-", 1);
        let err = check_readme_agents_sync(
            &stale_readme,
            &agents_text,
            &check_sh_text,
            &verbs_text,
            &known_markers,
            &prefixes,
        )
        .expect_err("stale status date must fail");
        assert!(
            err.contains("README.md:") && err.contains("max 7 days"),
            "unexpected error: {err}"
        );

        // (d) AGENTS.md check.sh step list diverging from scripts/check.sh fails with file:line.
        let drifted_agents = agents_text.replacen(
            "<!-- check-sh-steps:",
            "<!-- check-sh-steps: phantom-step,",
            1,
        );
        let err = check_readme_agents_sync(
            &readme_text,
            &drifted_agents,
            &check_sh_text,
            &verbs_text,
            &known_markers,
            &prefixes,
        )
        .expect_err("drifted check.sh steps in AGENTS.md must fail");
        assert!(
            err.contains("AGENTS.md:") && err.contains("scripts/check.sh:"),
            "unexpected error: {err}"
        );
    }

    /// fa-vtzt: a witness's producer must exist. The first planted value is
    /// the producer FA-ART-LAB-01 once named, a crate and test that never
    /// existed.
    #[test]
    fn artifact_producers_name_existing_tests() {
        let root = default_workspace_root();
        let text = fs::read_to_string(root.join("registries/evidence_artifacts.toml"))
            .expect("evidence_artifacts.toml");
        let ledger = EvidenceArtifacts::from_text(&text).expect("the ledger parses");
        assert_eq!(
            check_artifact_producers(&root, &ledger).expect("every producer exists"),
            ledger.artifacts.len()
        );
        for (producer, why) in [
            (
                "cargo test -p fa-kernel --test period_close_invariants post_vs_close_race_has_no_silent_post_into_closed_period",
                "`fa-kernel` is not a workspace member",
            ),
            (
                "cargo test -p fa --lib book::tests::an_exploration_nobody_wrote",
                "defines no test `an_exploration_nobody_wrote`",
            ),
            // The test exists, but in module calibration_tests: this filter
            // runs zero tests, and cargo calls that success.
            (
                "cargo test -p fa-lantern --test lantern calibration::labeled_procedures_measure_what_the_calibration_registry_pins",
                "declares no module `calibration`",
            ),
            (
                "cargo test -p fa-lantern --test calibration labeled_procedures_measure_what_the_calibration_registry_pins",
                "no test target `calibration`",
            ),
            ("bash scripts/campaign.sh", "is not a `cargo test` command"),
        ] {
            let mut planted = ledger.clone();
            planted.artifacts[0].produced_by = producer.to_string();
            let err = check_artifact_producers(&root, &planted)
                .expect_err("a producer that does not exist is refused");
            assert!(err.contains(why), "{producer}: {err}");
        }
    }

    #[test]
    fn fuzz_targets_cite_existing_beads() {
        let root = default_workspace_root();
        let fuzz_lib_text =
            fs::read_to_string(root.join("crates/fa-fuzz/src/lib.rs")).expect("fa-fuzz/src/lib.rs");

        let _checked = check_fuzz_targets_cite_existing_beads(&root, &fuzz_lib_text)
            .expect("live fa-fuzz targets must cite existing beads");

        // Positive control: a dormant target citing a real bead is accepted even
        // once all built-in targets are promoted to LIVE_TARGETS.
        let valid_dormant = format!(
            "{fuzz_lib_text}\n    DormantTarget {{\n        name: \"valid_dormant_control\",\n        activating_bead: \"fa-yrhb\",\n    }},\n"
        );
        let positive_checked = check_fuzz_targets_cite_existing_beads(&root, &valid_dormant)
            .expect("dormant target citing real bead fa-yrhb must pass");
        assert!(positive_checked >= 1);

        for nonexistent in ["fa-795", "fa-a6h", "fa-0t0"] {
            let planted = format!(
                "{fuzz_lib_text}\n    FuzzTargetSpec {{\n        name: \"planted_target\",\n        activating_bead: \"{nonexistent}\",\n    }},\n"
            );
            let err = check_fuzz_targets_cite_existing_beads(&root, &planted)
                .expect_err("fuzz target citing nonexistent bead must fail");
            assert!(
                err.contains("crates/fa-fuzz/src/lib.rs:")
                    && err.contains("planted_target")
                    && err.contains(nonexistent),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn nested_schema_verbs_and_iso_dates_refuse_malformed_inputs() {
        assert!(
            check_nested_schema("x.toml", "schema_version = 1\nmajor = \"2\"\n")
                .expect_err("non-integer major must fail")
                .contains("`major` must be an integer")
        );

        let exits = ExitCodes::embedded().expect("exits");
        let root = default_workspace_root();
        let verbs_text =
            fs::read_to_string(root.join("registries/verbs.toml")).expect("read verbs.toml");
        let dup_tool = format!(
            "{verbs_text}\n[[mcp.tool]]\ncluster = \"fa.post\"\nname = \"post\"\nverb = \"post\"\nsubcommands = []\n"
        );
        assert!(
            check_verbs(&dup_tool, &exits)
                .expect_err("duplicate mcp.tool must fail")
                .contains("duplicate mcp.tool `fa.post.post`")
        );
        let bad_cluster = format!(
            "{verbs_text}\n[[mcp.tool]]\ncluster = \"fa.nonexistent\"\nname = \"probe\"\nverb = \"post\"\nsubcommands = []\n"
        );
        assert!(
            check_verbs(&bad_cluster, &exits)
                .expect_err("unknown mcp.cluster must fail")
                .contains("unknown mcp.cluster `fa.nonexistent`")
        );
        let bad_danger_sub = format!(
            "{verbs_text}\n[[dangerous]]\nverb = \"post\"\nsubcommand = 7\ncondition = \"always\"\nsafe = \"preview\"\n"
        );
        assert!(
            check_verbs(&bad_danger_sub, &exits)
                .expect_err("non-string dangerous subcommand must fail")
                .contains("non-string `subcommand`")
        );

        for bad_date in [
            "2026-02-29",
            "2026-04-31",
            "2026-+2-01",
            "0000-01-01",
            "2026-00-10",
        ] {
            assert!(
                parse_iso_date_days(bad_date).is_err(),
                "expected invalid date to fail: {bad_date}"
            );
        }
        assert!(parse_iso_date_days("2024-02-29").is_ok());
    }

    #[test]
    fn readme_sync_handles_multiword_aliases_flag_aliases_and_sub_bead_ids() {
        let root = default_workspace_root();
        let readme_text = fs::read_to_string(root.join("README.md")).expect("README.md");
        let agents_text = fs::read_to_string(root.join("AGENTS.md")).expect("AGENTS.md");
        let check_sh_text =
            fs::read_to_string(root.join("scripts/check.sh")).expect("scripts/check.sh");
        let verbs_text =
            fs::read_to_string(root.join("registries/verbs.toml")).expect("verbs.toml");
        let claims_config = ClaimsLintConfig::embedded().expect("claims_lint.toml");
        let prefixes: Vec<String> = claims_config
            .marker_families
            .iter()
            .map(|f| f.prefix.clone())
            .collect();
        let mut known_markers = BTreeSet::new();
        for entry in fs::read_dir(root.join("registries")).expect("read registries") {
            let path = entry.expect("entry").path();
            if path.extension().and_then(|s| s.to_str()) == Some("toml")
                && let Ok(text) = fs::read_to_string(&path)
            {
                for m in extract_markers(&text, &prefixes) {
                    known_markers.insert(m);
                }
            }
        }

        // Registered multi-word aliases and global flag aliases must pass above TL;DR.
        let with_aliases = readme_text.replacen(
            "\n## TL;DR\n",
            "\n```bash\nfa book verify --json\nfa import qbo statement.qbo\nfa --robot tb\n```\n\n## TL;DR\n",
            1,
        );
        check_readme_agents_sync(
            &with_aliases,
            &agents_text,
            &check_sh_text,
            &verbs_text,
            &known_markers,
            &prefixes,
        )
        .expect("multi-word verb aliases and global flag aliases must be accepted");

        // Unregistered second words on `book` still fail.
        let bad_sub = readme_text.replacen(
            "\n## TL;DR\n",
            "\n```bash\nfa book nonexistent --json\n```\n\n## TL;DR\n",
            1,
        );
        assert!(
            check_readme_agents_sync(
                &bad_sub,
                &agents_text,
                &check_sh_text,
                &verbs_text,
                &known_markers,
                &prefixes,
            )
            .is_err()
        );

        // Hierarchical bead IDs and sentence-ending punctuation.
        let mut ids = BTreeSet::new();
        scan_text_for_bead_ids(
            "See fa-szi. Also fa-0hs4.28, fa-txgy.10, fa-abcd.1.2; ignore fa-0hs4..1 and fa-12.",
            &mut ids,
        );
        assert!(ids.contains("fa-szi"), "{ids:?}");
        assert!(ids.contains("fa-0hs4.28"), "{ids:?}");
        assert!(ids.contains("fa-txgy.10"), "{ids:?}");
        assert!(ids.contains("fa-abcd.1.2"), "{ids:?}");
        assert!(!ids.contains("fa-szi."), "{ids:?}");
        assert!(!ids.contains("fa-0hs4..1"), "{ids:?}");
        assert!(!ids.contains("fa-12"), "{ids:?}");

        assert_eq!(escape_json_str("a\"b\\c\nd\x01"), "a\\\"b\\\\c\\nd\\u0001");
    }

    #[test]
    fn mcp_exclusion_tier_taxonomy_and_negative_controls() {
        let root = default_workspace_root();
        let verbs_text =
            fs::read_to_string(root.join("registries/verbs.toml")).expect("verbs.toml");
        let open_beads = load_open_beads(&root);
        let (permanent, pending) = check_mcp_exclusions(&verbs_text, open_beads.as_ref())
            .expect("live verbs.toml MCP exclusions satisfy tier taxonomy and live owner_bead");
        assert!(
            permanent > 0 && pending > 0,
            "expected both tiers populated: {permanent}/{pending}"
        );

        // Planted negative control 1: missing `tier` field fails with exact verb/subcommand.
        let missing_tier = verbs_text.replacen(
            "verb = \"fad\"\nsubcommand = \"stop\"\ntier = \"permanent_host_only\"",
            "verb = \"fad\"\nsubcommand = \"stop\"",
            1,
        );
        let err = check_mcp_exclusions(&missing_tier, open_beads.as_ref())
            .expect_err("missing tier must fail");
        assert!(err.contains("fad stop") && err.contains("tier"), "{err}");

        // Planted negative control 2: `pending_confirm_plan` missing `owner_bead` fails.
        let missing_owner = verbs_text.replacen(
            "verb = \"void-reserve\"\ntier = \"pending_confirm_plan\"\nowner_bead = \"fa-we7\"",
            "verb = \"void-reserve\"\ntier = \"pending_confirm_plan\"",
            1,
        );
        let err = check_mcp_exclusions(&missing_owner, open_beads.as_ref())
            .expect_err("pending_confirm_plan without owner_bead must fail");
        assert!(
            err.contains("void-reserve") && err.contains("owner_bead"),
            "{err}"
        );

        // Planted negative control 3: `pending_confirm_plan` citing a closed bead (`fa-o3zg`) fails.
        let closed_owner = verbs_text.replacen(
            "verb = \"void-reserve\"\ntier = \"pending_confirm_plan\"\nowner_bead = \"fa-we7\"",
            "verb = \"void-reserve\"\ntier = \"pending_confirm_plan\"\nowner_bead = \"fa-o3zg\"",
            1,
        );
        let mut closed_set = BTreeSet::new();
        closed_set.insert("fa-we7".to_string());
        closed_set.insert("fa-z5u".to_string());
        let err = check_mcp_exclusions(&closed_owner, Some(&closed_set))
            .expect_err("pending_confirm_plan citing closed bead must fail");
        assert!(
            err.contains("fa-o3zg") && err.contains("closed or unknown"),
            "{err}"
        );

        // Planted negative control 4: verb present in both [[mcp.tool]] and [[mcp.excluded]] fails.
        let overlap = format!(
            "{verbs_text}\n[[mcp.excluded]]\nverb = \"tb\"\ntier = \"permanent_host_only\"\nreason = \"host-only: planted overlap\"\n"
        );
        let err = check_mcp_exclusions(&overlap, Some(&closed_set))
            .expect_err("overlap between mcp.tool and mcp.excluded must fail");
        assert!(err.contains("tb") && err.contains("both"), "{err}");

        // Planted negative control 5: overflowing a cluster past plan §15.4's 7-tool ceiling fails check_verbs.
        let exits = ExitCodes::embedded().expect("exit_codes.toml");
        check_verbs(&verbs_text, &exits).expect("live verbs.toml satisfies cluster tool ceiling");
        let overflow = verbs_text.replacen(
            "cluster = \"fa.audit\"\nname = \"external_feed_manifest\"",
            "cluster = \"fa.subledger\"\nname = \"external_feed_manifest\"",
            1,
        );
        let err = check_verbs(&overflow, &exits)
            .expect_err("cluster exceeding 7 tools must fail G0 registry-check");
        assert!(
            err.contains("fa.subledger") && err.contains("limit is 7"),
            "{err}"
        );

        // Planted negative control 6: a verb subcommand mapped to neither [[mcp.tool]] nor [[mcp.excluded]] fails G0.
        let unmapped = verbs_text.replacen(
            "subcommands = [\"recurring\", \"asset\", \"sweep\", \"recognize\"]",
            "subcommands = [\"recurring\", \"asset\", \"sweep\", \"recognize\", \"planted-unmapped\"]",
            1,
        );
        let err = check_mcp_exclusions(&unmapped, open_beads.as_ref())
            .expect_err("unmapped verb subcommand must fail G0 check_mcp_exclusions");
        assert!(
            err.contains("schedule planted-unmapped") && err.contains("neither"),
            "{err}"
        );
    }

    #[test]
    fn bench_manifest_substrate_and_incumbent_pin_controls() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);

        let root = default_workspace_root();
        let checked = check_bench_manifest_pins(&root)
            .expect("all live bench/manifests/*.toml must pass substrate & incumbent pin checks");
        assert!(
            checked >= 19,
            "expected >= 19 bench manifests, saw {checked}"
        );

        let open_beads: BTreeSet<String> = ["fa-0hs4.17".to_string()].into_iter().collect();

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        impl std::ops::Deref for TempDirGuard {
            type Target = Path;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }
        let scratch_base = {
            let td = std::env::temp_dir();
            if td.to_string_lossy().contains(".rch-tmp") && Path::new("/tmp").is_dir() {
                PathBuf::from("/tmp")
            } else {
                td
            }
        };

        // Helper to build a uniquely named temp workspace for manifest controls.
        let make_fixture = |tag: &str, manifest_body: &str| -> TempDirGuard {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = scratch_base.join(format!(
                "fa-regcheck-manifest-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&tmp);
            fs::create_dir_all(tmp.join("bench/manifests")).expect("mkdir");
            fs::write(
                tmp.join("franken-stack.lock"),
                "[[foundation]]\nname = \"frankengraphdb\"\nrev = \"1f854205dae212914a8a41ef53053b8b4d8e201a\"\n",
            )
            .expect("write lock");
            fs::write(tmp.join("bench/manifests/sample.toml"), manifest_body)
                .expect("write manifest");
            TempDirGuard(tmp)
        };

        // Positive control 1: pending_bootstrap with open owner bead and no [baseline] passes.
        let pos_bootstrap = make_fixture(
            "pos-bootstrap",
            "schema_version = 1\nsubstrate_rev = \"1f854205dae212914a8a41ef53053b8b4d8e201a\"\nincumbent_sha = \"6deef75\"\nincumbent_status = \"pending_bootstrap\"\nincumbent_owner = \"fa-0hs4.17\"\n",
        );
        assert_eq!(
            check_bench_manifest_pins_with_beads(&pos_bootstrap, Some(&open_beads))
                .expect("pending_bootstrap with open owner must pass"),
            1
        );

        // Positive control 2: real pinned git commit in an initialized git repo passes.
        let pos_pinned = make_fixture(
            "pos-pinned",
            "schema_version = 1\nsubstrate_rev = \"1f854205dae212914a8a41ef53053b8b4d8e201a\"\nincumbent_sha = \"placeholder\"\n",
        );
        let init = Command::new("git")
            .args(["-C", pos_pinned.to_str().unwrap(), "init", "-q"])
            .status()
            .expect("git init");
        assert!(init.success());
        for args in [
            vec!["config", "user.email", "test@example.com"],
            vec!["config", "user.name", "Test"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            let st = Command::new("git")
                .arg("-C")
                .arg(&*pos_pinned)
                .args(args)
                .status()
                .expect("git setup");
            assert!(st.success());
        }
        let fixture_head = git_rev_parse_commit(&pos_pinned, "HEAD")
            .expect("fixture head")
            .expect("fixture commit");
        fs::write(
            pos_pinned.join("bench/manifests/sample.toml"),
            format!(
                "schema_version = 1\nsubstrate_rev = \"1f854205dae212914a8a41ef53053b8b4d8e201a\"\nincumbent_sha = \"{fixture_head}\"\n"
            ),
        )
        .expect("update pinned manifest");
        assert_eq!(
            check_bench_manifest_pins_with_beads(&pos_pinned, Some(&open_beads))
                .expect("valid pinned incumbent_sha must pass"),
            1
        );

        // Planted negative control 1: stale substrate_rev `b323bd17...` must fail naming both SHAs.
        let neg_stale = make_fixture(
            "neg-stale",
            "schema_version = 1\nsubstrate_rev = \"b323bd17ceaf81e97ce89e43d8d9f6d5151695cf\"\nincumbent_sha = \"6deef75\"\nincumbent_status = \"pending_bootstrap\"\nincumbent_owner = \"fa-0hs4.17\"\n",
        );
        let err = check_bench_manifest_pins_with_beads(&neg_stale, Some(&open_beads))
            .expect_err("stale substrate_rev must fail");
        assert!(
            err.contains("sample.toml") && err.contains("b323bd17") && err.contains("1f854205"),
            "{err}"
        );

        // Planted negative control 2: dead incumbent_sha `6deef75` without pending_bootstrap must fail.
        fs::write(
            pos_pinned.join("bench/manifests/sample.toml"),
            "schema_version = 1\nsubstrate_rev = \"1f854205dae212914a8a41ef53053b8b4d8e201a\"\nincumbent_sha = \"6deef75\"\n",
        )
        .expect("write dead incumbent");
        let err = check_bench_manifest_pins_with_beads(&pos_pinned, Some(&open_beads))
            .expect_err("nonexistent incumbent_sha without pending_bootstrap must fail");
        assert!(
            err.contains("6deef75") && err.contains("nonexistent incumbent_sha"),
            "{err}"
        );

        // Planted negative control 3: pending_bootstrap with closed owner bead or [baseline] must fail.
        let neg_owner = make_fixture(
            "neg-owner",
            "schema_version = 1\nsubstrate_rev = \"1f854205dae212914a8a41ef53053b8b4d8e201a\"\nincumbent_sha = \"6deef75\"\nincumbent_status = \"pending_bootstrap\"\nincumbent_owner = \"fa-closed-999\"\n",
        );
        let err = check_bench_manifest_pins_with_beads(&neg_owner, Some(&open_beads))
            .expect_err("closed pending_bootstrap owner must fail");
        assert!(err.contains("fa-closed-999"), "{err}");

        let neg_baseline = make_fixture(
            "neg-baseline",
            "schema_version = 1\nsubstrate_rev = \"1f854205dae212914a8a41ef53053b8b4d8e201a\"\nincumbent_sha = \"6deef75\"\nincumbent_status = \"pending_bootstrap\"\nincumbent_owner = \"fa-0hs4.17\"\n\n[baseline]\nsamples = 5\n",
        );
        let err = check_bench_manifest_pins_with_beads(&neg_baseline, Some(&open_beads))
            .expect_err("pending_bootstrap with [baseline] must fail");
        assert!(err.contains("[baseline]"), "{err}");
    }

    #[test]
    fn evidence_artifact_freshness_controls() {
        let root = default_workspace_root();
        let artifacts_text = fs::read_to_string(root.join("registries/evidence_artifacts.toml"))
            .expect("evidence_artifacts.toml");
        let artifacts = EvidenceArtifacts::from_text(&artifacts_text).expect("parse artifacts");

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        impl std::ops::Deref for TempDirGuard {
            type Target = Path;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }
        let scratch_base = {
            let td = std::env::temp_dir();
            if td.to_string_lossy().contains(".rch-tmp") && Path::new("/tmp").is_dir() {
                PathBuf::from("/tmp")
            } else {
                td
            }
        };
        // Self-contained git fixture with two commits (commit_old -> commit_head, lag = 2)
        // so positive & negative freshness controls run identically on git and tarball workers.
        let tmp = TempDirGuard(
            scratch_base.join(format!("fa-regcheck-freshness-{}", std::process::id())),
        );
        let _ = fs::remove_dir_all(&*tmp);
        fs::create_dir_all(&*tmp).expect("mkdir");
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "test@example.com"],
            vec!["config", "user.name", "Test"],
            vec!["commit", "--allow-empty", "-q", "-m", "c0"],
        ] {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(&*tmp)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let c0 = git_rev_parse_commit(&tmp, "HEAD").unwrap().unwrap();
        for msg in ["c1", "c2", "c3"] {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(&*tmp)
                    .args(["commit", "--allow-empty", "-q", "-m", msg])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let c_head = git_rev_parse_commit(&tmp, "HEAD").unwrap().unwrap();

        let mut fresh_artifacts = artifacts.clone();
        for art in &mut fresh_artifacts.artifacts {
            art.git_commit = c_head.clone();
        }
        let fresh_rows = check_evidence_artifact_freshness(&tmp, &fresh_artifacts, Some(0))
            .expect("artifacts pinned at HEAD must pass max_commits_behind=0");
        assert_eq!(fresh_rows.len(), artifacts.artifacts.len());
        assert!(
            fresh_rows
                .iter()
                .all(|r| r.commits_behind == Some(0) && r.freshness_status == "fresh")
        );

        let mut stale_artifacts = artifacts.clone();
        stale_artifacts.artifacts[0].git_commit = c0.clone();
        let stale_id = stale_artifacts.artifacts[0].id.clone();
        let err = check_evidence_artifact_freshness(&tmp, &stale_artifacts, Some(1))
            .expect_err("artifact 3 commits behind with max=1 must fail");
        assert!(
            err.contains(&stale_id) && err.contains("stale by 3 commits"),
            "{err}"
        );

        // Diverged non-ancestor commit must be rejected even with large threshold.
        assert!(
            Command::new("git")
                .args([
                    "-C",
                    &tmp.to_string_lossy(),
                    "checkout",
                    "-q",
                    "-b",
                    "side",
                    &c0
                ])
                .status()
                .unwrap()
                .success()
        );
        fs::write(tmp.join("side.txt"), "diverged\n").unwrap();
        assert!(
            Command::new("git")
                .args(["-C", &tmp.to_string_lossy(), "add", "side.txt"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args([
                    "-C",
                    &tmp.to_string_lossy(),
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=t@e.invalid",
                    "commit",
                    "-q",
                    "-m",
                    "side",
                ])
                .status()
                .unwrap()
                .success()
        );
        let c_side = git_rev_parse_commit(&tmp, "HEAD").unwrap().unwrap();
        assert!(
            Command::new("git")
                .args(["-C", &tmp.to_string_lossy(), "checkout", "-q", &c_head])
                .status()
                .unwrap()
                .success()
        );
        let mut diverged_artifacts = fresh_artifacts.clone();
        diverged_artifacts.artifacts[0].git_commit = c_side;
        let div_err = check_evidence_artifact_freshness(&tmp, &diverged_artifacts, Some(100))
            .expect_err("diverged non-ancestor commit must fail release freshness");
        assert!(
            div_err.contains(&stale_id) && div_err.contains("not an ancestor of HEAD"),
            "{div_err}"
        );

        // If running inside a full git checkout, also assert live advisory report & <=100-commit freshness gate.
        if root.join(".git").exists() {
            let advisory = check_evidence_artifact_freshness(&root, &artifacts, None)
                .expect("advisory freshness report must succeed");
            assert_eq!(advisory.len(), artifacts.artifacts.len());
            assert!(
                advisory
                    .iter()
                    .all(|row| !row.head_commit.is_empty() && row.commits_behind.is_some()),
                "every registered artifact commit must resolve in live git history: {advisory:?}"
            );
            let live_fresh = check_evidence_artifact_freshness(&root, &artifacts, Some(100))
                .expect("refreshed live evidence artifacts must pass 100-commit release freshness");
            assert_eq!(live_fresh.len(), artifacts.artifacts.len());
            assert!(
                live_fresh
                    .iter()
                    .all(|row| row.commits_behind.is_some_and(|n| n <= 100)),
                "every registered artifact must be <=100 commits behind HEAD: {live_fresh:?}"
            );
        }
    }

    #[test]
    fn bench_manifest_substrate_rev_matches_stack_lock() {
        bench_manifest_substrate_and_incumbent_pin_controls();
    }

    #[test]
    fn autotests_false_refuses_orphaned_integration_tests() {
        let root = default_workspace_root();
        let checked = check_no_orphaned_integration_tests(&root)
            .expect("no autotests=false crate in workspace may leave orphaned tests/*.rs");
        assert!(
            checked >= 3,
            "expected >= 3 autotests=false crates, saw {checked}"
        );

        // Planted negative control: an unwired tests/*.rs under autotests = false must fail.
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        impl std::ops::Deref for TempDirGuard {
            type Target = Path;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }
        let tmp = TempDirGuard(
            std::env::temp_dir().join(format!("fa-regcheck-orphan-test-{}", std::process::id())),
        );
        let crate_dir = tmp.join("crates").join("demo");
        let _ = fs::create_dir_all(crate_dir.join("tests"));
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.0.1\"\nautotests = false\n\n[[test]]\nname = \"wired\"\npath = \"tests/wired.rs\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(crate_dir.join("tests/wired.rs"), "#[test]\nfn ok() {}\n").expect("write wired");
        fs::write(
            crate_dir.join("tests/planted_orphan.rs"),
            "#[test]\nfn never_run() {}\n",
        )
        .expect("write orphan");
        let err = check_no_orphaned_integration_tests(&tmp)
            .expect_err("orphaned tests/*.rs must fail G0 check");
        assert!(
            err.contains("planted_orphan.rs") && err.contains("orphaned integration test"),
            "{err}"
        );
    }
}
