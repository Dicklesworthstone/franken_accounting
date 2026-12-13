//! Per-registry schema validators, refusal immutability, verb/MCP surface
//! checks, and shipped-capability parity for `registry-check`.

use std::collections::{BTreeMap, BTreeSet};

use fa_registry::ExitCodes;
use fa_registry::invariants::Invariants;
use fa_registry::refusal_catalog::RefusalCatalog;
use fa_registry::toml::{self, Value};

use crate::{REGISTERED_OPS, req_int, req_str, req_str_array};

/// Canonical durable `(code, name, exit_name)` tuples that may never be renumbered
/// or repurposed for a different meaning (`refusal_catalog.toml` additive law).
pub(crate) const IMMUTABLE_REFUSALS: &[(&str, &str, &str)] = &[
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

/// One nested object/bundle/statement schema. A format's `major` starts at
/// 1; a breaking-major transition (plan Appendix A) is admissible only with
/// its explicit transition: `versions` names every supported version in
/// order, `["1:<name>", …, "<major>:<name>"]`. A bare major bump still fails.
pub(crate) fn check_nested_schema(file: &str, text: &str) -> Result<(), String> {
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

/// Every verb in `registries/verbs.toml` must be mapped in
/// `registries/invariants.toml [shipped_capabilities]` (exact name or `-` -> `_`)
/// and vice versa, so no shipped verb can silently bypass dormant invariant
/// enforcement (fa-0hs4.30).
pub(crate) fn check_shipped_capabilities_verb_parity(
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
