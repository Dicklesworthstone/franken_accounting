//! `registry-check` — validates all `registries/*.toml` schemas, cross-registry
//! foreign keys, `FA-REF-*` refusal catalog immutability, cross-document
//! `claims_lint`, and the G0 completeness report (plan §18.2, §19 G0, beads
//! `fa-ad8d`, `fa-szi`).

#![forbid(unsafe_code)]

mod docs_and_costs;
mod schemas;
mod stored_identity;
#[cfg(test)]
mod tests;
mod workspace;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode as ProcessExitCode;

use fa_registry::account_roles::AccountRoles;
use fa_registry::company_years::CompanyYearsRegistry;
use fa_registry::disclosure_policies::DisclosurePolicies;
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
use fa_registry::holidays::HolidayCalendars;
use fa_registry::intake_sources::IntakeSources;
use fa_registry::invariants::Invariants;
use fa_registry::known_dead_ends::KnownDeadEndsRegistry;
use fa_registry::lantern_calibration::LanternCalibration;
use fa_registry::mutants::MutantLedger;
use fa_registry::procedure_coverage::ProcedureCoverage;
use fa_registry::procedure_oracles::ProcedureOracles;
use fa_registry::procedures::Procedures;
use fa_registry::readers::ReadersRegistry;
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
    Admissibility, CapabilityCaveats, ControlApplicability, ControlArity, ControlExtractRule,
    ControlKinds, ControlPayloads, ControlScope, EntryClasses, ExitCodes, IntentDependencies,
    Symbols, parse_units, rounding_laws_embedded,
};

#[cfg(test)]
use fa_registry::invariants::Status as InvariantStatus;
#[cfg(test)]
use std::process::Command;

pub use docs_and_costs::{
    check_claims_lint, check_fuzz_targets_cite_existing_beads,
    check_operation_costs_derived_objects, check_readme_agents_sync, extract_markers,
};
pub use schemas::{
    check_account_types, check_allocation_laws, check_limits, check_mcp_exclusions,
    check_proportional_post_laws, check_refusal_immutability, check_verbs,
};
pub use workspace::{
    ArtifactFreshnessRow, G0Report, G0Row, G0Status, check_artifact_producers,
    check_bench_manifest_pins, check_bench_manifest_pins_with_beads,
    check_evidence_artifact_freshness, check_g0_report, check_live_invariant_checkers,
    check_no_orphaned_integration_tests, check_readers_registry,
};

#[cfg(test)]
use docs_and_costs::{parse_iso_date_days, scan_text_for_bead_ids};
#[cfg(test)]
use schemas::IMMUTABLE_REFUSALS;
use schemas::{check_nested_schema, check_shipped_capabilities_verb_parity};
use workspace::{
    check_activated_slo_artifacts, check_open_bead_owners, check_procedure_oracle_functions,
    check_proof_lane_artifacts, check_scoreboard_open_beads, check_shipped_chart_contra_sides,
    load_open_beads,
};
#[cfg(test)]
use workspace::{check_chart_template_contra_sides, git_rev_parse_commit};

/// Closed capability-op vocabulary (`crates/fa-policy/src/op.rs`).
pub(crate) const REGISTERED_OPS: &[&str] = &[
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
    "company_years.toml",
    "constitution.toml",
    "conversion_laws.toml",
    "disclosure_policies.toml",
    "document_stores.toml",
    "entry_classes.toml",
    "evidence.toml",
    "evidence_artifacts.toml",
    "evidence_policy.toml",
    "exit_codes.toml",
    "formats.toml",
    "foundation_dependencies.toml",
    "fx_laws.toml",
    "holidays.toml",
    "intake_sources.toml",
    "intents.toml",
    "invariants.toml",
    "known_dead_ends.toml",
    "lantern_calibration.toml",
    "limits.toml",
    "lot_laws.toml",
    "mutants.toml",
    "operation_costs.toml",
    "period_states.toml",
    "procedure_coverage.toml",
    "procedure_oracles.toml",
    "procedures.toml",
    "proof_lanes.toml",
    "proportional_post_laws.toml",
    "readers.toml",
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

pub(crate) fn req_str<'a>(file: &str, table: &'a Table, key: &str) -> Result<&'a str, String> {
    table
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("{file}: missing or empty string `{key}`"))
}

pub(crate) fn req_int(file: &str, table: &Table, key: &str) -> Result<i128, String> {
    table
        .get(key)
        .and_then(Value::as_int)
        .ok_or_else(|| format!("{file}: missing integer `{key}`"))
}

pub(crate) fn req_str_array(file: &str, table: &Table, key: &str) -> Result<Vec<String>, String> {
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
    let _control_payloads = ControlPayloads::embedded(&classes).map_err(|e| e.to_string())?;
    let _rounding = rounding_laws_embedded().map_err(|e| e.to_string())?;
    let _symbols = Symbols::embedded().map_err(|e| e.to_string())?;
    let _disclosure_policies = DisclosurePolicies::embedded().map_err(|e| e.to_string())?;
    let _stores = DocumentStores::embedded().map_err(|e| e.to_string())?;
    let _evidence = EvidencePolicy::embedded().map_err(|e| e.to_string())?;
    let _holidays = HolidayCalendars::embedded().map_err(|e| e.to_string())?;
    let _intake = IntakeSources::embedded().map_err(|e| e.to_string())?;
    let _procedures = Procedures::embedded().map_err(|e| e.to_string())?;
    let _procedure_coverage = ProcedureCoverage::embedded().map_err(|e| e.to_string())?;
    let _procedure_oracles = ProcedureOracles::embedded().map_err(|e| e.to_string())?;
    let _readers = ReadersRegistry::embedded().map_err(|e| e.to_string())?;
    let _known_dead_ends = KnownDeadEndsRegistry::embedded().map_err(|e| e.to_string())?;
    let _company_years = CompanyYearsRegistry::embedded().map_err(|e| e.to_string())?;
    let _reasons = ReasonCodes::embedded().map_err(|e| e.to_string())?;
    let _roles = AccountRoles::embedded().map_err(|e| e.to_string())?;
    let _redaction = RedactionContracts::embedded().map_err(|e| e.to_string())?;
    let _capability_caveats = CapabilityCaveats::embedded().map_err(|e| e.to_string())?;

    // 2. Disk-backed checks (supports validating mutated registries in --root).
    let read = |name: &str| -> Result<String, String> {
        let p = reg_dir.join(name);
        fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
    };
    let _disk_disclosure_policies =
        DisclosurePolicies::from_text(&read("disclosure_policies.toml")?)
            .map_err(|e| e.to_string())?;
    let _disk_holidays =
        HolidayCalendars::from_text(&read("holidays.toml")?).map_err(|e| e.to_string())?;
    let cap_caveats =
        CapabilityCaveats::parse(&read("capability_caveats.toml")?).map_err(|e| e.to_string())?;
    let cap_ops: Vec<&str> = cap_caveats.ops.iter().map(|o| o.name.as_str()).collect();
    if cap_ops != REGISTERED_OPS {
        return Err(format!(
            "capability_caveats.toml: [[op]] list {cap_ops:?} disagrees with REGISTERED_OPS {REGISTERED_OPS:?}"
        ));
    }
    let entry_classes_text = read("entry_classes.toml")?;
    let classes = EntryClasses::parse(&entry_classes_text).map_err(|e| e.to_string())?;
    let disk_control_kinds =
        ControlKinds::parse(&classes, &entry_classes_text).map_err(|e| e.to_string())?;
    let disk_control_payloads =
        ControlPayloads::parse(&classes, &entry_classes_text).map_err(|e| e.to_string())?;
    let _intents =
        IntentDependencies::parse(&classes, &read("intents.toml")?).map_err(|e| e.to_string())?;
    let matrix =
        Admissibility::parse(&classes, &read("admissibility.toml")?).map_err(|e| e.to_string())?;
    let sod = SodPolicy::parse(&read("sod_policy.toml")?, &classes, &matrix)
        .map_err(|e| e.to_string())?;
    disk_control_payloads
        .validate_cross_refs(&classes, &sod, REGISTERED_OPS)
        .map_err(|e| e.to_string())?;
    disk_control_kinds
        .validate_cross_refs(&disk_control_payloads, &sod, REGISTERED_OPS)
        .map_err(|e| e.to_string())?;
    for row in &disk_control_payloads.rows {
        if !row.supported
            && (row.applicability != ControlApplicability::UnsupportedRefused
                || row.extract_rule != ControlExtractRule::UnsupportedRefused)
        {
            return Err(format!(
                "entry_classes.toml: unsupported control_payload `{}` must declare unsupported_refused",
                row.name
            ));
        }
        if row.scope == ControlScope::DispositionDependent
            && row.arity != ControlArity::ResolutionReleaseZeroLegs
        {
            return Err(format!(
                "entry_classes.toml: disposition_dependent control_payload `{}` requires resolution_release_zero_legs",
                row.name
            ));
        }
    }
    if root.join("crates").is_dir() {
        stored_identity::check_stored_identities(
            root,
            &read("object_schemas/entry.toml")?,
            &classes,
            &disk_control_payloads,
        )?;
        for (owner, checker) in disk_control_kinds
            .rows
            .iter()
            .map(|r| {
                (
                    format!("control_kind `{}`", r.name),
                    r.live_checker.as_str(),
                )
            })
            .chain(disk_control_payloads.rows.iter().map(|r| {
                (
                    format!("control_payload `{}`", r.name),
                    r.live_checker.as_str(),
                )
            }))
        {
            let Some((rel_path, symbol)) = checker.split_once("::") else {
                return Err(format!(
                    "entry_classes.toml: {owner} has malformed live_checker `{checker}`"
                ));
            };
            let source = fs::read_to_string(root.join(rel_path)).map_err(|err| {
                format!("entry_classes.toml: {owner} live_checker file `{rel_path}`: {err}")
            })?;
            let needle = format!("fn {symbol}");
            if !source.contains(&needle) {
                return Err(format!(
                    "entry_classes.toml: {owner} live_checker `{checker}` not found (`{needle}` absent in `{rel_path}`)"
                ));
            }
        }
    }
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
    let _procedure_coverage =
        ProcedureCoverage::from_text(&read("procedure_coverage.toml")?, &procedures)
            .map_err(|e| e.to_string())?;
    let procedure_oracles =
        ProcedureOracles::from_text(&read("procedure_oracles.toml")?, &procedures)?;
    check_procedure_oracle_functions(root, &procedure_oracles)?;
    let readers = ReadersRegistry::parse(&read("readers.toml")?).map_err(|e| e.to_string())?;
    check_readers_registry(root, &readers)?;
    let calibration =
        LanternCalibration::from_text(&read("lantern_calibration.toml")?, &procedures)
            .map_err(|e| e.to_string())?;
    calibration
        .verify_all_procedures_accounted_for(&procedures)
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
    let _activated_slos_checked =
        check_activated_slo_artifacts(root, &slo_reg, &evidence_artifacts)?;
    let unwired =
        UnwiredModules::from_text(&read("unwired_modules.toml")?).map_err(|e| e.to_string())?;
    let known_dead_ends =
        KnownDeadEndsRegistry::parse(&read("known_dead_ends.toml")?).map_err(|e| e.to_string())?;
    let _company_years =
        CompanyYearsRegistry::parse(&read("company_years.toml")?).map_err(|e| e.to_string())?;
    let open_beads = load_open_beads(root);
    if let Some(ref open_beads) = open_beads {
        check_open_bead_owners(open_beads, &unwired, &proof_lanes)?;
    }
    known_dead_ends.validate(&today_utc_ymd(), open_beads.as_ref())?;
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
    let _chart_leaves_checked = check_shipped_chart_contra_sides(root)?;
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

fn default_workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

/// Convert the current UTC wall-clock day to an ISO `YYYY-MM-DD` string using
/// Howard Hinnant's exact civil-from-days integer algorithm (zero chrono).
fn today_utc_ymd() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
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
