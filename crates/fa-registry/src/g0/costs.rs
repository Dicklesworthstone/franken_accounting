//! `operation_costs.toml` (Appendix G) and `slo.toml` (§17 empirical gates
//! and capacity SLOs derived from operation costs).

use std::collections::{BTreeMap, BTreeSet};

use super::slo::{SloRowJudgement, SloTargetKind, SloTargetRow, recompute_slo_row_state};
use super::{OPERATION_COSTS_TOML, SLO_TOML, opt_str_field, opt_u64_field, req_bool, req_str_vec};
use crate::evidence_artifacts::EvidenceArtifacts;
use crate::{RegistryError, invalid, load, req_int, req_str};

// ---------------------------------------------------------------------------
// operation_costs.toml (Appendix G, beads fa-tu58, fa-i5s)
// ---------------------------------------------------------------------------

// The 19 Appendix G classes plus the registered native accounting extensions.
// Require their identities, not merely a row count: an unrelated class cannot
// replace an existing operation's cost contract.
pub(super) const REQUIRED_OPERATION_CLASS_IDS: [&str; 47] = [
    "balance_read_at_watermark",
    "certified_report",
    "single_entry_post",
    "portable_single_entry_plan_and_commit",
    "portable_batch_plan_and_commit",
    "batch_post",
    "intent_outcome_coverage_rebuild",
    "admitted_durable_refusal",
    "release_only_resolution",
    "effect_manifest_closure",
    "draft_promotion",
    "draft_lifecycle",
    "scenario_lifecycle",
    "period_creation",
    "period_transition",
    "time_evidence_tick",
    "policy_activation",
    "canon_rule_version_proposal",
    "capability_event",
    "legal_hold_lifecycle",
    "statement_issuance",
    "statement_definition_activation",
    "cash_flow_policy_activation",
    "account_lifecycle",
    "account_role_change",
    "lot_policy_change",
    "dimension_value_registration",
    "dimension_lifecycle_change",
    "native_subledger_registration",
    "fx_revaluation_routes_record",
    "close_run_execute",
    "restatement_case_post",
    "register_maintenance_flush",
    "accumulator_checkpoint",
    "expiry_sweep_tick",
    "bundle_production",
    "totals_only_proof",
    "external_profile_read",
    "ceiling_bearing_post",
    "bulk_migration",
    "bank_statement_import",
    "three_way_document_match",
    "bank_match_confirmation",
    "bank_match_unmatch",
    "bank_statement_reconciliation",
    "closing_routes_record",
    "year_end_close",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotObjectExceptionRow {
    pub name: String,
    pub plan_ref: String,
    pub allowed_classes: Vec<String>,
    pub allowed_kernel_ops: Vec<String>,
    pub retirement_condition: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationClassRow {
    pub id: String,
    pub name: String,
    pub substrate_class: String,
    pub substrate_transactions: String,
    pub today_posture: String,
    pub today_transactions: u32,
    pub barrier_count: u64,
    pub today_barrier_count: u64,
    pub derived_objects: String,
    pub hot_object_exceptions: Vec<String>,
    pub external_authorities: String,
    pub complexity_witness: String,
    pub notes: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelOpWitnessRow {
    pub id: String,
    pub operation_class: String,
    pub description: String,
    pub hot_object_exceptions: Vec<String>,
    pub point_reads: u32,
    pub witnesses: u32,
    pub cas_moves: u32,
    pub edges_written: u32,
    pub vertices_written: u32,
    pub transactions: u32,
    pub complexity_witness: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationCosts {
    pub hot_object_exceptions: Vec<HotObjectExceptionRow>,
    pub classes: Vec<OperationClassRow>,
    pub kernel_op_witnesses: Vec<KernelOpWitnessRow>,
}

impl OperationCosts {
    pub fn embedded() -> Result<Self, RegistryError> {
        Self::parse(OPERATION_COSTS_TOML)
    }

    pub fn parse(text: &str) -> Result<Self, RegistryError> {
        const R: &str = "operation_costs.toml";
        let doc = load(R, text)?;
        if req_int(R, &doc.root, "schema_version")? != 1 {
            return Err(invalid(R, "schema_version must be 1"));
        }

        let mut exc_by_name: BTreeMap<String, HotObjectExceptionRow> = BTreeMap::new();
        let mut hot_object_exceptions = Vec::new();
        for t in doc
            .arrays
            .get("hot_object_exception")
            .ok_or_else(|| invalid(R, "missing [[hot_object_exception]]"))?
        {
            let name = req_str(R, t, "name")?.to_string();
            if !matches!(name.as_str(), "LimitCell" | "UsageCell") {
                return Err(invalid(
                    R,
                    format!(
                        "unregistered hot_object_exception `{name}` (Appendix G Law 3 admits only LimitCell and UsageCell)"
                    ),
                ));
            }
            let allowed_classes = req_str_vec(R, t, "allowed_classes")?;
            let allowed_kernel_ops = req_str_vec(R, t, "allowed_kernel_ops")?;
            if allowed_classes.is_empty() || allowed_kernel_ops.is_empty() {
                return Err(invalid(
                    R,
                    format!(
                        "hot_object_exception `{name}` must have non-empty allowed_classes and allowed_kernel_ops"
                    ),
                ));
            }
            let row = HotObjectExceptionRow {
                name: name.clone(),
                plan_ref: req_str(R, t, "plan_ref")?.to_string(),
                allowed_classes,
                allowed_kernel_ops,
                retirement_condition: req_str(R, t, "retirement_condition")?.to_string(),
            };
            if exc_by_name.insert(name.clone(), row.clone()).is_some() {
                return Err(invalid(
                    R,
                    format!("duplicate hot_object_exception `{name}`"),
                ));
            }
            hot_object_exceptions.push(row);
        }
        if hot_object_exceptions.len() != 2 {
            return Err(invalid(
                R,
                format!(
                    "expected exactly 2 hot_object_exception rows (LimitCell, UsageCell), found {}",
                    hot_object_exceptions.len()
                ),
            ));
        }

        let mut class_ids = BTreeSet::new();
        let mut class_names = BTreeSet::new();
        let mut classes = Vec::new();
        for t in doc
            .arrays
            .get("operation_class")
            .ok_or_else(|| invalid(R, "missing [[operation_class]]"))?
        {
            let id = req_str(R, t, "id")?.to_string();
            let name = req_str(R, t, "name")?.to_string();
            let today_transactions = u32::try_from(req_int(R, t, "today_transactions")?)
                .map_err(|_| invalid(R, format!("{id}: today_transactions must be >= 0")))?;
            let barrier_count = u64::try_from(req_int(R, t, "barrier_count")?)
                .map_err(|_| invalid(R, format!("{id}: barrier_count must be >= 0")))?;
            let today_barrier_count = u64::try_from(req_int(R, t, "today_barrier_count")?)
                .map_err(|_| invalid(R, format!("{id}: today_barrier_count must be >= 0")))?;
            let exceptions = req_str_vec(R, t, "hot_object_exceptions")?;
            for exc in &exceptions {
                let Some(exc_row) = exc_by_name.get(exc) else {
                    return Err(invalid(
                        R,
                        format!(
                            "operation_class `{id}` cites unregistered hot-object exception `{exc}` (Appendix G Law 3)"
                        ),
                    ));
                };
                if !exc_row.allowed_classes.contains(&id) {
                    return Err(invalid(
                        R,
                        format!(
                            "operation_class `{id}` is not scoped for hot-object exception `{exc}` (Appendix G Law 3)"
                        ),
                    ));
                }
            }
            if !class_ids.insert(id.clone()) {
                return Err(invalid(R, format!("duplicate operation_class id `{id}`")));
            }
            if !class_names.insert(name.clone()) {
                return Err(invalid(
                    R,
                    format!("duplicate operation_class name `{name}`"),
                ));
            }
            classes.push(OperationClassRow {
                id,
                name,
                substrate_class: req_str(R, t, "substrate_class")?.to_string(),
                substrate_transactions: req_str(R, t, "substrate_transactions")?.to_string(),
                today_posture: req_str(R, t, "today_posture")?.to_string(),
                today_transactions,
                barrier_count,
                today_barrier_count,
                derived_objects: req_str(R, t, "derived_objects")?.to_string(),
                hot_object_exceptions: exceptions,
                external_authorities: req_str(R, t, "external_authorities")?.to_string(),
                complexity_witness: req_str(R, t, "complexity_witness")?.to_string(),
                notes: req_str(R, t, "notes")?.to_string(),
            });
        }
        for required in REQUIRED_OPERATION_CLASS_IDS {
            if !class_ids.contains(required) {
                return Err(invalid(
                    R,
                    format!("missing required operation_class `{required}`"),
                ));
            }
        }
        for id in &class_ids {
            if !REQUIRED_OPERATION_CLASS_IDS.contains(&id.as_str()) {
                return Err(invalid(R, format!("unregistered operation_class `{id}`")));
            }
        }

        let required_kernel_ops = [
            "post",
            "reserve",
            "resolve",
            "period_transition",
            "document_add",
            "checkpoint",
            "fold_per_entry",
            "verify_per_cell",
            "query_procedure",
        ];
        let mut witness_ids = BTreeSet::new();
        let mut kernel_op_witnesses = Vec::new();
        for t in doc
            .arrays
            .get("kernel_op_witness")
            .ok_or_else(|| invalid(R, "missing [[kernel_op_witness]]"))?
        {
            let id = req_str(R, t, "id")?.to_string();
            let op_class = req_str(R, t, "operation_class")?.to_string();
            if !class_ids.contains(&op_class) {
                return Err(invalid(
                    R,
                    format!(
                        "kernel_op_witness `{id}` references unknown operation_class `{op_class}`"
                    ),
                ));
            }
            let exceptions = req_str_vec(R, t, "hot_object_exceptions")?;
            let class_exceptions = classes
                .iter()
                .find(|c| c.id == op_class)
                .map(|c| c.hot_object_exceptions.clone())
                .unwrap_or_default();
            for exc in &exceptions {
                let Some(exc_row) = exc_by_name.get(exc) else {
                    return Err(invalid(
                        R,
                        format!(
                            "kernel_op_witness `{id}` cites unregistered hot-object exception `{exc}`"
                        ),
                    ));
                };
                // A counted operation's hot objects are its class's: a class
                // row may not omit a cell one of its operations moves.
                if !class_exceptions.contains(exc) {
                    return Err(invalid(
                        R,
                        format!(
                            "kernel_op_witness `{id}` moves `{exc}`, which its operation_class `{op_class}` does not list (Appendix G Law 3)"
                        ),
                    ));
                }
                if !exc_row.allowed_kernel_ops.contains(&id) {
                    return Err(invalid(
                        R,
                        format!(
                            "kernel_op_witness `{id}` is not scoped for hot-object exception `{exc}`"
                        ),
                    ));
                }
            }
            let point_reads = u32::try_from(req_int(R, t, "point_reads")?)
                .map_err(|_| invalid(R, format!("{id}: point_reads must be >= 0")))?;
            let witnesses = u32::try_from(req_int(R, t, "witnesses")?)
                .map_err(|_| invalid(R, format!("{id}: witnesses must be >= 0")))?;
            let cas_moves = u32::try_from(req_int(R, t, "cas_moves")?)
                .map_err(|_| invalid(R, format!("{id}: cas_moves must be >= 0")))?;
            let edges_written = u32::try_from(req_int(R, t, "edges_written")?)
                .map_err(|_| invalid(R, format!("{id}: edges_written must be >= 0")))?;
            let vertices_written = u32::try_from(req_int(R, t, "vertices_written")?)
                .map_err(|_| invalid(R, format!("{id}: vertices_written must be >= 0")))?;
            let transactions = u32::try_from(req_int(R, t, "transactions")?)
                .map_err(|_| invalid(R, format!("{id}: transactions must be >= 0")))?;
            if !witness_ids.insert(id.clone()) {
                return Err(invalid(R, format!("duplicate kernel_op_witness `{id}`")));
            }
            kernel_op_witnesses.push(KernelOpWitnessRow {
                id,
                operation_class: op_class,
                description: req_str(R, t, "description")?.to_string(),
                hot_object_exceptions: exceptions,
                point_reads,
                witnesses,
                cas_moves,
                edges_written,
                vertices_written,
                transactions,
                complexity_witness: req_str(R, t, "complexity_witness")?.to_string(),
            });
        }
        for req_op in required_kernel_ops {
            if !witness_ids.contains(req_op) {
                return Err(invalid(
                    R,
                    format!("missing required [[kernel_op_witness]] `{req_op}`"),
                ));
            }
        }

        Ok(Self {
            hot_object_exceptions,
            classes,
            kernel_op_witnesses,
        })
    }

    pub fn class(&self, id: &str) -> Option<&OperationClassRow> {
        self.classes.iter().find(|c| c.id == id)
    }

    pub fn witness(&self, id: &str) -> Option<&KernelOpWitnessRow> {
        self.kernel_op_witnesses.iter().find(|w| w.id == id)
    }
}

// ---------------------------------------------------------------------------
// slo.toml (§17 Performance Doctrine and Targets, beads fa-tu58, fa-i5s)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceMachine {
    pub id: String,
    pub cpu: String,
    pub ram_gb: u32,
    pub storage: String,
    pub pinned_fsync_p50_us: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SloRow {
    pub id: String,
    pub name: String,
    pub domain: String,
    pub operation_class: String,
    pub claim_class: String,
    pub counting_unit: String,
    pub pinned_fsync_p50_us: u64,
    pub target_p50_us: Option<u64>,
    pub target_p99_us: Option<u64>,
    pub max_bytes_per_leg: Option<u64>,
    pub requires_watermark_disclosure: bool,
    pub activated: bool,
    pub provisional_gate: String,
    pub derivation: String,
    pub measurement_command: String,
    pub manifest: String,
    pub artifact: Option<String>,
    pub required_leg_count: Option<u64>,
    pub required_entry_count: Option<u64>,
    pub required_bundle_bytes: Option<u64>,
    pub targets: Vec<SloTargetRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SloRegistry {
    pub reference_machine: ReferenceMachine,
    pub rows: Vec<SloRow>,
}

const BALANCE_READ_NAMES: &[&str] = &[
    "balance_read_watermark",
    "trial_balance_100k",
    "known_at_trial_balance",
    "register_watermark_lag",
];

fn parse_positive_opt_u64(
    registry: &'static str,
    t: &crate::toml::Table,
    id: &str,
    key: &str,
) -> Result<Option<u64>, RegistryError> {
    let Some(v) = t.get(key) else {
        return Ok(None);
    };
    let raw = v
        .as_int()
        .ok_or_else(|| invalid(registry, format!("{id}: {key} must be an integer")))?;
    let n = u64::try_from(raw)
        .ok()
        .filter(|val| *val > 0)
        .ok_or_else(|| invalid(registry, format!("{id}: {key} must be > 0")))?;
    Ok(Some(n))
}

fn parse_slo_target(
    registry: &'static str,
    t: &crate::toml::Table,
) -> Result<SloTargetRow, RegistryError> {
    let slo_id = req_str(registry, t, "slo_id")?.to_string();
    let clause = req_str(registry, t, "clause")?.to_string();
    let kind_raw = req_str(registry, t, "kind")?;
    let unit = req_str(registry, t, "unit")?.to_string();
    let direction = req_str(registry, t, "direction")?.to_string();
    let gating = req_bool(registry, t, "gating")?;
    let ctx = format!("{slo_id}.{clause}");

    let kind = match kind_raw {
        "latency_percentile" => {
            if !gating {
                return Err(invalid(
                    registry,
                    format!("{ctx}: latency_percentile target must have gating = true"),
                ));
            }
            if !matches!(direction.as_str(), "le" | "lt") {
                return Err(invalid(
                    registry,
                    format!("{ctx}: latency_percentile direction must be `le` or `lt`"),
                ));
            }
            if unit != "us" {
                return Err(invalid(
                    registry,
                    format!("{ctx}: latency_percentile unit must be `us`"),
                ));
            }
            let percentile_bps = u16::try_from(req_int(registry, t, "percentile_bps")?)
                .ok()
                .filter(|&p| (1..10_000).contains(&p))
                .ok_or_else(|| {
                    invalid(
                        registry,
                        format!("{ctx}: percentile_bps must be in 1..=9999"),
                    )
                })?;
            let max_us = u64::try_from(req_int(registry, t, "max_us")?)
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| invalid(registry, format!("{ctx}: max_us must be > 0")))?;
            SloTargetKind::LatencyPercentile {
                percentile_bps,
                max_us,
            }
        }
        "throughput" => {
            if !gating {
                return Err(invalid(
                    registry,
                    format!("{ctx}: throughput target must have gating = true"),
                ));
            }
            if direction != "ge" {
                return Err(invalid(
                    registry,
                    format!("{ctx}: throughput direction must be `ge`"),
                ));
            }
            let min_per_sec = u64::try_from(req_int(registry, t, "min_per_sec")?)
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| invalid(registry, format!("{ctx}: min_per_sec must be > 0")))?;
            SloTargetKind::Throughput { min_per_sec }
        }
        "bytes" => {
            if !gating {
                return Err(invalid(
                    registry,
                    format!("{ctx}: bytes target must have gating = true"),
                ));
            }
            if !matches!(direction.as_str(), "le" | "lt") {
                return Err(invalid(
                    registry,
                    format!("{ctx}: bytes direction must be `le` or `lt`"),
                ));
            }
            let max_bytes = u64::try_from(req_int(registry, t, "max_bytes")?)
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| invalid(registry, format!("{ctx}: max_bytes must be > 0")))?;
            SloTargetKind::Bytes { max_bytes }
        }
        "ratio" => {
            if !gating {
                return Err(invalid(
                    registry,
                    format!("{ctx}: ratio target must have gating = true"),
                ));
            }
            if !matches!(direction.as_str(), "le" | "lt") {
                return Err(invalid(
                    registry,
                    format!("{ctx}: ratio direction must be `le` or `lt`"),
                ));
            }
            let reference_slo_id = req_str(registry, t, "reference_slo_id")?.to_string();
            let percentile_bps = u16::try_from(req_int(registry, t, "percentile_bps")?)
                .ok()
                .filter(|&p| (1..10_000).contains(&p))
                .ok_or_else(|| {
                    invalid(
                        registry,
                        format!("{ctx}: ratio percentile_bps must be in 1..=9999"),
                    )
                })?;
            let max_ratio_bps = u64::try_from(req_int(registry, t, "max_ratio_bps")?)
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| invalid(registry, format!("{ctx}: max_ratio_bps must be > 0")))?;
            SloTargetKind::Ratio {
                reference_slo_id,
                percentile_bps,
                max_ratio_bps,
            }
        }
        "check" => {
            if !gating {
                return Err(invalid(
                    registry,
                    format!("{ctx}: check target must have gating = true"),
                ));
            }
            if direction != "pass" {
                return Err(invalid(
                    registry,
                    format!("{ctx}: check direction must be `pass`"),
                ));
            }
            let predicate = req_str(registry, t, "predicate")?.to_string();
            SloTargetKind::Check { predicate }
        }
        "reported_only" => {
            if gating {
                return Err(invalid(
                    registry,
                    format!("{ctx}: reported_only clause must set gating = false"),
                ));
            }
            if direction != "reported" {
                return Err(invalid(
                    registry,
                    format!("{ctx}: reported_only direction must be `reported`"),
                ));
            }
            let note = req_str(registry, t, "note")?.to_string();
            SloTargetKind::ReportedOnly { note }
        }
        other => {
            return Err(invalid(
                registry,
                format!(
                    "{ctx}: unknown target kind `{other}` (expected latency_percentile, throughput, bytes, ratio, check, or reported_only)"
                ),
            ));
        }
    };

    Ok(SloTargetRow {
        slo_id,
        clause,
        kind,
        unit,
        direction,
        gating,
    })
}

impl SloRegistry {
    pub fn embedded(op_costs: &OperationCosts) -> Result<Self, RegistryError> {
        Self::parse(SLO_TOML, op_costs)
    }

    pub fn parse(text: &str, op_costs: &OperationCosts) -> Result<Self, RegistryError> {
        const R: &str = "slo.toml";
        let doc = load(R, text)?;
        if req_int(R, &doc.root, "schema_version")? != 1 {
            return Err(invalid(R, "schema_version must be 1"));
        }

        let rm_table = doc
            .tables
            .get("reference_machine")
            .ok_or_else(|| invalid(R, "missing [reference_machine]"))?;
        let ram_gb = u32::try_from(req_int(R, rm_table, "ram_gb")?)
            .map_err(|_| invalid(R, "reference_machine.ram_gb must be positive"))?;
        let ref_fsync = u64::try_from(req_int(R, rm_table, "pinned_fsync_p50_us")?)
            .map_err(|_| invalid(R, "reference_machine.pinned_fsync_p50_us must be positive"))?;
        if ram_gb == 0 || ref_fsync == 0 {
            return Err(invalid(
                R,
                "reference_machine ram_gb and pinned_fsync_p50_us must be > 0",
            ));
        }
        let reference_machine = ReferenceMachine {
            id: req_str(R, rm_table, "id")?.to_string(),
            cpu: req_str(R, rm_table, "cpu")?.to_string(),
            ram_gb,
            storage: req_str(R, rm_table, "storage")?.to_string(),
            pinned_fsync_p50_us: ref_fsync,
        };

        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut rows = Vec::new();
        for t in doc
            .arrays
            .get("slo")
            .ok_or_else(|| invalid(R, "missing [[slo]]"))?
        {
            let id = req_str(R, t, "id")?.to_string();
            let name = req_str(R, t, "name")?.to_string();
            let claim_class = req_str(R, t, "claim_class")?.to_string();
            if !matches!(claim_class.as_str(), "slo" | "benchmark") {
                return Err(invalid(
                    R,
                    format!(
                        "claims_lint: `{id}` (`{name}`) has forbidden claim_class `{claim_class}` (measured targets must be `slo` or `benchmark`, never `invariant`)"
                    ),
                ));
            }
            let op_class_id = req_str(R, t, "operation_class")?.to_string();
            let Some(op_class) = op_costs.class(&op_class_id) else {
                return Err(invalid(
                    R,
                    format!(
                        "`{id}` (`{name}`) references unknown operation_class `{op_class_id}` (not in operation_costs.toml)"
                    ),
                ));
            };
            let pinned_fsync_p50_us = u64::try_from(req_int(R, t, "pinned_fsync_p50_us")?)
                .map_err(|_| invalid(R, format!("{id}: pinned_fsync_p50_us must be > 0")))?;
            if pinned_fsync_p50_us == 0 {
                return Err(invalid(
                    R,
                    format!("`{id}` (`{name}`): pinned_fsync_p50_us must be > 0"),
                ));
            }
            let target_p50_us = parse_positive_opt_u64(R, t, &id, "target_p50_us")?;
            let target_p99_us = parse_positive_opt_u64(R, t, &id, "target_p99_us")?;
            if let (Some(p50), Some(p99)) = (target_p50_us, target_p99_us)
                && p99 < p50
            {
                return Err(invalid(
                    R,
                    format!("`{id}` (`{name}`): requires target_p99_us >= target_p50_us"),
                ));
            }
            // Derivability law (§17 & Appendix G Law 1): a gate below
            // `barrier_count * pinned_fsync_p50_us` is a registry error.
            let barrier_floor =
                u128::from(op_class.barrier_count) * u128::from(pinned_fsync_p50_us);
            if let Some(p50) = target_p50_us
                && u128::from(p50) < barrier_floor
            {
                return Err(invalid(
                    R,
                    format!(
                        "derivability law violation on `{id}` (`{name}`): target_p50_us ({p50} us) < barrier_count ({}) * pinned_fsync_p50_us ({pinned_fsync_p50_us} us) = {barrier_floor} us",
                        op_class.barrier_count
                    ),
                ));
            }
            if let Some(p99) = target_p99_us
                && u128::from(p99) < barrier_floor
            {
                return Err(invalid(
                    R,
                    format!(
                        "derivability law violation on `{id}` (`{name}`): target_p99_us ({p99} us) < barrier_count ({}) * pinned_fsync_p50_us ({pinned_fsync_p50_us} us) = {barrier_floor} us",
                        op_class.barrier_count
                    ),
                ));
            }
            let requires_watermark_disclosure = req_bool(R, t, "requires_watermark_disclosure")?;
            if BALANCE_READ_NAMES.contains(&name.as_str()) && !requires_watermark_disclosure {
                return Err(invalid(
                    R,
                    format!(
                        "§17 standing law violation on `{id}` (`{name}`): balance-read and trial-balance targets must set `requires_watermark_disclosure = true`"
                    ),
                ));
            }
            let max_bytes_per_leg = match t.get("max_bytes_per_leg") {
                Some(v) => Some(
                    u64::try_from(
                        v.as_int()
                            .ok_or_else(|| invalid(R, format!("{id}: max_bytes_per_leg int")))?,
                    )
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| invalid(R, format!("{id}: max_bytes_per_leg > 0")))?,
                ),
                None => None,
            };
            let manifest = req_str(R, t, "manifest")?.to_string();
            if !manifest.starts_with("bench/manifests/") || !manifest.ends_with(".toml") {
                return Err(invalid(
                    R,
                    format!(
                        "`{id}`: manifest `{manifest}` must live under `bench/manifests/*.toml`"
                    ),
                ));
            }
            if !ids.insert(id.clone()) {
                return Err(invalid(R, format!("duplicate slo id `{id}`")));
            }
            if !names.insert(name.clone()) {
                return Err(invalid(R, format!("duplicate slo name `{name}`")));
            }
            rows.push(SloRow {
                id,
                name,
                domain: req_str(R, t, "domain")?.to_string(),
                operation_class: op_class_id,
                claim_class,
                counting_unit: req_str(R, t, "counting_unit")?.to_string(),
                pinned_fsync_p50_us,
                target_p50_us,
                target_p99_us,
                max_bytes_per_leg,
                requires_watermark_disclosure,
                activated: req_bool(R, t, "activated")?,
                provisional_gate: req_str(R, t, "provisional_gate")?.to_string(),
                derivation: req_str(R, t, "derivation")?.to_string(),
                measurement_command: req_str(R, t, "measurement_command")?.to_string(),
                manifest,
                artifact: opt_str_field(R, t, "artifact")?,
                required_leg_count: opt_u64_field(R, t, "required_leg_count")?,
                required_entry_count: opt_u64_field(R, t, "required_entry_count")?,
                required_bundle_bytes: opt_u64_field(R, t, "required_bundle_bytes")?,
                targets: Vec::new(),
            });
        }
        if rows.len() < 19 {
            return Err(invalid(
                R,
                format!(
                    "expected at least 19 §17 [[slo]] rows, found {}",
                    rows.len()
                ),
            ));
        }

        // Parse typed `[[target]]` clauses and bind them to their owning `[[slo]]` row (`fa-r8zg.44`).
        let target_tables = doc
            .arrays
            .get("target")
            .ok_or_else(|| invalid(R, "missing [[target]] typed clauses (fa-r8zg.44)"))?;
        let mut by_slo: BTreeMap<String, Vec<SloTargetRow>> = BTreeMap::new();
        let mut seen_clauses: BTreeSet<(String, String)> = BTreeSet::new();
        for t in target_tables {
            let target = parse_slo_target(R, t)?;
            if !ids.contains(&target.slo_id) {
                return Err(invalid(
                    R,
                    format!(
                        "[[target]] clause `{}` references unknown slo_id `{}`",
                        target.clause, target.slo_id
                    ),
                ));
            }
            if !seen_clauses.insert((target.slo_id.clone(), target.clause.clone())) {
                return Err(invalid(
                    R,
                    format!(
                        "duplicate [[target]] clause `{}` on `{}`",
                        target.clause, target.slo_id
                    ),
                ));
            }
            if let SloTargetKind::Ratio {
                ref reference_slo_id,
                ..
            } = target.kind
            {
                if reference_slo_id == &target.slo_id {
                    return Err(invalid(
                        R,
                        format!(
                            "`{}`.{}: ratio target cannot reference itself",
                            target.slo_id, target.clause
                        ),
                    ));
                }
                if !ids.contains(reference_slo_id) {
                    return Err(invalid(
                        R,
                        format!(
                            "`{}`.{}: ratio target references unknown slo_id `{reference_slo_id}`",
                            target.slo_id, target.clause
                        ),
                    ));
                }
            }
            by_slo
                .entry(target.slo_id.clone())
                .or_default()
                .push(target);
        }

        for row in &mut rows {
            let targets = by_slo.remove(&row.id).unwrap_or_default();
            if targets.is_empty() {
                return Err(invalid(
                    R,
                    format!(
                        "`{}` (`{}`): missing typed [[target]] clauses for provisional_gate",
                        row.id, row.name
                    ),
                ));
            }
            if !targets.iter().any(|t| t.gating) {
                return Err(invalid(
                    R,
                    format!(
                        "`{}` (`{}`): must declare at least one gating [[target]] clause",
                        row.id, row.name
                    ),
                ));
            }
            let gate_clauses = row
                .provisional_gate
                .split(';')
                .filter(|c| !c.trim().is_empty())
                .count();
            if targets.len() < gate_clauses {
                return Err(invalid(
                    R,
                    format!(
                        "`{}` (`{}`): provisional_gate has {gate_clauses} clauses but only {} typed [[target]] rows",
                        row.id,
                        row.name,
                        targets.len()
                    ),
                ));
            }
            if row
                .provisional_gate
                .to_ascii_lowercase()
                .contains("reported")
                && !targets
                    .iter()
                    .any(|t| matches!(t.kind, SloTargetKind::ReportedOnly { .. }))
            {
                return Err(invalid(
                    R,
                    format!(
                        "`{}` (`{}`): provisional_gate mentions a reported clause without a `kind = \"reported_only\"` [[target]]",
                        row.id, row.name
                    ),
                ));
            }
            let op_class = op_costs
                .class(&row.operation_class)
                .expect("validated operation_class");
            let barrier_floor =
                u128::from(op_class.barrier_count) * u128::from(row.pinned_fsync_p50_us);
            let mut has_latency = false;
            for target in &targets {
                if let SloTargetKind::LatencyPercentile { max_us, .. } = target.kind {
                    has_latency = true;
                    if u128::from(max_us) < barrier_floor {
                        return Err(invalid(
                            R,
                            format!(
                                "derivability law violation on `{}`.{}: max_us ({max_us} us) < barrier_count ({}) * pinned_fsync_p50_us ({} us) = {barrier_floor} us",
                                row.id,
                                target.clause,
                                op_class.barrier_count,
                                row.pinned_fsync_p50_us
                            ),
                        ));
                    }
                }
            }
            if !has_latency && (row.target_p50_us.is_some() || row.target_p99_us.is_some()) {
                return Err(invalid(
                    R,
                    format!(
                        "`{}` (`{}`): carries target_p50_us/target_p99_us without any latency_percentile [[target]] (drop latency targets from rows that do not promise one)",
                        row.id, row.name
                    ),
                ));
            }
            if let Some(p50) = row.target_p50_us
                && !targets.iter().any(|t| {
                    matches!(
                        t.kind,
                        SloTargetKind::LatencyPercentile {
                            percentile_bps: 5000,
                            max_us
                        } if max_us == p50
                    )
                })
            {
                return Err(invalid(
                    R,
                    format!(
                        "`{}` (`{}`): target_p50_us ({p50}) does not match any latency_percentile(5000) [[target]]",
                        row.id, row.name
                    ),
                ));
            }
            if let Some(p99) = row.target_p99_us
                && !targets.iter().any(|t| {
                    matches!(
                        t.kind,
                        SloTargetKind::LatencyPercentile {
                            percentile_bps: 9900,
                            max_us
                        } if max_us == p99
                    )
                })
            {
                return Err(invalid(
                    R,
                    format!(
                        "`{}` (`{}`): target_p99_us ({p99}) does not match any latency_percentile(9900) [[target]]",
                        row.id, row.name
                    ),
                ));
            }
            if let Some(max_b) = row.max_bytes_per_leg
                && !targets.iter().any(
                    |t| matches!(t.kind, SloTargetKind::Bytes { max_bytes } if max_bytes == max_b),
                )
            {
                return Err(invalid(
                    R,
                    format!(
                        "`{}` (`{}`): max_bytes_per_leg ({max_b}) does not match any bytes [[target]]",
                        row.id, row.name
                    ),
                ));
            }
            row.targets = targets;
        }

        Ok(Self {
            reference_machine,
            rows,
        })
    }

    /// Activated §17 manifest IDs reported by `fa capabilities --json`.
    pub fn activated_manifest_ids(&self) -> Vec<String> {
        self.rows
            .iter()
            .filter(|r| r.activated)
            .map(|r| r.id.clone())
            .collect()
    }

    /// Recompute the honest published state (`unmeasured`, `measured, misses target`,
    /// or `measured, meets target`) for every `[[slo]]` row from `artifacts`.
    #[must_use]
    pub fn recompute_states(&self, artifacts: &EvidenceArtifacts) -> Vec<SloRowJudgement> {
        self.rows
            .iter()
            .map(|row| recompute_slo_row_state(row, artifacts, &self.rows))
            .collect()
    }
}
