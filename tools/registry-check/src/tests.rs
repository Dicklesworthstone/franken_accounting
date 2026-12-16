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
        let err = check_nested_schema("x.toml", &format!("{base}{planted}")).expect_err(planted);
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
    let refusals =
        fs::read_to_string(root.join("registries/refusal_catalog.toml")).expect("read refusals");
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
        "events = [\"capabilities\", \"capabilities_summary\"]",
        "events = [\"no_such_event\"]",
        1,
    );
    assert_ne!(
        bad_event, verbs,
        "planted event mutation must modify verbs.toml"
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
    let parsed_tm = ThreatModel::parse(&bad_test_ref, &invariants, &catalog).expect("valid syntax");
    let unresolved = parsed_tm.unresolved_test_refs(|rel| fs::read_to_string(root.join(rel)).ok());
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
    let err = SloRegistry::parse(&bad_slo_claim, &op_costs).expect_err("slo row typed invariant");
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
    let err =
        EvidenceArtifacts::from_text(&zero_cells).expect_err("compared_cells = 0 must be refused");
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
        checkers[0] =
            Checker::parse("fa-journal::tests/genesis.rs::nonexistent_planted_checker_fa_0hs4_4")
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
    let verbs_text = fs::read_to_string(root.join("registries/verbs.toml")).expect("verbs.toml");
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
    let verbs_text = fs::read_to_string(root.join("registries/verbs.toml")).expect("verbs.toml");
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
    let verbs_text = fs::read_to_string(root.join("registries/verbs.toml")).expect("verbs.toml");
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
        fs::write(tmp.join("bench/manifests/sample.toml"), manifest_body).expect("write manifest");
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
    let tmp =
        TempDirGuard(scratch_base.join(format!("fa-regcheck-freshness-{}", std::process::id())));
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
