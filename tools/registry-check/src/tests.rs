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
        "subcommands = [\"list\", \"recurring\", \"asset\", \"sweep\", \"recognize\", \"confirm-clock\"]",
        "subcommands = [\"list\", \"recurring\", \"asset\", \"sweep\", \"recognize\", \"confirm-clock\", \"planted-unmapped\"]",
        1,
    );
    assert_ne!(
        unmapped, verbs_text,
        "the planted subcommand is in the text"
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

/// The shortest dependency path from the one locked `from` to each locked
/// version of `to`, as `name version` steps. Cargo writes a dependency as
/// `"name"`, or as `"name version"` once the lock holds several versions.
fn lock_paths(lock: &str, from: &str, to: &str) -> Vec<Vec<String>> {
    let packages: Vec<(&str, &str, Vec<&str>)> = lock
        .split("[[package]]")
        .skip(1)
        .map(|block| {
            let field = |key: &str| {
                block.lines().find_map(|line| {
                    line.strip_prefix(key)?
                        .strip_prefix(" = \"")?
                        .strip_suffix('"')
                })
            };
            (
                field("name").expect("a locked package has a name"),
                field("version").expect("a locked package has a version"),
                block
                    .lines()
                    .filter_map(|line| line.strip_prefix(" \"")?.strip_suffix("\","))
                    .collect(),
            )
        })
        .collect();
    let mut paths: Vec<Vec<usize>> = (0..packages.len())
        .filter(|&index| packages[index].0 == from)
        .map(|index| vec![index])
        .collect();
    assert_eq!(paths.len(), 1, "one locked {from}");
    let mut seen = BTreeSet::from([paths[0][0]]);
    let mut next = 0;
    while next < paths.len() {
        let path = paths[next].clone();
        next += 1;
        for need in &packages[path[path.len() - 1]].2 {
            let mut words = need.split(' ');
            let (name, version) = (words.next(), words.next());
            for (index, package) in packages.iter().enumerate() {
                if name == Some(package.0)
                    && version.is_none_or(|version| version == package.1)
                    && seen.insert(index)
                {
                    paths.push([path.as_slice(), &[index]].concat());
                }
            }
        }
    }
    paths
        .into_iter()
        .filter(|path| packages[path[path.len() - 1]].0 == to)
        .map(|path| {
            path.into_iter()
                .map(|index| format!("{} {}", packages[index].0, packages[index].1))
                .collect()
        })
        .collect()
}

/// RUSTSEC-2026-0620: `curve25519-dalek` 1.1.0 to 5.0.0 gets some scalar
/// multiplications wrong on AVX-512. The pinned asupersync reaches the crate
/// through `nkeys` (bead `fa-dalek-audit-bs17`).
#[test]
fn rustsec_2026_0620_pinned_foundation_closure_is_unaffected() {
    let affected = |lock: &str| -> Vec<String> {
        lock_paths(lock, "asupersync", "curve25519-dalek")
            .into_iter()
            .filter(|path| {
                let number: Vec<u64> = path[path.len() - 1]
                    .trim_start_matches("curve25519-dalek ")
                    .split('.')
                    .map(|part| part.parse().expect("a released version"))
                    .collect();
                (vec![1, 1, 0]..vec![5, 1, 0]).contains(&number)
            })
            .map(|path| path.join(" > "))
            .collect()
    };
    let lock = fs::read_to_string(default_workspace_root().join("Cargo.lock"))
        .expect("read the workspace Cargo.lock");
    assert_eq!(affected(&lock), Vec::<String>::new());

    // The same path with an affected release must be reported.
    let paths = lock_paths(&lock, "asupersync", "curve25519-dalek");
    assert_eq!(
        paths.len(),
        1,
        "asupersync reaches one curve25519-dalek: {paths:?}"
    );
    let current = paths[0][paths[0].len() - 1].trim_start_matches("curve25519-dalek ");
    let entry = |version: &str| format!("name = \"curve25519-dalek\"\nversion = \"{version}\"\n");
    for old in ["4.1.3", "5.0.0"] {
        let planted = lock.replacen(&entry(current), &entry(old), 1);
        let found = affected(&planted);
        assert_eq!(found.len(), 1, "{old}: {found:?}");
        assert!(
            found[0].starts_with("asupersync ")
                && found[0].contains(" > nkeys ")
                && found[0].ends_with(&format!(" > curve25519-dalek {old}")),
            "{found:?}"
        );
    }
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

/// Acceptance test for `fa-r8zg.21`: every public report entry point on `Book`
/// and `ReadScope` has a `[[reader]]` row in `registries/readers.toml`, stays
/// 1-to-1 with `fa_model::reader_closure::RegisteredReader`, and removing any
/// reader row causes `check_readers_registry` to fail naming the uncovered
/// public report entry point.
#[test]
fn every_public_report_entry_point_has_a_reader_row() {
    let root = default_workspace_root();
    let readers = ReadersRegistry::parse(
        &fs::read_to_string(root.join("registries/readers.toml")).expect("read readers.toml"),
    )
    .expect("parse readers.toml");
    let covered = check_readers_registry(&root, &readers)
        .expect("every public report entry point must have a [[reader]] row");
    assert!(
        covered >= 100,
        "expected >= 100 public report entry points covered, saw {covered}"
    );

    // Planted negative: remove one reader row (`tb_functional`) and prove
    // check_readers_registry fails naming `functional_trial_balance`.
    let mut pruned = readers.clone();
    pruned.readers.retain(|r| r.id != "tb_functional");
    let err = check_readers_registry(&root, &pruned)
        .expect_err("removing a reader row must fail check_readers_registry");
    assert!(
        err.contains("functional_trial_balance") && err.contains("missing a [[reader]] row"),
        "expected missing entry point error, got: {err}"
    );

    // Planted negative 2: phantom entry point not defined in crates/fa/src must fail.
    let mut phantom = readers;
    phantom.readers[0]
        .entry_points
        .push("nonexistent_report_surface".into());
    let err2 = check_readers_registry(&root, &phantom)
        .expect_err("phantom entry_point in readers.toml must fail");
    assert!(
        err2.contains("nonexistent_report_surface"),
        "expected phantom entry point error, got: {err2}"
    );
}

/// Acceptance test for `fa-r8zg.42`: every procedure in `registries/procedures.toml`
/// declares its required record kinds and minimum counts in the dedicated
/// `registries/procedure_coverage.toml` registry (keeping `procedures.toml`
/// byte-identical for historical certificate replay), and removing any procedure's
/// declaration fails `ProcedureCoverage::from_text` naming that procedure.
#[test]
fn every_procedure_declares_its_required_records() {
    let root = default_workspace_root();
    let procedures_text =
        fs::read_to_string(root.join("registries/procedures.toml")).expect("read procedures.toml");
    let coverage_text = fs::read_to_string(root.join("registries/procedure_coverage.toml"))
        .expect("read procedure_coverage.toml");
    let procedures = Procedures::from_text(&procedures_text).expect("parse procedures.toml");
    let coverage = ProcedureCoverage::from_text(&coverage_text, &procedures)
        .expect("every procedure must declare its required records");
    assert_eq!(coverage.rows.len(), procedures.rows.len());
    for proc_row in &procedures.rows {
        let cov_row = coverage
            .get(&proc_row.id)
            .unwrap_or_else(|| panic!("procedure `{}` missing coverage declaration", proc_row.id));
        assert!(
            !cov_row.requirements.is_empty(),
            "procedure `{}` has empty requirements",
            proc_row.id
        );
    }

    // Planted negative: omit one registered procedure (`graph.related_party_exposure`)
    // and confirm registry validation fails naming it.
    let needle = "[[coverage]]\nprocedure = \"graph.related_party_exposure\"\n";
    let start = coverage_text
        .find(needle)
        .expect("graph.related_party_exposure block present");
    let rest = &coverage_text[start + needle.len()..];
    let end = rest
        .find("\n[[coverage]]")
        .map_or(coverage_text.len(), |offset| start + needle.len() + offset);
    let pruned = format!("{}{}", &coverage_text[..start], &coverage_text[end..]);
    let err = ProcedureCoverage::from_text(&pruned, &procedures)
        .expect_err("omitting a procedure's coverage declaration must fail");
    assert!(
        err.to_string().contains("graph.related_party_exposure"),
        "expected missing procedure name in error, got: {err}"
    );
}

/// Acceptance test for `fa-r8zg.51`: every shipped chart template under
/// `templates/charts/*.json` must explicitly declare `normal_balance` on any
/// leaf whose name indicates a contra, accumulated, allowance, returns, draws,
/// or treasury account (unless the row supplies a non-empty reason), and
/// removing `normal_balance` from `1590` fails the check naming `1590`.
#[test]
fn a_shipped_contra_account_must_declare_its_side() {
    let root = default_workspace_root();
    let leaves = check_shipped_chart_contra_sides(&root)
        .expect("all shipped chart templates must declare contra account sides");
    assert!(
        leaves >= 80,
        "expected >= 80 leaf accounts across the three shipped templates, got {leaves}"
    );

    // Planted negative 1: remove `normal_balance` from 1590 (Accumulated depreciation)
    // in us-gaap-smb.json; check must fail naming 1590.
    let smb_path = root.join("templates/charts/us-gaap-smb.json");
    let smb_text = fs::read_to_string(&smb_path).expect("read us-gaap-smb.json");
    let broken_1590 = smb_text.replacen(
        "\"code\": \"1590\", \"name\": \"Accumulated depreciation (contra-asset)\", \"type\": \"Asset\", \"normal_balance\": \"credit\",",
        "\"code\": \"1590\", \"name\": \"Accumulated depreciation (contra-asset)\", \"type\": \"Asset\",",
        1,
    );
    assert_ne!(
        broken_1590, smb_text,
        "fixture must mutate 1590 normal_balance"
    );
    let err = check_chart_template_contra_sides("us-gaap-smb.json", &broken_1590)
        .expect_err("removing normal_balance from 1590 must fail");
    assert!(
        err.contains("1590") && (err.contains("accumulated") || err.contains("contra")),
        "expected error naming 1590 and indicator token, got: {err}"
    );

    // Planted negative 2: remove `normal_balance` from 4500 (Sales returns) in us-gaap-smb.json.
    let broken_4500 = smb_text.replacen(
        "\"code\": \"4500\", \"name\": \"Sales returns and discounts (contra-revenue)\", \"type\": \"Revenue\", \"normal_balance\": \"debit\",",
        "\"code\": \"4500\", \"name\": \"Sales returns and discounts (contra-revenue)\", \"type\": \"Revenue\",",
        1,
    );
    assert_ne!(broken_4500, smb_text);
    let err_4500 = check_chart_template_contra_sides("us-gaap-smb.json", &broken_4500)
        .expect_err("removing normal_balance from 4500 must fail");
    assert!(err_4500.contains("4500"), "{err_4500}");

    // Planted negative 3: remove `normal_balance` from 1430 (Allowance) in us-bank-call-report.json.
    let bank_text = fs::read_to_string(root.join("templates/charts/us-bank-call-report.json"))
        .expect("read us-bank-call-report.json");
    let broken_1430 = bank_text.replacen(
        "\"code\": \"1430\", \"name\": \"Allowance for credit losses on loans and leases (RC 4.c, contra-asset)\", \"type\": \"Asset\", \"normal_balance\": \"credit\",",
        "\"code\": \"1430\", \"name\": \"Allowance for credit losses on loans and leases (RC 4.c, contra-asset)\", \"type\": \"Asset\",",
        1,
    );
    assert_ne!(broken_1430, bank_text);
    let err_1430 = check_chart_template_contra_sides("us-bank-call-report.json", &broken_1430)
        .expect_err("removing normal_balance from 1430 must fail");
    assert!(err_1430.contains("1430"), "{err_1430}");

    // Escape-hatch control: an account with an explicit non-empty `normal_balance_reason`
    // passes without `normal_balance`; whitespace-only reason fails.
    let reasoned = r#"{"accounts":[{"code":"3500","name":"Accumulated other comprehensive income","type":"Equity","normal_balance_reason":"Standard credit-normal equity component"}]}"#;
    check_chart_template_contra_sides("reasoned.json", reasoned)
        .expect("explicit non-empty normal_balance_reason must be admitted");
    let blank_reason = r#"{"accounts":[{"code":"3500","name":"Accumulated other comprehensive income","type":"Equity","normal_balance_reason":"   "}]}"#;
    assert!(
        check_chart_template_contra_sides("blank.json", blank_reason).is_err(),
        "blank normal_balance_reason must be refused"
    );
}

/// Acceptance test for `fa-r8zg.49`: every row in `registries/known_dead_ends.toml`
/// requires a live `owner_bead` and an unexpired ISO `expires_on` date; missing
/// owners, closed owners, expired dates, malformed dates, and unregistered dead
/// ends each fail validation by name.
#[test]
fn a_known_dead_end_needs_an_owner_and_an_unexpired_date() {
    let root = default_workspace_root();
    let text = fs::read_to_string(root.join("registries/known_dead_ends.toml"))
        .expect("read known_dead_ends.toml");
    let reg = KnownDeadEndsRegistry::parse(&text).expect("parse known_dead_ends.toml");
    assert!(
        reg.required_tasks.len() >= 12,
        "expected all 12 required tasks registered"
    );
    assert!(
        reg.final_by_design.len() >= 3,
        "expected intentionally final states documented"
    );

    let open = load_open_beads(&root).expect("load .beads/issues.jsonl");
    reg.validate("2026-12-22", Some(&open))
        .expect("real workspace known_dead_ends.toml must be valid on 2026-12-22");

    // The controls below plant a dead end of their own before the registered
    // ones: a repair removes its row, and the last repair removes the last one.
    let row = "[[known_dead_end]]\n\
               id = \"planted_dead_end\"\n\
               task = \"close_month\"\n\
               accepted_state = \"A state planted by this test\"\n\
               owner_bead = \"fa-planted\"\n\
               expires_on = \"2026-12-23\"\n\
               reproduction_summary = \"planted by this test\"\n";
    let (before, registered) = text
        .split_once("[[known_dead_end]]\n")
        .map_or((text.as_str(), String::new()), |(before, after)| {
            (before, format!("\n[[known_dead_end]]\n{after}"))
        });
    let text = format!("{before}\n{row}{registered}");
    let reg = KnownDeadEndsRegistry::parse(&text).expect("the planted row parses");
    let mut open_with_owner = open.clone();
    open_with_owner.insert("fa-planted".to_string());
    reg.validate("2026-12-23", Some(&open_with_owner))
        .expect("an owned dead end is valid through its expiry date");

    // Planted negative 1: expired date fails naming the dead end and expiry date.
    let expired_err = reg
        .validate("2026-12-24", Some(&open_with_owner))
        .expect_err("expired known_dead_end must fail");
    assert!(
        expired_err.contains("planted_dead_end") && expired_err.contains("expired on 2026-12-23"),
        "expected expiry message, got: {expired_err}"
    );

    // Planted negative 2: closed owner bead fails naming the bead and dead end.
    let closed_err = reg
        .validate("2026-12-23", Some(&open))
        .expect_err("dead end owned by closed bead must fail");
    assert!(
        closed_err.contains("fa-planted") && closed_err.contains("planted_dead_end"),
        "expected closed owner error, got: {closed_err}"
    );

    // Planted negative 3: missing owner_bead fails parse.
    let no_owner = text.replacen("owner_bead = \"fa-planted\"\n", "", 1);
    let no_owner_err =
        KnownDeadEndsRegistry::parse(&no_owner).expect_err("missing owner_bead must fail");
    assert!(
        no_owner_err.contains("owner_bead"),
        "expected missing owner_bead error, got: {no_owner_err}"
    );

    // Planted negative 4: invalid calendar date fails parse.
    let bad_date = text.replacen(
        "expires_on = \"2026-12-23\"",
        "expires_on = \"2027-02-30\"",
        1,
    );
    assert!(
        KnownDeadEndsRegistry::parse(&bad_date).is_err(),
        "invalid calendar date must be refused"
    );

    // Planted negative 5: unregistered newly discovered dead end fails check.
    let unreg_err = reg
        .check_discovered_dead_ends(&["planted_dead_end", "brand_new_unregistered_dead_end"])
        .expect_err("unregistered dead end must fail");
    assert!(
        unreg_err.contains("brand_new_unregistered_dead_end"),
        "expected unregistered dead end id, got: {unreg_err}"
    );

    // Positive control: registered dead end + final_by_design pass.
    reg.check_discovered_dead_ends(&["planted_dead_end", "locked_period_without_case"])
        .expect("known dead end and final_by_design must be admitted");
}

/// Acceptance test for `fa-r8zg.45`: every procedure in `registries/procedures.toml`
/// has either a live independent naive reference function in
/// `crates/fa-reference/src/lantern.rs` or a recorded `property_check` reason
/// and alternative check; missing rows, blank reasons, and phantom function
/// references each fail validation by name.
#[test]
fn every_procedure_has_a_naive_form_or_a_recorded_reason() {
    let root = default_workspace_root();
    let procedures_text =
        fs::read_to_string(root.join("registries/procedures.toml")).expect("read procedures.toml");
    let oracles_text = fs::read_to_string(root.join("registries/procedure_oracles.toml"))
        .expect("read procedure_oracles.toml");
    let procedures = Procedures::from_text(&procedures_text).expect("parse procedures.toml");
    let oracles = ProcedureOracles::from_text(&oracles_text, &procedures)
        .expect("every procedure must declare a naive form or recorded reason");
    assert_eq!(oracles.rows.len(), procedures.rows.len());
    let live_naive = check_procedure_oracle_functions(&root, &oracles)
        .expect("every naive_reference function must exist in fa-reference/src/lantern.rs");
    assert!(
        live_naive >= 35,
        "expected >= 35 live naive reference functions, got {live_naive}"
    );

    // Planted negative 1: remove one procedure (`payroll.ghost`) -> fails naming it.
    let needle = "[[oracle]]\nprocedure = \"payroll.ghost\"\n";
    let start = oracles_text
        .find(needle)
        .expect("payroll.ghost block present");
    let rest = &oracles_text[start + needle.len()..];
    let end = rest
        .find("\n[[oracle]]")
        .map_or(oracles_text.len(), |off| start + needle.len() + off);
    let pruned = format!("{}{}", &oracles_text[..start], &oracles_text[end..]);
    let err = ProcedureOracles::from_text(&pruned, &procedures)
        .expect_err("omitting payroll.ghost oracle declaration must fail");
    assert!(
        err.contains("payroll.ghost"),
        "expected missing procedure name in error, got: {err}"
    );

    // Planted negative 2: property_check with blank reason fails.
    let blank_reason = oracles_text.replacen(
        "reason = \"Louvain community detection is a modularity heuristic without a unique exact naive solution\"",
        "reason = \"   \"",
        1,
    );
    assert!(
        ProcedureOracles::from_text(&blank_reason, &procedures).is_err(),
        "blank property_check reason must fail"
    );

    // Planted negative 3: naive_reference pointing to a nonexistent function fails.
    let phantom = oracles_text.replacen(
        "function = \"fa_reference::lantern::naive_payroll_ghost\"",
        "function = \"fa_reference::lantern::does_not_exist_oracle\"",
        1,
    );
    let phantom_parsed = ProcedureOracles::from_text(&phantom, &procedures).expect("parse phantom");
    let phantom_err = check_procedure_oracle_functions(&root, &phantom_parsed)
        .expect_err("nonexistent naive_reference function must fail");
    assert!(
        phantom_err.contains("does_not_exist_oracle") && phantom_err.contains("payroll.ghost"),
        "expected phantom function and procedure name, got: {phantom_err}"
    );
}

/// Acceptance test for `fa-r8zg.44`: every clause of every `provisional_gate`
/// in `registries/slo.toml` has a typed `[[target]]` row covering all five
/// gating types (`latency_percentile`, `throughput`, `bytes`, `ratio`, `check`)
/// plus `reported_only`, and rows that do not promise a latency target carry
/// neither `target_p50_us` nor `target_p99_us`.
#[test]
fn every_clause_of_a_performance_promise_has_a_typed_target() {
    use fa_registry::g0::{SloPublishedState, SloTargetKind};

    let root = default_workspace_root();
    let op_costs_text =
        fs::read_to_string(root.join("registries/operation_costs.toml")).expect("operation_costs");
    let slo_text = fs::read_to_string(root.join("registries/slo.toml")).expect("slo.toml");
    let op_costs = OperationCosts::parse(&op_costs_text).expect("parse operation_costs");
    let slo = SloRegistry::parse(&slo_text, &op_costs).expect("parse typed slo.toml");

    assert_eq!(slo.rows.len(), 21);
    let mut saw_latency = false;
    let mut saw_throughput = false;
    let mut saw_bytes = false;
    let mut saw_ratio = false;
    let mut saw_check = false;
    let mut saw_reported = false;

    for row in &slo.rows {
        assert!(
            !row.targets.is_empty(),
            "{} must have typed targets",
            row.id
        );
        let gate_clauses = row
            .provisional_gate
            .split(';')
            .filter(|c| !c.trim().is_empty())
            .count();
        assert!(
            row.targets.len() >= gate_clauses,
            "{}: {} targets < {} gate clauses",
            row.id,
            row.targets.len(),
            gate_clauses
        );
        for t in &row.targets {
            match &t.kind {
                SloTargetKind::LatencyPercentile { .. } => saw_latency = true,
                SloTargetKind::Throughput { .. } => saw_throughput = true,
                SloTargetKind::Bytes { .. } => saw_bytes = true,
                SloTargetKind::Ratio { .. } => saw_ratio = true,
                SloTargetKind::Check { .. } => saw_check = true,
                SloTargetKind::ReportedOnly { .. } => saw_reported = true,
            }
        }
    }
    assert!(
        saw_latency && saw_throughput && saw_bytes && saw_ratio && saw_check && saw_reported,
        "all five typed gating target kinds + reported_only must appear in registries/slo.toml"
    );

    // Non-latency rows carry neither target_p50_us nor target_p99_us.
    for non_latency_id in [
        "FA-BENCH-03",
        "FA-BENCH-08",
        "FA-BENCH-18",
        "FA-BENCH-19",
        "FA-BENCH-20",
    ] {
        let row = slo
            .rows
            .iter()
            .find(|r| r.id == non_latency_id)
            .expect("non-latency row present");
        assert_eq!(row.target_p50_us, None, "{non_latency_id} target_p50_us");
        assert_eq!(row.target_p99_us, None, "{non_latency_id} target_p99_us");
    }

    // All 21 rows currently recompute to `unmeasured` against live artifacts.
    let artifacts = EvidenceArtifacts::embedded().expect("embedded artifacts");
    let states = slo.recompute_states(&artifacts);
    assert_eq!(states.len(), 21);
    assert!(
        states
            .iter()
            .all(|s| s.state == SloPublishedState::Unmeasured)
    );

    // Planted negative 1: drop a typed target so a provisional_gate clause is uncovered.
    let missing_clause_marker =
        "[[target]]\nslo_id = \"FA-BENCH-02\"\nclause = \"sustained_entries_per_sec\"";
    let start = slo_text
        .find(missing_clause_marker)
        .expect("FA-BENCH-02 throughput target");
    let end = slo_text[start + missing_clause_marker.len()..]
        .find("\n[[")
        .map_or(slo_text.len(), |off| {
            start + missing_clause_marker.len() + off
        });
    let uncovered = format!("{}{}", &slo_text[..start], &slo_text[end..]);
    let err = SloRegistry::parse(&uncovered, &op_costs)
        .expect_err("omitting a typed target for a provisional_gate clause must fail");
    assert!(err.to_string().contains("FA-BENCH-02"), "{err}");

    // Planted negative 2: re-adding latency fields onto memory_bytes_per_leg must fail.
    let fake_latency_on_bytes = slo_text.replacen(
        "max_bytes_per_leg = 400",
        "target_p99_us = 15000\nmax_bytes_per_leg = 400",
        1,
    );
    let err = SloRegistry::parse(&fake_latency_on_bytes, &op_costs)
        .expect_err("latency field on non-latency row must fail");
    assert!(
        err.to_string().contains("FA-BENCH-18") && err.to_string().contains("drop latency targets"),
        "{err}"
    );

    // Planted negative 3: ratio target pointing to a nonexistent row fails.
    let bad_ratio = slo_text.replacen(
        "reference_slo_id = \"FA-BENCH-05\"",
        "reference_slo_id = \"FA-BENCH-99\"",
        1,
    );
    let err = SloRegistry::parse(&bad_ratio, &op_costs)
        .expect_err("ratio target citing unknown slo_id must fail");
    assert!(err.to_string().contains("FA-BENCH-99"), "{err}");
}

#[cfg(test)]
fn git_cmd_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[cfg(test)]
fn make_slo_git_fixture(label: &str) -> (PathBuf, String, String) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "fa_reg_slo_{label}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(dir.join("evidence/benchmark")).expect("mkdir evidence/benchmark");
    git_cmd_ok(&dir, &["init", "-q"]);
    git_cmd_ok(
        &dir,
        &["config", "user.email", "test@frankenaccounting.local"],
    );
    git_cmd_ok(&dir, &["config", "user.name", "FA Test"]);

    fs::write(dir.join("seed.txt"), "base\n").expect("write base");
    git_cmd_ok(&dir, &["add", "seed.txt"]);
    git_cmd_ok(&dir, &["commit", "-q", "-m", "base"]);
    let ancestor_sha = git_cmd_ok(&dir, &["rev-parse", "HEAD"]);

    // Create an unrelated orphan branch commit that is NOT an ancestor of main HEAD.
    git_cmd_ok(&dir, &["checkout", "-q", "--orphan", "unrelated"]);
    fs::write(dir.join("orphan.txt"), "orphan\n").expect("write orphan");
    git_cmd_ok(&dir, &["add", "orphan.txt"]);
    git_cmd_ok(&dir, &["commit", "-q", "-m", "orphan"]);
    let non_ancestor_sha = git_cmd_ok(&dir, &["rev-parse", "HEAD"]);

    // Return to main and advance one commit so ancestor_sha is strictly earlier than HEAD.
    git_cmd_ok(&dir, &["checkout", "-q", "-f", &ancestor_sha]);
    fs::write(dir.join("head.txt"), "head\n").expect("write head");
    git_cmd_ok(&dir, &["add", "head.txt"]);
    git_cmd_ok(&dir, &["commit", "-q", "-m", "head"]);

    (dir, ancestor_sha, non_ancestor_sha)
}

#[cfg(test)]
fn build_benchmark_artifact_pair(
    dir: &Path,
    art_id: &str,
    git_commit: &str,
    entries: u64,
    legs: u64,
    samples_ns: &[u64],
    extra_fields: &str,
) -> (PathBuf, String) {
    let rel_path = format!("evidence/benchmark/{}.toml", art_id.to_ascii_lowercase());
    let samples_csv: String = samples_ns
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let flame_hash = "1111111111111111111111111111111111111111111111111111111111111111";
    let manifest_text = format!(
        "schema_version = 1\n\
artifact_id = \"{art_id}\"\n\
kind = \"benchmark\"\n\
produced_by = \"cargo test -p fa-bench --lib counted_kernel_operation_witnesses_match_registry\"\n\
git_commit = \"{git_commit}\"\n\
scale_witness_entry_count = {entries}\n\
scale_witness_leg_count = {legs}\n\
iterations = {}\n\
warmup = 10\n\
quantile_samples_ns = [{samples_csv}]\n\
flamegraph_svg_sha256 = \"{flame_hash}\"\n\
host_cpu_model = \"AMD EPYC 9354\"\n\
host_kernel = \"Linux 6.8.0\"\n\
runner = \"rch-worker\"\n\
{extra_fields}",
        samples_ns.len()
    );
    let full_path = dir.join(&rel_path);
    fs::write(&full_path, &manifest_text).expect("write benchmark manifest");
    let blake3 = fa_registry::evidence_artifacts::blake3_hex(manifest_text.as_bytes());
    let ledger_text = format!(
        "schema_version = 1\n\n\
[[artifact]]\n\
id = \"{art_id}\"\n\
kind = \"benchmark\"\n\
manifest_path = \"{rel_path}\"\n\
manifest_blake3 = \"{blake3}\"\n\
produced_by = \"cargo test -p fa-bench --lib counted_kernel_operation_witnesses_match_registry\"\n\
git_commit = \"{git_commit}\"\n\
summary = \"Retained raw benchmark samples for recomputation\"\n\
scale_witness_entry_count = {entries}\n\
scale_witness_leg_count = {legs}\n\
iterations = {}\n\
warmup = 10\n\
quantile_samples_ns = [{samples_csv}]\n\
flamegraph_svg_sha256 = \"{flame_hash}\"\n\
host_cpu_model = \"AMD EPYC 9354\"\n\
host_kernel = \"Linux 6.8.0\"\n\
runner = \"rch-worker\"\n\
{extra_fields}",
        samples_ns.len()
    );
    (full_path, ledger_text)
}

/// Acceptance test for `fa-r8zg.44`: an activated SLO row is accepted only when
/// recomputed from its retained raw samples on an ancestor commit, and altered
/// samples, non-ancestor commits, and undersized sample counts (< 299 for p99)
/// are all refused.
#[test]
fn an_activated_slo_row_is_recomputed_from_its_retained_samples() {
    use fa_registry::g0::{
        SloPublishedState, exact_binomial_upper_quantile_index, min_samples_for_quantile_ucb,
    };

    assert_eq!(min_samples_for_quantile_ucb(9900, 0.05), Some(299));
    assert_eq!(exact_binomial_upper_quantile_index(298, 9900, 0.05), None);
    assert_eq!(
        exact_binomial_upper_quantile_index(299, 9900, 0.05),
        Some(299)
    );

    let op_costs = OperationCosts::embedded().expect("operation_costs");
    let mut slo = SloRegistry::embedded(&op_costs).expect("slo.toml");
    let (dir, ancestor_sha, non_ancestor_sha) = make_slo_git_fixture("recomputed");

    // 300 sorted samples meeting FA-BENCH-01 (p50 <= 2_000_000 ns, p99 <= 15_000_000 ns).
    let mut good_samples = vec![1_500_000u64; 299];
    good_samples.push(14_000_000);
    let (manifest_path, ledger_text) = build_benchmark_artifact_pair(
        &dir,
        "FA-ART-BENCH-01",
        &ancestor_sha,
        1_000,
        2_000,
        &good_samples,
        "",
    );
    let artifacts = EvidenceArtifacts::from_text(&ledger_text).expect("parse good ledger");
    slo.rows[0].activated = true;
    slo.rows[0].artifact = Some("FA-ART-BENCH-01".into());

    let judgement = fa_registry::g0::recompute_slo_row_state(&slo.rows[0], &artifacts, &slo.rows);
    assert_eq!(judgement.state, SloPublishedState::MeasuredMeetsTarget);
    let checked = check_activated_slo_artifacts(&dir, &slo, &artifacts)
        .expect("honest ancestor artifact with 300 passing samples must pass");
    assert_eq!(checked, 1);

    // Planted negative 1: altered sample on disk fails BLAKE3 verification.
    let original_manifest = fs::read_to_string(&manifest_path).expect("read manifest");
    let altered = original_manifest.replacen("14000000", "13000000", 1);
    assert_ne!(altered, original_manifest);
    fs::write(&manifest_path, &altered).expect("write altered manifest");
    let err = check_activated_slo_artifacts(&dir, &slo, &artifacts)
        .expect_err("altered retained samples on disk must fail");
    assert!(err.contains("altered manifest"), "{err}");

    // Planted negative 2: artifact from a commit that is not an ancestor of HEAD fails.
    let (_, orphan_ledger_text) = build_benchmark_artifact_pair(
        &dir,
        "FA-ART-BENCH-01",
        &non_ancestor_sha,
        1_000,
        2_000,
        &good_samples,
        "",
    );
    let orphan_artifacts =
        EvidenceArtifacts::from_text(&orphan_ledger_text).expect("parse orphan ledger");
    let err = check_activated_slo_artifacts(&dir, &slo, &orphan_artifacts)
        .expect_err("non-ancestor artifact commit must fail");
    assert!(err.contains("not an ancestor of HEAD"), "{err}");

    // Planted negative 3: 298 fast samples (< 299 needed for exact 95% p99 UCB) stays unmeasured and fails activation.
    let too_few = vec![100_000u64; 298];
    let (_, few_ledger_text) = build_benchmark_artifact_pair(
        &dir,
        "FA-ART-BENCH-01",
        &ancestor_sha,
        1_000,
        2_000,
        &too_few,
        "",
    );
    let few_artifacts = EvidenceArtifacts::from_text(&few_ledger_text).expect("parse few ledger");
    let few_j = fa_registry::g0::recompute_slo_row_state(&slo.rows[0], &few_artifacts, &slo.rows);
    assert_eq!(few_j.state, SloPublishedState::Unmeasured);
    let err = check_activated_slo_artifacts(&dir, &slo, &few_artifacts)
        .expect_err("298 samples cannot activate a p99 row");
    assert!(err.contains("unmeasured") && err.contains("299"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}

/// Acceptance test for `fa-r8zg.44`: an activated SLO row whose recomputed
/// confidence bound misses its target (including straddling point-vs-UCB
/// latency, throughput LCB miss, bytes ceiling miss, and below-scale runs) is
/// refused by `registry-check`.
#[test]
fn an_activated_slo_row_that_misses_its_target_fails() {
    use fa_registry::g0::SloPublishedState;

    let op_costs = OperationCosts::embedded().expect("operation_costs");
    let base_slo = SloRegistry::embedded(&op_costs).expect("slo.toml");
    let invariants = Invariants::embedded().expect("invariants.toml");
    let proof_lanes = ProofLanes::embedded(&invariants).expect("proof_lanes.toml");
    let formats = Formats::embedded().expect("formats.toml");
    let evidence = EvidenceRegistry::embedded().expect("evidence.toml");
    let procedures = Procedures::embedded().expect("procedures.toml");
    let calibration = LanternCalibration::embedded().expect("lantern_calibration.toml");
    let (dir, ancestor_sha, _) = make_slo_git_fixture("misses");

    // Case 1: Straddling latency sample set on FA-BENCH-01 (n = 300):
    // point-estimate p99 (297th sample) = 1.8 ms <= 15 ms,
    // BUT exact 95% binomial UCB (300th sample) = 20 ms > 15 ms -> MUST FAIL!
    let mut straddle = vec![1_800_000u64; 299];
    straddle.push(20_000_000);
    let (_, straddle_ledger) = build_benchmark_artifact_pair(
        &dir,
        "FA-ART-BENCH-STRADDLE",
        &ancestor_sha,
        1_000,
        2_000,
        &straddle,
        "",
    );
    let straddle_artifacts =
        EvidenceArtifacts::from_text(&straddle_ledger).expect("parse straddle");
    let mut slo_straddle = base_slo.clone();
    slo_straddle.rows[0].activated = true;
    slo_straddle.rows[0].artifact = Some("FA-ART-BENCH-STRADDLE".into());
    let j = fa_registry::g0::recompute_slo_row_state(
        &slo_straddle.rows[0],
        &straddle_artifacts,
        &slo_straddle.rows,
    );
    assert_eq!(j.state, SloPublishedState::MeasuredMissesTarget);
    let err = verify_claim_artifact_cross_refs(
        &straddle_artifacts,
        &slo_straddle,
        &invariants,
        &proof_lanes,
        &formats,
        &evidence,
        &procedures,
        &calibration,
    )
    .expect_err("straddling UCB miss must fail cross-ref");
    assert!(err.to_string().contains("measured, misses target"), "{err}");
    let err2 = check_activated_slo_artifacts(&dir, &slo_straddle, &straddle_artifacts)
        .expect_err("straddling UCB miss must fail activated check");
    assert!(err2.contains("measured, misses target"), "{err2}");

    // Case 2: Throughput 95% LCB miss on FA-BENCH-02 (>= 20_000 entries/s).
    let fast_batch_ns = vec![25_000_000u64; 300];
    let (_, tput_ledger) = build_benchmark_artifact_pair(
        &dir,
        "FA-ART-BENCH-TPUT",
        &ancestor_sha,
        10_000,
        20_000,
        &fast_batch_ns,
        "throughput_samples_per_sec = [18000, 19500, 21000, 22000, 23000]\n",
    );
    let tput_artifacts = EvidenceArtifacts::from_text(&tput_ledger).expect("parse tput");
    let mut slo_tput = base_slo.clone();
    slo_tput.rows[1].activated = true;
    slo_tput.rows[1].artifact = Some("FA-ART-BENCH-TPUT".into());
    let err = check_activated_slo_artifacts(&dir, &slo_tput, &tput_artifacts)
        .expect_err("throughput LCB 18000 < 20000 must fail");
    assert!(err.contains("measured, misses target"), "{err}");

    // Case 3: Bytes ceiling miss on FA-BENCH-18 (max 412 B/leg > 400 B/leg ceiling).
    let (_, bytes_ledger) = build_benchmark_artifact_pair(
        &dir,
        "FA-ART-BENCH-BYTES",
        &ancestor_sha,
        5_000,
        10_000,
        &[1_000_000u64; 10],
        "bytes_per_leg_samples = [380, 395, 412]\n",
    );
    let bytes_artifacts = EvidenceArtifacts::from_text(&bytes_ledger).expect("parse bytes");
    let mut slo_bytes = base_slo.clone();
    let row18 = slo_bytes
        .rows
        .iter_mut()
        .find(|r| r.id == "FA-BENCH-18")
        .expect("FA-BENCH-18");
    row18.activated = true;
    row18.artifact = Some("FA-ART-BENCH-BYTES".into());
    let err = check_activated_slo_artifacts(&dir, &slo_bytes, &bytes_artifacts)
        .expect_err("bytes_per_leg 412 > 400 must fail");
    assert!(err.contains("measured, misses target"), "{err}");

    // Case 4: Below-scale run on FA-BENCH-06 (10_000 legs vs 10_000_000 stated) cannot activate.
    let (_, small_ledger) = build_benchmark_artifact_pair(
        &dir,
        "FA-ART-BENCH-SMALL",
        &ancestor_sha,
        5_000,
        10_000,
        &[5_000_000u64; 300],
        "check_results = [\"digest_equal_to_maintained_registers=pass\"]\n",
    );
    let small_artifacts = EvidenceArtifacts::from_text(&small_ledger).expect("parse small");
    let mut slo_small = base_slo.clone();
    let row06 = slo_small
        .rows
        .iter_mut()
        .find(|r| r.id == "FA-BENCH-06")
        .expect("FA-BENCH-06");
    row06.activated = true;
    row06.artifact = Some("FA-ART-BENCH-SMALL".into());
    let err = check_activated_slo_artifacts(&dir, &slo_small, &small_artifacts)
        .expect_err("below-scale run must fail activation");
    assert!(err.contains("reduced-scale"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}

/// Acceptance test for `fa-r8zg.50`: `registries/company_years.toml` declares
/// all 15 routine features and 5 full-year companies such that every unordered
/// pair (all 105 pairs) meets in at least one company year; dropping a feature
/// from a company or adding a new routine feature without covering its pairs
/// fails `CompanyYearsRegistry::parse` naming the exact missing pairs.
#[test]
fn every_pair_of_routine_features_meets_in_one_company_year() {
    let root = default_workspace_root();
    let text = fs::read_to_string(root.join("registries/company_years.toml"))
        .expect("read registries/company_years.toml");
    let reg = CompanyYearsRegistry::parse(&text)
        .expect("workspace company_years.toml must cover every feature pair");

    assert_eq!(reg.features.len(), 15, "expected 15 routine features");
    assert_eq!(reg.total_pairs(), 105, "expected C(15, 2) = 105 pairs");
    assert_eq!(reg.companies.len(), 5, "expected 5 company years");
    assert!(
        reg.missing_pairs().is_empty(),
        "expected zero uncovered pairs"
    );
    for company in &reg.companies {
        assert_eq!(
            company.features.len(),
            9,
            "company `{}` should exercise 9 routine features",
            company.id
        );
    }
    // A verdict lists the tests that ran, so an ignored year would prove nothing.
    let source = fs::read_to_string(root.join("crates/fa-cli/tests/operability.rs"))
        .expect("read crates/fa-cli/tests/operability.rs");
    for company in &reg.companies {
        let name = company
            .test_target
            .strip_prefix("fa-cli::operability::")
            .expect("a company year is a test of fa-cli's operability target");
        assert!(
            source.contains(&format!("#[test]\nfn {name}() {{")),
            "`{name}` must be a test that every full run executes"
        );
    }

    // Planted negative 1: remove `funds_and_grants` from `group`, breaking its
    // pairings with features that only `group` shares (e.g. `sales_tax`,
    // `prepaid_expense_schedule`, `intercompany`).
    let group_pos = text.find("id = \"group\"").expect("group block");
    let group_tail = &text[group_pos..];
    let mutated_tail = group_tail.replacen("\"funds_and_grants\", ", "", 1);
    assert_ne!(mutated_tail, group_tail, "must mutate group feature list");
    let broken_pair_text = format!("{}{}", &text[..group_pos], mutated_tail);
    let err = CompanyYearsRegistry::parse(&broken_pair_text)
        .expect_err("removing funds_and_grants from group must leave uncovered pairs");
    assert!(
        err.contains("(funds_and_grants, sales_tax)")
            && err.contains("(funds_and_grants, prepaid_expense_schedule)")
            && err.contains("(funds_and_grants, intercompany)"),
        "expected missing pair names in error, got: {err}"
    );

    // Planted negative 2: adding a new routine feature without covering all
    // pairs with existing features fails naming the uncovered pairs.
    let extra_feature = format!(
        "{text}\n[[feature]]\nid = \"lease_modifications\"\nlabel = \"lease modifications\"\ndescription = \"Planted 16th feature not added to enough companies.\"\n"
    );
    let err_new = CompanyYearsRegistry::parse(&extra_feature)
        .expect_err("new uncovered routine feature must fail pairwise check");
    assert!(
        err_new.contains("15 of 120 routine feature pair(s)")
            && err_new.contains("lease_modifications"),
        "expected uncovered count and feature name, got: {err_new}"
    );

    // Planted negative 3: citing an unknown feature ID fails naming it.
    let unknown_tail = group_tail.replacen(
        "\"rules_that_post_from_events\"",
        "\"undeclared_feature_xyz\"",
        1,
    );
    assert_ne!(unknown_tail, group_tail, "must mutate group feature id");
    let unknown_feat = format!("{}{}", &text[..group_pos], unknown_tail);
    let err_unk = CompanyYearsRegistry::parse(&unknown_feat)
        .expect_err("unknown feature id in company row must fail");
    assert!(
        err_unk.contains("undeclared_feature_xyz"),
        "expected unknown feature id in error, got: {err_unk}"
    );
}

/// A kernel site that stores an entry at an identity `fa-verify` has no rule
/// for would make honest evidence read as altered (fa-r8zg.29).
#[test]
fn every_stored_entry_identity_has_a_registered_rule_in_the_verifier() {
    let root = default_workspace_root();
    let class_text = fs::read_to_string(root.join("registries/entry_classes.toml")).unwrap();
    let classes = EntryClasses::parse(&class_text).unwrap();
    let payloads = ControlPayloads::parse(&classes, &class_text).unwrap();
    let text = fs::read_to_string(root.join("registries/object_schemas/entry.toml")).unwrap();
    let check =
        |text: &str| stored_identity::check_stored_identities(&root, text, &classes, &payloads);
    let sites = check(&text).expect("every stored entry identity is registered");
    assert!(sites >= 80, "only {sites} entry-writing sites were found");

    let row = |name: &str| {
        let start = text
            .find(&format!("[[stored_identity]]\nname = \"{name}\""))
            .unwrap_or_else(|| panic!("no row {name}"));
        let end = text[start + 1..]
            .find("\n[[")
            .map_or(text.len(), |at| start + 1 + at);
        start..end
    };
    // Without a row, the check names the kernel function that would be left
    // with no rule. A recurring occurrence is not listed: its writer takes
    // the identity from an admission step this check does not follow.
    for (name, function) in [
        ("resolution", "resolution_vid"),
        ("reversal", "reversal_vid"),
        ("replacement", "replacement_vid"),
        ("migration_entry", "migration_entry_vid"),
        ("period_creation", "creation_vid"),
        ("principal_metadata", "principal_generation_vid"),
        ("principal_key", "principal_key_vid"),
        ("principal_key_retirement", "principal_key_retirement_vid"),
        (
            "external_evidence_policy",
            "external_evidence_policy_slot_vid",
        ),
        ("witness_policy", "witness_policy_slot_vid"),
        ("bank_self_confirmation", "self_confirmation_slot_vid"),
        ("capability_issuance", "issuance_vid"),
        ("capability_revocation", "revocation_vid"),
        ("expiry_sweep_cursor", "sweep_cursor_vid"),
        ("reversal_sweep_cursor", "schedule_cursor_vid"),
        ("schedule_cancellation", "schedule_cancel_vid"),
        ("recurring_cancellation", "cancel_vid"),
        ("legal_hold_release", "release_vid"),
    ] {
        let mut pruned = text.clone();
        pruned.replace_range(row(name), "");
        let error = check(&pruned).expect_err(name);
        assert!(
            error.contains(&format!("`{function}`"))
                && error.contains("no [[stored_identity]] row"),
            "{name}: {error}"
        );
    }

    // A row the verifier does not implement, or the kernel does not use.
    let revocation = text[row("capability_revocation")].to_string();
    for (from, to, says) in [
        (
            "metadata/stored_identity.rs::control_identity",
            "metadata/stored_identity.rs::principal_metadata",
            "fa-verify has no implementation",
        ),
        (
            "metadata/stored_identity.rs::control_identity",
            "metadata/stored_identity.rs::absent",
            "names no function",
        ),
        (
            "capability-revocation:v1",
            "capability-revocation:v2",
            "does not use",
        ),
        ("\"raw\"", "\"loose\"", "neither `raw` nor `framed`"),
        (
            "class = \"PolicyControl\"",
            "class = \"NoSuchClass\"",
            "unregistered class",
        ),
    ] {
        assert!(revocation.contains(from), "{from}");
        let planted = text.replace(&revocation, &revocation.replace(from, to));
        let error = check(&planted).expect_err(to);
        assert!(error.contains(says), "{to}: {error}");
    }
}
