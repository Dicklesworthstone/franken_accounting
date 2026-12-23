//! fa-4psc slice 1 (plan §11.10, G3): the precision and recall of every
//! procedure an fa-gen scenario labels, measured over seeds `1..=seeds` of
//! all seven scenarios and pinned in registries/lantern_calibration.toml.
//!
//! A finding's cited entries are its flags; a corpus's labels name the
//! entries each procedure should cite. Over the fraud scenarios a flagged
//! labeled entry is a true positive, a flagged unlabeled one a false
//! positive and a missed labeled one a false negative; over the clean
//! retailer every flag counts toward the clean rate. Intervals are
//! fa-lantern's exact 95% Wilson bounds. The registry is the measurement: on
//! any drift this test fails and prints the regenerated rows.

use super::*;
use fa_gen::{GenConfig, ScenarioKind, generate};
use fa_lantern::conformal::wilson_interval_95_bps;
use fa_registry::evidence_artifacts::{
    ArtifactWitness, CalibrationWitness, EvidenceArtifacts, ProcedureConfusionWitness,
    verify_claim_artifact_cross_refs,
};
use fa_registry::g0::{EvidenceRegistry, Formats, OperationCosts, ProofLanes, SloRegistry};
use fa_registry::invariants::Invariants;
use fa_registry::lantern_calibration::{CalibrationRow, LanternCalibration};
use fa_registry::procedures::{Calibration, Procedures};

#[derive(Default)]
struct Tally {
    true_positives: u64,
    false_positives: u64,
    false_negatives: u64,
    clean_entries: u64,
    clean_flagged: u64,
}

fn count(n: usize) -> u64 {
    u64::try_from(n).expect("a corpus count fits u64")
}

fn row(id: &str, evidence: &str, t: &Tally) -> CalibrationRow {
    let precision = wilson_interval_95_bps(t.true_positives, t.true_positives + t.false_positives);
    let recall = wilson_interval_95_bps(t.true_positives, t.true_positives + t.false_negatives);
    let clean = wilson_interval_95_bps(t.clean_flagged, t.clean_entries);
    CalibrationRow {
        id: id.to_string(),
        evidence: evidence.to_string(),
        true_positives: t.true_positives,
        false_positives: t.false_positives,
        false_negatives: t.false_negatives,
        precision_bps: precision.point_estimate_bps,
        precision_lower_bps: precision.lower_bps,
        precision_upper_bps: precision.upper_bps,
        recall_bps: recall.point_estimate_bps,
        recall_lower_bps: recall.lower_bps,
        recall_upper_bps: recall.upper_bps,
        clean_entries: t.clean_entries,
        clean_flagged: t.clean_flagged,
        clean_rate_bps: clean.point_estimate_bps,
        clean_rate_upper_bps: clean.upper_bps,
    }
}

/// The rows as lantern_calibration.toml spells them.
fn render(rows: &[CalibrationRow]) -> String {
    let mut out = String::new();
    for r in rows {
        out.push_str(&format!(
            "\n[[procedure]]\nid = \"{}\"\nevidence = \"{}\"\ntrue_positives = {}\nfalse_positives = {}\nfalse_negatives = {}\nprecision_bps = {}\nprecision_lower_bps = {}\nprecision_upper_bps = {}\nrecall_bps = {}\nrecall_lower_bps = {}\nrecall_upper_bps = {}\nclean_entries = {}\nclean_flagged = {}\nclean_rate_bps = {}\nclean_rate_upper_bps = {}\n",
            r.id,
            r.evidence,
            r.true_positives,
            r.false_positives,
            r.false_negatives,
            r.precision_bps,
            r.precision_lower_bps,
            r.precision_upper_bps,
            r.recall_bps,
            r.recall_lower_bps,
            r.recall_upper_bps,
            r.clean_entries,
            r.clean_flagged,
            r.clean_rate_bps,
            r.clean_rate_upper_bps,
        ));
    }
    out
}

#[test]
fn labeled_procedures_measure_what_the_calibration_registry_pins() {
    let procedures = Procedures::embedded().expect("procedures.toml");
    let registry = LanternCalibration::embedded().expect("lantern_calibration.toml");
    let scale = usize::try_from(registry.scale).expect("scale fits usize");
    // The procedures some scenario labels: the population this measures.
    let mut labeled = BTreeSet::new();
    for scenario in ScenarioKind::ALL {
        for label in &generate(GenConfig::new(scenario, 1).with_scale(scale)).labels {
            labeled.extend(label.procedures.iter().cloned());
        }
    }
    let built: Vec<(String, Box<dyn Procedure>)> = labeled
        .iter()
        .map(|id| {
            let procedure = fa_lantern::catalog::build(
                id,
                Params::defaults(id).expect("registered defaults"),
                fa_lantern::catalog::Inputs::default(),
            )
            .unwrap_or_else(|error| panic!("{id}: {error}"));
            (id.clone(), procedure)
        })
        .collect();
    let mut tallies: BTreeMap<String, Tally> = BTreeMap::new();
    // The corpora this measures, for FA-ART-CAL-01's witness: each one's
    // scenario, seed and scale, and the vid of every entry it posted.
    let mut corpus_manifest = b"fa:lantern-calibration-corpora:v1".to_vec();
    let mut case_count = 0u64;
    for scenario in ScenarioKind::ALL {
        for seed in 1..=registry.seeds {
            let corpus = generate(GenConfig::new(scenario, seed).with_scale(scale));
            let (book, snapshot, posted_vids) = corpus_snapshot(&corpus);
            case_count += 1;
            let name = scenario.to_string();
            corpus_manifest.extend_from_slice(&count(name.len()).to_le_bytes());
            corpus_manifest.extend_from_slice(name.as_bytes());
            corpus_manifest.extend_from_slice(&seed.to_le_bytes());
            corpus_manifest.extend_from_slice(&registry.scale.to_le_bytes());
            corpus_manifest.extend_from_slice(&count(posted_vids.len()).to_le_bytes());
            for vid in &posted_vids {
                corpus_manifest.extend_from_slice(&vid.0.to_le_bytes());
            }
            for (id, procedure) in &built {
                let run = run_over(&snapshot, &book, procedure.as_ref())
                    .unwrap_or_else(|error| panic!("{scenario}/{seed}/{id}: {error}"));
                let flagged: BTreeSet<usize> = run
                    .findings
                    .iter()
                    .flat_map(|f| f.cites.iter())
                    .filter_map(|c| match c {
                        Cite::Entry(vid) => posted_vids.iter().position(|v| v == vid),
                        _ => None,
                    })
                    .collect();
                let tally = tallies.entry(id.clone()).or_default();
                if scenario == ScenarioKind::CleanRetailer {
                    tally.clean_entries += count(corpus.entries.len());
                    tally.clean_flagged += count(flagged.len());
                } else {
                    let planted = corpus.expected_entries_for_procedure(id);
                    tally.true_positives += count(planted.intersection(&flagged).count());
                    tally.false_positives += count(flagged.difference(&planted).count());
                    tally.false_negatives += count(planted.difference(&flagged).count());
                }
            }
        }
    }
    let measured: Vec<CalibrationRow> = tallies
        .iter()
        .map(|(id, tally)| {
            let evidence = &procedures.get(id).expect("a registered procedure").evidence;
            row(id, evidence, tally)
        })
        .collect();
    for r in &measured {
        println!(
            "calibration procedure={} seeds={} tp={} fp={} fn={} precision={}bps [{}, {}] recall={}bps [{}, {}] clean={}/{} (upper {}bps)",
            r.id,
            registry.seeds,
            r.true_positives,
            r.false_positives,
            r.false_negatives,
            r.precision_bps,
            r.precision_lower_bps,
            r.precision_upper_bps,
            r.recall_bps,
            r.recall_lower_bps,
            r.recall_upper_bps,
            r.clean_flagged,
            r.clean_entries,
            r.clean_rate_upper_bps,
        );
        // Not vacuous: every labeled procedure had planted entries to find
        // and a clean population to stay quiet on.
        assert!(
            r.true_positives + r.false_negatives > 0 && r.clean_entries > 0,
            "{}",
            r.id
        );
    }
    if measured != registry.rows {
        println!(
            "----- lantern_calibration.toml rows (measured) -----{}----- end -----",
            render(&measured)
        );
        panic!(
            "registries/lantern_calibration.toml does not pin this measurement; the measured rows are printed above. Review the change, then replace the file's rows with them (and set calibration = \"corpus\" for exactly these procedures)."
        );
    }

    // FA-ART-CAL-01, the work witness the registry and the scoreboard's G3-05
    // cite (fa-vtzt), recomputed from this measurement: the SHA-256 of the
    // corpus manifest above, the corpora counted, and each procedure's
    // confusion (a flag on the clean retailer is a false positive, and its
    // unflagged entries are the true negatives). It must equal the ledger
    // row, so a manifest this measurement did not produce fails here.
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let witness = CalibrationWitness {
        corpus_manifest_sha256: hex(&fa_docket::intake::sha256(&corpus_manifest)),
        case_count,
        per_procedure_confusion: measured
            .iter()
            .map(|r| ProcedureConfusionWitness {
                procedure: r.id.clone(),
                true_positives: r.true_positives,
                false_positives: r
                    .false_positives
                    .checked_add(r.clean_flagged)
                    .expect("a count"),
                false_negatives: r.false_negatives,
                true_negatives: r
                    .clean_entries
                    .checked_sub(r.clean_flagged)
                    .expect("flags are entries"),
            })
            .collect(),
    };
    println!(
        "FA-ART-CAL-01 witness:\ncorpus_manifest_sha256 = \"{}\"\ncase_count = {}",
        witness.corpus_manifest_sha256, witness.case_count
    );
    for p in &witness.per_procedure_confusion {
        println!(
            "\n[[per_procedure_confusion]]\nprocedure = \"{}\"\ntrue_positives = {}\nfalse_positives = {}\nfalse_negatives = {}\ntrue_negatives = {}",
            p.procedure, p.true_positives, p.false_positives, p.false_negatives, p.true_negatives
        );
    }
    let ledger = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");
    let artifact_id = registry
        .artifact
        .as_deref()
        .expect("lantern_calibration.toml cites its artifact");
    let artifact = ledger.get(artifact_id).expect("the cited artifact row");
    assert_eq!(
        artifact.witness,
        ArtifactWitness::Calibration(witness),
        "{artifact_id} is not what this measurement produced"
    );
}

#[test]
fn every_detector_has_measured_pr() {
    use fa_lantern::conformal::LabeledDetectorMetrics;
    use fa_registry::procedures::Calibration;

    let procedures = Procedures::embedded().expect("procedures.toml");
    let calibration = fa_lantern::catalog::calibration()
        .expect("every corpus-calibrated detector row matches exact 95% Wilson bounds");
    assert!(calibration.seeds >= fa_registry::lantern_calibration::MIN_SEEDS);
    assert!(!calibration.rows.is_empty());

    let corpus_procs: Vec<&str> = procedures
        .rows
        .iter()
        .filter(|p| p.calibration == Calibration::Corpus)
        .map(|p| p.id.as_str())
        .collect();
    assert_eq!(
        calibration.rows.len(),
        corpus_procs.len(),
        "every calibration=\"corpus\" procedure must have a measured precision/recall row"
    );
    for id in corpus_procs {
        let row = calibration
            .row(id)
            .unwrap_or_else(|| panic!("missing measured calibration row for {id}"));
        let tn = row
            .clean_entries
            .checked_sub(row.clean_flagged)
            .expect("clean flags <= clean entries");
        let metrics = LabeledDetectorMetrics::from_counts(
            row.true_positives,
            row.false_positives,
            tn,
            row.false_negatives,
        );
        assert_eq!(
            metrics.precision.point_estimate_bps, row.precision_bps,
            "{id}"
        );
        assert_eq!(metrics.precision.lower_bps, row.precision_lower_bps, "{id}");
        assert_eq!(metrics.precision.upper_bps, row.precision_upper_bps, "{id}");
        assert_eq!(metrics.recall.point_estimate_bps, row.recall_bps, "{id}");
        assert_eq!(metrics.recall.lower_bps, row.recall_lower_bps, "{id}");
        assert_eq!(metrics.recall.upper_bps, row.recall_upper_bps, "{id}");
        assert!(row.true_positives + row.false_negatives > 0, "{id}");
        assert!(row.clean_entries > 0, "{id}");
    }
}

#[test]
fn clean_corpus_fpr_within_conformal_bound() {
    use fa_lantern::conformal::{
        E_VALUE_SCALE, EValueCalibrator, EbhFindingInput, calibrate_detector_threshold,
        calibrate_findings_ebh, calibrate_split_conformal, conformal_e_value_scaled,
    };

    // 1. Clean retailer corpora across fresh seeds keep empirical clean FPR within
    //    the split-conformal marginal bound (500 bps = 5%) for every corpus procedure.
    let calibration = LanternCalibration::embedded().expect("lantern_calibration.toml");
    for row in &calibration.rows {
        assert!(
            row.clean_rate_bps <= 500 && row.clean_rate_upper_bps <= 500,
            "{} clean rate {}bps (upper {}bps) exceeded 500bps conformal budget",
            row.id,
            row.clean_rate_bps,
            row.clean_rate_upper_bps
        );
    }

    // 2. Realistic near-miss clean nonconformity distribution (heavy-tailed legitimate
    //    weekend/round/period-end scores 1..=99) calibrated at alpha=5% holds held-out
    //    clean FPR <= 5% while rejecting an uncalibrated low threshold.
    let clean_cal: Vec<i128> = (1..=99).collect();
    let bound = calibrate_split_conformal(&clean_cal, 500, 500).expect("split conformal");
    assert_eq!(bound.calibrated_threshold, 95);
    assert!(bound.marginal_fpr_bound_bps <= 500);

    let held_out_clean: Vec<i128> = (1..=100).collect();
    let flagged = held_out_clean
        .iter()
        .filter(|&&s| s > bound.calibrated_threshold)
        .count();
    let held_out_fpr_bps = (flagged * 10_000) / held_out_clean.len();
    assert!(
        held_out_fpr_bps <= usize::try_from(bound.marginal_fpr_bound_bps).unwrap(),
        "held-out clean FPR {held_out_fpr_bps}bps exceeded bound {}bps",
        bound.marginal_fpr_bound_bps
    );

    // Planted negative control: candidate strictly below conformal quantile is marked inadmissible,
    // and sufficient labeled anomalies allow the calibrated threshold to beat the pinned fallback
    // under the exact Wilson benefit interval.
    let mut labeled: Vec<(i128, bool)> = (1..=100).chain(1..=100).map(|s| (s, false)).collect();
    for fraud in 120..320 {
        labeled.push((fraud, true));
    }
    let epoch = [0x5A; 32];
    let card = calibrate_detector_threshold(
        "jet.round_amounts",
        "round_power",
        &clean_cal,
        &labeled,
        &[50, 95, 110],
        500,
        500,
        Some(epoch),
        epoch,
        VId(11),
    )
    .expect("detector threshold card");
    let low = card.candidates.iter().find(|c| c.threshold == 50).unwrap();
    assert!(
        !low.satisfies_conformal_bound,
        "uncalibrated threshold 50 must violate the conformal bound"
    );
    assert!(card.selected_threshold >= bound.calibrated_threshold);

    // With only 4 labeled anomalies, the Wilson benefit interval is too wide and must keep fallback.
    let mut tiny_labeled: Vec<(i128, bool)> = held_out_clean.iter().map(|&s| (s, false)).collect();
    for fraud in [120, 140, 180, 220] {
        tiny_labeled.push((fraud, true));
    }
    let wide_card = calibrate_detector_threshold(
        "jet.round_amounts",
        "round_power",
        &clean_cal,
        &tiny_labeled,
        &[50, 95, 110],
        500,
        500,
        Some(epoch),
        epoch,
        VId(11),
    )
    .expect("tiny labeled card");
    assert!(wide_card.decision_card.used_fallback());

    // 3. Multi-procedure e-BH FDR control over split-conformal Vovk-Wang e-values:
    //    all-clean run admits zero false discoveries, while planted extreme outliers
    //    plus correlated medium-strength signals are controlled at target FDR.
    let clean_e_inputs: Vec<EbhFindingInput> = [10, 40, 75, 90]
        .into_iter()
        .enumerate()
        .map(|(i, score)| EbhFindingInput {
            procedure_id: "jet.round_amounts".into(),
            finding_key: format!("clean-{i}"),
            e_value_scaled: conformal_e_value_scaled(
                &clean_cal,
                score,
                EValueCalibrator::VovkWangHalf,
            )
            .unwrap(),
        })
        .collect();
    let clean_ebh =
        calibrate_findings_ebh(&clean_e_inputs, 500, Some(epoch), epoch, VId(11)).unwrap();
    assert_eq!(clean_ebh.selected_rejection_count, 0);

    let mixed_inputs = vec![
        EbhFindingInput {
            procedure_id: "jet.round_amounts".into(),
            finding_key: "planted-1".into(),
            e_value_scaled: 500 * E_VALUE_SCALE,
        },
        EbhFindingInput {
            procedure_id: "jet.period_end_timing".into(),
            finding_key: "planted-2".into(),
            e_value_scaled: 25 * E_VALUE_SCALE,
        },
        EbhFindingInput {
            procedure_id: "jet.weekend".into(),
            finding_key: "clean-noise".into(),
            e_value_scaled: conformal_e_value_scaled(
                &clean_cal,
                50,
                EValueCalibrator::VovkWangHalf,
            )
            .unwrap(),
        },
    ];
    let mixed_ebh =
        calibrate_findings_ebh(&mixed_inputs, 1_000, Some(epoch), epoch, VId(11)).unwrap();
    assert_eq!(mixed_ebh.ebh_rejection_count, 2);
    assert_eq!(mixed_ebh.bonferroni_fallback_rejection_count, 1);
    assert_eq!(mixed_ebh.selected_rejection_count, 2);
    assert!(mixed_ebh.outcomes[0].rejected);
    assert!(mixed_ebh.outcomes[1].rejected);
    assert!(!mixed_ebh.outcomes[2].rejected);
}

#[test]
fn planted_label_requires_artifact() {
    let procedures = Procedures::embedded().expect("procedures.toml");
    let calibration = LanternCalibration::embedded().expect("lantern_calibration.toml");
    let ledger = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");

    // Positive: lantern_calibration.toml binds a live calibration artifact in evidence_artifacts.toml,
    // and the embedded cross-reference validator passes cleanly.
    let op_costs = OperationCosts::embedded().expect("operation_costs.toml");
    let slo = SloRegistry::embedded(&op_costs).expect("slo.toml");
    let invariants = Invariants::embedded().expect("invariants.toml");
    let lanes = ProofLanes::embedded(&invariants).expect("proof_lanes.toml");
    let formats = Formats::embedded().expect("formats.toml");
    let evidence = EvidenceRegistry::embedded().expect("evidence.toml");
    verify_claim_artifact_cross_refs(
        &ledger,
        &slo,
        &invariants,
        &lanes,
        &formats,
        &evidence,
        &procedures,
        &calibration,
    )
    .expect("embedded claim/artifact cross-references must pass");

    let artifact_id = calibration
        .artifact
        .as_deref()
        .expect("lantern_calibration.toml must cite its artifact");
    let artifact = ledger
        .get(artifact_id)
        .unwrap_or_else(|| panic!("missing calibration artifact {artifact_id}"));
    assert!(matches!(artifact.witness, ArtifactWitness::Calibration(_)));

    // Planted negative 1: dropping a calibration="corpus" procedure row must refuse.
    let raw = include_str!("../../../../registries/lantern_calibration.toml");
    let first_row = raw
        .find("[[procedure]]")
        .expect("at least one [[procedure]] row");
    let second_row = raw[first_row + 13..]
        .find("[[procedure]]")
        .map(|offset| first_row + 13 + offset)
        .expect("at least two [[procedure]] rows");
    let missing_one = format!("{}{}", &raw[..first_row], &raw[second_row..]);
    let err = LanternCalibration::from_text(&missing_one, &procedures)
        .expect_err("omitting a corpus-calibrated procedure must fail");
    assert!(
        err.to_string().contains("no row measures it"),
        "unexpected error: {err}"
    );

    // Planted negative 2a: a procedure marked calibration="planted" without a
    // calibration artifact must fail registry-check cross-reference validation.
    let last_calibrated_id = calibration
        .rows
        .last()
        .map(|row| row.id.as_str())
        .expect("at least one calibrated row");
    let mut planted_without_artifact = procedures.clone();
    let planted_row = planted_without_artifact
        .rows
        .iter_mut()
        .find(|p| p.calibration == Calibration::Uncalibrated && p.id.as_str() > last_calibrated_id)
        .expect("at least one uncalibrated procedure sorting after the last calibrated row");
    let planted_id = planted_row.id.clone();
    let planted_evid = planted_row.evidence.clone();
    planted_row.calibration = Calibration::Planted;
    planted_row.artifact = None;
    let err = verify_claim_artifact_cross_refs(
        &ledger,
        &slo,
        &invariants,
        &lanes,
        &formats,
        &evidence,
        &planted_without_artifact,
        &calibration,
    )
    .expect_err("calibration=\"planted\" without an artifact must fail registry-check");
    assert!(
        err.to_string().contains("cites no calibration"),
        "unexpected error: {err}"
    );

    // Planted negative 2b: even citing an existing calibration artifact fails if
    // the artifact has no confusion counts (TP + FN >= 1) for that procedure.
    let mut planted_without_confusion = planted_without_artifact.clone();
    planted_without_confusion
        .rows
        .iter_mut()
        .find(|p| p.id == planted_id)
        .expect("planted row")
        .artifact = Some(artifact_id.to_string());
    let err = verify_claim_artifact_cross_refs(
        &ledger,
        &slo,
        &invariants,
        &lanes,
        &formats,
        &evidence,
        &planted_without_confusion,
        &calibration,
    )
    .expect_err(
        "calibration=\"planted\" citing an artifact without its confusion counts must fail",
    );
    assert!(
        err.to_string().contains("missing confusion counts"),
        "unexpected error: {err}"
    );

    // Planted negative 2c: claiming a calibration="planted" procedure in
    // lantern_calibration.toml must also refuse.
    let bogus_planted = format!(
        "{raw}\n[[procedure]]\nid = \"{planted_id}\"\nevidence = \"{planted_evid}\"\ntrue_positives = 10\nfalse_positives = 0\nfalse_negatives = 0\nprecision_bps = 10000\nprecision_lower_bps = 7225\nprecision_upper_bps = 10000\nrecall_bps = 10000\nrecall_lower_bps = 7225\nrecall_upper_bps = 10000\nclean_entries = 100\nclean_flagged = 0\nclean_rate_bps = 0\nclean_rate_upper_bps = 370\n"
    );
    let err = LanternCalibration::from_text(&bogus_planted, &planted_without_artifact)
        .expect_err("a planted-only procedure must not be admitted as corpus-calibrated");
    assert!(
        err.to_string()
            .contains("does not say calibration = \"corpus\""),
        "unexpected error: {err}"
    );

    // Planted negative 3: fewer than 30 seeds must refuse.
    let too_few_seeds = raw.replacen("seeds = 30", "seeds = 10", 1);
    let err = LanternCalibration::from_text(&too_few_seeds, &procedures)
        .expect_err("fewer than 30 seeds must fail");
    assert!(err.to_string().contains("at least 30 seeds"), "{err}");

    // Planted negative 4: mismatched evidence id must refuse.
    let wrong_evid = raw.replacen("FA-EVID-L11", "FA-EVID-L99", 1);
    assert!(
        LanternCalibration::from_text(&wrong_evid, &procedures).is_err(),
        "mismatched FA-EVID id must fail"
    );
}

#[test]
fn every_registered_procedure_is_measured_exempt_with_a_reason_or_shown_as_uncalibrated() {
    use fa_lantern::CalibrationStatus;
    use fa_registry::lantern_calibration::{CalibrationDisposition, ExemptionCategory};

    let procedures = Procedures::embedded().expect("procedures.toml");
    let calibration = LanternCalibration::embedded().expect("lantern_calibration.toml");
    calibration
        .verify_all_procedures_accounted_for(&procedures)
        .expect("every registered procedure must be accounted for");

    // Walk EVERY registered procedure (never pre-filtering to `calibration == "corpus"`).
    let mut measured_count = 0usize;
    let mut exempt_count = 0usize;
    let mut uncalibrated_count = 0usize;
    for proc_row in &procedures.rows {
        let disp = calibration.disposition(&proc_row.id).unwrap_or_else(|| {
            panic!(
                "procedure `{}` missing from lantern_calibration.toml",
                proc_row.id
            )
        });
        let runtime_status = CalibrationStatus::for_procedure(&proc_row.id, None);
        match disp {
            CalibrationDisposition::Measured(row) => {
                measured_count += 1;
                assert_eq!(proc_row.calibration, Calibration::Corpus, "{}", proc_row.id);
                assert!(
                    row.true_positives + row.false_negatives > 0,
                    "{}",
                    proc_row.id
                );
                assert!(row.clean_entries > 0, "{}", proc_row.id);
                assert!(
                    matches!(runtime_status, CalibrationStatus::MeasuredSynthetic { .. }),
                    "{}: expected MeasuredSynthetic runtime status, got {runtime_status:?}",
                    proc_row.id
                );
            }
            CalibrationDisposition::Exempt(ex) => {
                exempt_count += 1;
                assert!(
                    !ex.reason.trim().is_empty(),
                    "{}: empty exempt reason",
                    proc_row.id
                );
                assert!(
                    matches!(
                        ex.category,
                        ExemptionCategory::InvariantReconciliation
                            | ExemptionCategory::CertifiedComputation
                            | ExemptionCategory::DeterministicListing
                    ),
                    "{}",
                    proc_row.id
                );
                assert!(
                    matches!(runtime_status, CalibrationStatus::Exempt { .. }),
                    "{}: expected Exempt runtime status, got {runtime_status:?}",
                    proc_row.id
                );
                assert!(
                    runtime_status.human_line().contains("exempt"),
                    "{}: exempt human line must disclose exemption",
                    proc_row.id
                );
            }
            CalibrationDisposition::Uncalibrated(u) => {
                uncalibrated_count += 1;
                assert_eq!(
                    proc_row.calibration,
                    Calibration::Uncalibrated,
                    "{}",
                    proc_row.id
                );
                assert!(
                    u.owner_bead.starts_with("fa-") && u.owner_bead.len() > 3,
                    "{}: invalid owner_bead `{}`",
                    proc_row.id,
                    u.owner_bead
                );
                assert!(
                    !u.reason.trim().is_empty(),
                    "{}: empty uncalibrated reason",
                    proc_row.id
                );
                assert_eq!(
                    runtime_status,
                    CalibrationStatus::Uncalibrated,
                    "{}: uncalibrated detector must surface CalibrationStatus::Uncalibrated",
                    proc_row.id
                );
                assert!(
                    runtime_status
                        .human_line()
                        .to_ascii_lowercase()
                        .contains("uncalibrated"),
                    "{}: uncalibrated human line must say uncalibrated",
                    proc_row.id
                );
            }
        }
    }
    assert_eq!(
        measured_count + exempt_count + uncalibrated_count,
        procedures.rows.len(),
        "total partition must equal all registered procedures"
    );
    assert!(measured_count >= 12);
    assert!(exempt_count > 0);
    assert!(uncalibrated_count > 0);

    // Live execution proof: running real uncalibrated procedures (e.g. benford.first_digit and
    // payroll.ghost) over a book snapshot surfaces CalibrationStatus::Uncalibrated on the run.
    let corpus = generate(GenConfig::new(ScenarioKind::CleanRetailer, 1));
    let (book, snapshot, _vids) = corpus_snapshot(&corpus);
    for uncal_id in ["benford.first_digit", "payroll.ghost"] {
        let proc_impl = fa_lantern::catalog::build(
            uncal_id,
            Params::defaults(uncal_id).expect("registered defaults"),
            fa_lantern::catalog::Inputs::default(),
        )
        .unwrap_or_else(|e| panic!("build {uncal_id}: {e}"));
        let run = run_over(&snapshot, &book, proc_impl.as_ref())
            .unwrap_or_else(|e| panic!("run {uncal_id}: {e}"));
        assert_eq!(
            run.calibration,
            CalibrationStatus::Uncalibrated,
            "{uncal_id} run result must show uncalibrated"
        );
        assert!(
            run.calibration
                .human_line()
                .to_ascii_lowercase()
                .contains("uncalibrated"),
            "{uncal_id} human disclosure must say uncalibrated"
        );
    }

    // Planted negatives: dropping an entry, omitting a reason, omitting an owner bead, or
    // assigning a procedure to two dispositions must ALL be refused.
    let raw = include_str!("../../../../registries/lantern_calibration.toml");

    // Negative 1: dropping an [[uncalibrated]] row breaks totality.
    let drop_start = raw
        .find("[[uncalibrated]]\nid = \"payroll.ghost\"")
        .expect("payroll.ghost row");
    let drop_end = raw[drop_start + 16..]
        .find("\n[[uncalibrated]]")
        .map(|o| drop_start + 16 + o)
        .unwrap_or(raw.len());
    let missing_uncal = format!("{}{}", &raw[..drop_start], &raw[drop_end..]);
    let err = LanternCalibration::from_text(&missing_uncal, &procedures)
        .expect_err("dropping an uncalibrated procedure must fail totality");
    assert!(
        err.to_string().contains("not accounted for"),
        "unexpected error: {err}"
    );

    // Negative 2: an [[exempt]] row with an empty reason is refused.
    let empty_reason = raw.replacen(
        "reason = \"Deterministic as-of inventory aging bucket schedule; exact date bucketing with no binary anomaly score.\"",
        "reason = \"\"",
        1,
    );
    let err = LanternCalibration::from_text(&empty_reason, &procedures)
        .expect_err("exempt row with empty reason must fail");
    assert!(err.to_string().contains("non-empty reason"), "{err}");

    // Negative 3: an [[uncalibrated]] row without a valid owner_bead is refused.
    let empty_owner = raw.replacen("owner_bead = \"fa-r8zg.41\"", "owner_bead = \"\"", 1);
    let err = LanternCalibration::from_text(&empty_owner, &procedures)
        .expect_err("uncalibrated row without owner_bead must fail");
    assert!(err.to_string().contains("owner_bead"), "{err}");

    // Negative 4: a procedure appearing in both [[exempt]] and [[uncalibrated]] is refused.
    let duplicate_disp = format!(
        "{raw}\n[[uncalibrated]]\nid = \"trace.fifo\"\nowner_bead = \"fa-4psc\"\nreason = \"duplicate test\"\n"
    );
    let err = LanternCalibration::from_text(&duplicate_disp, &procedures)
        .expect_err("duplicate disposition across exempt and uncalibrated must fail");
    assert!(
        err.to_string()
            .contains("multiple calibration dispositions")
            || err.to_string().contains("strictly ascending"),
        "unexpected error: {err}"
    );
}

#[test]
fn near_miss_corpus_precision_is_published_beside_the_easy_corpus() {
    use fa_gen::{NearMissKind, generate_near_miss_ordinary_book};
    use fa_lantern::NearMissVsEasyRow;

    const COMPARISON_SEEDS: u64 = 5;
    let registry = LanternCalibration::embedded().expect("lantern_calibration.toml");
    let scale = usize::try_from(registry.scale).expect("scale fits usize");

    // 1. Verify the near-miss ordinary book contains all six required realistic
    //    ordinary-business near misses with zero fraud labels.
    let probe_nm = generate_near_miss_ordinary_book(1, scale);
    assert!(probe_nm.corpus.labels.is_empty());
    let observed_kinds: BTreeSet<NearMissKind> =
        probe_nm.near_misses.iter().map(|m| m.kind).collect();
    let expected_kinds: BTreeSet<NearMissKind> = NearMissKind::ALL.into_iter().collect();
    assert_eq!(
        observed_kinds, expected_kinds,
        "near-miss ordinary book must cover all six required near-miss families"
    );

    // 2. Build every corpus-measured procedure at its registered defaults.
    let built: Vec<(String, Box<dyn Procedure>)> = registry
        .rows
        .iter()
        .map(|r| {
            let p = fa_lantern::catalog::build(
                &r.id,
                Params::defaults(&r.id).expect("registered defaults"),
                fa_lantern::catalog::Inputs::default(),
            )
            .unwrap_or_else(|e| panic!("build {}: {e}", r.id));
            (r.id.clone(), p)
        })
        .collect();

    #[derive(Default)]
    struct PairTally {
        tp: u64,
        fp_fraud: u64,
        easy_clean_flagged: u64,
        easy_clean_entries: u64,
        nm_clean_flagged: u64,
        nm_clean_entries: u64,
    }
    let mut tallies: BTreeMap<String, PairTally> = BTreeMap::new();

    for seed in 1..=COMPARISON_SEEDS {
        // Measure fraud scenarios + sterile CleanRetailer (easy corpus).
        for scenario in ScenarioKind::ALL {
            let corpus = generate(GenConfig::new(scenario, seed).with_scale(scale));
            let (book, snapshot, posted_vids) = corpus_snapshot(&corpus);
            for (id, procedure) in &built {
                let run = run_over(&snapshot, &book, procedure.as_ref())
                    .unwrap_or_else(|e| panic!("{scenario}/{seed}/{id}: {e}"));
                let flagged: BTreeSet<usize> = run
                    .findings
                    .iter()
                    .flat_map(|f| f.cites.iter())
                    .filter_map(|c| match c {
                        Cite::Entry(vid) => posted_vids.iter().position(|v| v == vid),
                        _ => None,
                    })
                    .collect();
                let t = tallies.entry(id.clone()).or_default();
                if scenario == ScenarioKind::CleanRetailer {
                    t.easy_clean_entries += count(corpus.entries.len());
                    t.easy_clean_flagged += count(flagged.len());
                } else {
                    let planted = corpus.expected_entries_for_procedure(id);
                    t.tp += count(planted.intersection(&flagged).count());
                    t.fp_fraud += count(flagged.difference(&planted).count());
                }
            }
        }

        // Measure the ordinary near-miss book (every flag is a false positive because
        // there is zero planted fraud).
        let nm = generate_near_miss_ordinary_book(seed, scale);
        let (nm_book, nm_snapshot, nm_vids) = corpus_snapshot(&nm.corpus);
        for (id, procedure) in &built {
            let run = run_over(&nm_snapshot, &nm_book, procedure.as_ref())
                .unwrap_or_else(|e| panic!("near-miss/{seed}/{id}: {e}"));
            let flagged: BTreeSet<usize> = run
                .findings
                .iter()
                .flat_map(|f| f.cites.iter())
                .filter_map(|c| match c {
                    Cite::Entry(vid) => nm_vids.iter().position(|v| v == vid),
                    _ => None,
                })
                .collect();
            let t = tallies.entry(id.clone()).or_default();
            t.nm_clean_entries += count(nm.corpus.entries.len());
            t.nm_clean_flagged += count(flagged.len());
        }

        // Also confirm payroll.ghost (fa-r8zg.41) does not emit High-severity fraud
        // findings on the ordinary equal-salaries near miss.
        let ghost = fa_lantern::catalog::build(
            "payroll.ghost",
            Params::defaults("payroll.ghost").expect("defaults"),
            fa_lantern::catalog::Inputs::default(),
        )
        .expect("build payroll.ghost");
        let ghost_run =
            run_over(&nm_snapshot, &nm_book, ghost.as_ref()).expect("run payroll.ghost");
        let high_equal_salary_flags: Vec<_> = ghost_run
            .findings
            .iter()
            .filter(|f| {
                f.severity == Severity::High
                    && (f.narrative.contains("EMP-SAL-01") || f.narrative.contains("EMP-SAL-02"))
            })
            .collect();
        assert!(
            high_equal_salary_flags.is_empty(),
            "payroll.ghost must not flag distinct equal-salary employees as High severity: {high_equal_salary_flags:?}"
        );
    }

    let comparison_rows: Vec<NearMissVsEasyRow> = tallies
        .into_iter()
        .map(|(id, t)| {
            NearMissVsEasyRow::from_counts(
                id,
                t.tp,
                t.fp_fraud,
                t.easy_clean_flagged,
                t.easy_clean_entries,
                t.nm_clean_flagged,
                t.nm_clean_entries,
            )
        })
        .collect();
    assert_eq!(comparison_rows.len(), registry.rows.len());

    let table = NearMissVsEasyRow::render_table(&comparison_rows);
    println!("----- easy vs near-miss precision ({COMPARISON_SEEDS} seeds) -----\n{table}");

    // Every corpus-measured procedure must appear in the published side-by-side table.
    for row in &comparison_rows {
        assert!(
            table.contains(&row.procedure_id),
            "missing {}",
            row.procedure_id
        );
        assert_eq!(
            row.easy_clean_flagged, 0,
            "{}: sterile easy clean retailer must stay at 0 flags",
            row.procedure_id
        );
        assert_eq!(
            row.easy_precision.point_estimate_bps, 10_000,
            "{}",
            row.procedure_id
        );
        assert!(
            row.near_miss_clean_entries > row.easy_clean_entries,
            "{}",
            row.procedure_id
        );
    }

    // The near-miss corpus must genuinely challenge the detectors where real books
    // have ordinary near misses: monthly round rents (`jet.round_amounts`), equal
    // salaries (`duplicates.same_same_same`, `duplicates.same_same_different`),
    // seasonal quarter-end/weekend peaks (`jet.period_end_timing`, `jet.weekend`),
    // and cancellation refunds (`graph.round_trips`).
    for expected_challenged in [
        "jet.round_amounts",
        "jet.period_end_timing",
        "jet.weekend",
        "duplicates.same_same_same",
        "duplicates.same_same_different",
        "graph.round_trips",
    ] {
        let row = comparison_rows
            .iter()
            .find(|r| r.procedure_id == expected_challenged)
            .unwrap_or_else(|| panic!("missing row for {expected_challenged}"));
        assert!(
            row.near_miss_clean_flagged > 0,
            "{expected_challenged} must record ordinary-book near-miss false positives"
        );
        assert!(
            row.near_miss_precision.point_estimate_bps < row.easy_precision.point_estimate_bps,
            "{expected_challenged}: near-miss precision ({}bps) must drop below sterile easy precision ({}bps)",
            row.near_miss_precision.point_estimate_bps,
            row.easy_precision.point_estimate_bps
        );
    }
}
