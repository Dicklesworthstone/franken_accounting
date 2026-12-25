//! Split-conformal false-positive calibration, exact integer Wilson confidence
//! intervals, and threshold decision cards for Lantern detectors
//! (plan §11.9 claim typing, G3 measured precision/recall; bead `fa-dh9g`).
//!
//! Constitutional guarantees:
//! - `#![forbid(unsafe_code)]`
//! - No floating-point types or operations anywhere (`f32`/`f64` forbidden).
//! - Every statistical bound (conformal quantile index, empirical FPR, precision,
//!   recall, and 95% Wilson confidence intervals) is computed in exact integer
//!   arithmetic (`i128` / `u128` / `u128::isqrt`).
//! - Every detector threshold decision emits a replayable [`fa_policy::DecisionCard`]
//!   (`DecisionKind::LanternThreshold`) with claim class [`Claim::Statistical`]
//!   and a conservative deterministic pinned fallback.

use fa_model::{DecodeError, EncodeError, Reader, Writer};
use fa_policy::{
    BenefitInterval, CitedThresholdCard, DecisionCandidate, DecisionCard, DecisionFeature,
    DecisionKind, ThresholdCitationError, evaluate_decision,
};
use fa_registry::lantern_calibration::LanternCalibration;
use fa_registry::procedures::{Claim, Procedures};
use fgdb_crypto::Hasher;
use fgdb_types::VId;

use fa_money::wide::U256;

use crate::{LanternError, Params, Snapshot};

pub const THRESHOLD_CARD_FORMAT: &[u8] = b"fa:threshold-card:v1";
const THRESHOLD_CARD_DIGEST_DOMAIN: &[u8] = b"fa:threshold-card-digest:v1";

pub const MEASURED_SYNTHETIC_NO_CLAIM: &str = "Measured on synthetic fa-gen corpora only; these precision and recall rates estimate no false-positive rate on live books and hold by the generator's construction.";
pub const EXCHANGEABILITY_STATEMENT: &str = "Split-conformal guarantee assumes exchangeability: calibration entries must resemble the tested entries and must not overlap the tested population.";

/// Honest calibration status reported on every procedure run (`fa-r8zg.20` item 4, `fa-4psc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CalibrationStatus {
    /// No calibration measurement or split-conformal card backs this run; findings are leads only.
    Uncalibrated,
    /// Precision/recall over fraud labels do not apply (exact invariant reconciliation,
    /// certified computation, or deterministic listing) with a registered reason.
    Exempt { category: String, reason: String },
    /// Precision/recall were measured on synthetic `fa-gen` corpora (`registries/lantern_calibration.toml`),
    /// which is NOT a live-book split-conformal false-positive guarantee.
    MeasuredSynthetic {
        precision_bps: u32,
        precision_lower_bps: u32,
        precision_upper_bps: u32,
        recall_bps: u32,
        recall_lower_bps: u32,
        recall_upper_bps: u32,
        no_claim: String,
    },
    /// Threshold was selected from a retained, disjoint split-conformal [`RetainedThresholdCard`].
    SplitConformal {
        alpha_bps: u32,
        sample_size: u64,
        card_digest: [u8; 32],
        exchangeability: String,
    },
}

impl CalibrationStatus {
    /// Derive the honest calibration status for `procedure_id` at its default
    /// parameters, given an optional cited split-conformal threshold card.
    /// Synthetic error-seeding power (`fa-r8zg.42`) never changes this status.
    #[must_use]
    pub fn for_procedure(procedure_id: &str, cited: Option<&CitedThresholdCard>) -> Self {
        let Ok(procs) = Procedures::embedded() else {
            return Self::Uncalibrated;
        };
        let Some(row) = procs.get(procedure_id) else {
            return Self::Uncalibrated;
        };
        let defaults = Params::for_version(procedure_id, Some(row.version))
            .map(|p| p.values())
            .unwrap_or_default();
        Self::for_procedure_with_params(procedure_id, row.version, &defaults, cited)
    }

    /// Derive the honest calibration status for one specific procedure run
    /// `(procedure_id, version, parameters)`. Synthetic precision/recall from
    /// `registries/lantern_calibration.toml` applies ONLY when both `version`
    /// and every parameter value match the calibrated default run; overridden
    /// parameters or older uncalibrated versions are honestly reported as
    /// [`Self::Uncalibrated`].
    #[must_use]
    pub fn for_procedure_with_params(
        procedure_id: &str,
        version: u16,
        parameters: &[(String, i128)],
        cited: Option<&CitedThresholdCard>,
    ) -> Self {
        if let Some(card) = cited {
            return Self::SplitConformal {
                alpha_bps: card.alpha_bps,
                sample_size: card.sample_size,
                card_digest: card.card_digest,
                exchangeability: EXCHANGEABILITY_STATEMENT.to_string(),
            };
        }
        if let Ok(cal) = LanternCalibration::embedded() {
            if let Some(row) = cal.row(procedure_id) {
                let matches_calibrated = Procedures::embedded()
                    .ok()
                    .and_then(|p| p.get(procedure_id).map(|r| r.version))
                    .is_some_and(|latest| latest == version)
                    && Params::for_version(procedure_id, Some(version))
                        .ok()
                        .is_some_and(|defaults| defaults.values() == parameters);
                if matches_calibrated {
                    return Self::MeasuredSynthetic {
                        precision_bps: row.precision_bps,
                        precision_lower_bps: row.precision_lower_bps,
                        precision_upper_bps: row.precision_upper_bps,
                        recall_bps: row.recall_bps,
                        recall_lower_bps: row.recall_lower_bps,
                        recall_upper_bps: row.recall_upper_bps,
                        no_claim: MEASURED_SYNTHETIC_NO_CLAIM.to_string(),
                    };
                }
                return Self::Uncalibrated;
            }
            if let Some(ex) = cal.exemption(procedure_id) {
                return Self::Exempt {
                    category: ex.category.as_str().to_string(),
                    reason: ex.reason.clone(),
                };
            }
        }
        Self::Uncalibrated
    }

    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Uncalibrated => "uncalibrated",
            Self::Exempt { .. } => "exempt",
            Self::MeasuredSynthetic { .. } => "measured_synthetic",
            Self::SplitConformal { .. } => "split_conformal",
        }
    }

    /// Plain one-line human disclosure printed on CLI runs and working papers.
    #[must_use]
    pub fn human_line(&self) -> String {
        match self {
            Self::Uncalibrated => {
                "Calibration: uncalibrated (investigative lead only; no false-positive bound)"
                    .to_string()
            }
            Self::Exempt { category, reason } => {
                format!("Calibration: exempt ({category}) — {reason}")
            }
            Self::MeasuredSynthetic {
                precision_bps,
                precision_lower_bps,
                precision_upper_bps,
                recall_bps,
                recall_lower_bps,
                recall_upper_bps,
                no_claim,
            } => format!(
                "Calibration: measured_synthetic (precision {}.{:02}% [{}.{:02}%..{}.{:02}%], recall {}.{:02}% [{}.{:02}%..{}.{:02}%]) — {no_claim}",
                precision_bps / 100,
                precision_bps % 100,
                precision_lower_bps / 100,
                precision_lower_bps % 100,
                precision_upper_bps / 100,
                precision_upper_bps % 100,
                recall_bps / 100,
                recall_bps % 100,
                recall_lower_bps / 100,
                recall_lower_bps % 100,
                recall_upper_bps / 100,
                recall_upper_bps % 100,
            ),
            Self::SplitConformal {
                alpha_bps,
                sample_size,
                card_digest,
                exchangeability,
            } => {
                let mut hex = String::with_capacity(16);
                for b in &card_digest[..8] {
                    use std::fmt::Write;
                    let _ = write!(hex, "{b:02x}");
                }
                format!(
                    "Calibration: split_conformal (alpha = {}.{:02}%, n = {sample_size}, card = {hex}...) — {exchangeability}",
                    alpha_bps / 100,
                    alpha_bps % 100,
                )
            }
        }
    }
}

/// Retained, canonical split-conformal calibration artifact bound by a procedure
/// run via `--threshold-card` (`fa-r8zg.20` items 1, 2, 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedThresholdCard {
    pub procedure_id: String,
    pub procedure_version: u16,
    pub parameter_name: String,
    pub selected_threshold: i128,
    pub alpha_bps: u32,
    pub delta_bps: u32,
    pub sample_size: u64,
    /// Sorted clean nonconformity scores so `fa-verify` can independently recompute
    /// the split-conformal quantile without shared constants.
    pub clean_scores: Vec<i128>,
    /// Sorted entry digests of the calibration corpus so overlap against the
    /// tested snapshot is refused before execution.
    pub calibration_entries: Vec<[u8; 32]>,
    /// Labeled evaluation confusion counts `[tp, fp, tn, fn]` at `selected_threshold`
    /// so `decode` and `fa-verify` can independently recompute the Wilson benefit
    /// interval and analytic score without trusting constants.
    pub selected_counts: [u64; 4],
    /// Labeled evaluation confusion counts `[tp, fp, tn, fn]` at the procedure's
    /// pinned fallback threshold.
    pub fallback_counts: [u64; 4],
    pub analytic_score: i128,
    pub expected_benefit_interval: BenefitInterval,
    pub exchangeability: String,
}

impl RetainedThresholdCard {
    /// Build a canonical retained card from a computed [`DetectorThresholdCard`].
    pub fn from_card(
        card: &DetectorThresholdCard,
        procedure_version: u16,
        mut clean_scores: Vec<i128>,
        mut calibration_entries: Vec<[u8; 32]>,
    ) -> Self {
        clean_scores.sort_unstable();
        calibration_entries.sort_unstable();
        calibration_entries.dedup();
        let selected_threshold = card.conformal_bound.calibrated_threshold;
        let selected_metrics = card
            .candidates
            .iter()
            .find(|c| c.threshold == selected_threshold)
            .map(|c| c.metrics)
            .unwrap_or(card.selected_metrics);
        let (analytic_score, expected_benefit_interval) =
            benefit_interval_vs_fallback(&selected_metrics, &card.fallback_metrics);
        Self {
            procedure_id: card.procedure_id.clone(),
            procedure_version,
            parameter_name: card.parameter_name.clone(),
            selected_threshold,
            alpha_bps: card.conformal_bound.target_alpha_bps,
            delta_bps: card.conformal_bound.delta_bps,
            sample_size: card.conformal_bound.calibration_n as u64,
            clean_scores,
            calibration_entries,
            selected_counts: [
                selected_metrics.true_positives,
                selected_metrics.false_positives,
                selected_metrics.true_negatives,
                selected_metrics.false_negatives,
            ],
            fallback_counts: [
                card.fallback_metrics.true_positives,
                card.fallback_metrics.false_positives,
                card.fallback_metrics.true_negatives,
                card.fallback_metrics.false_negatives,
            ],
            analytic_score,
            expected_benefit_interval,
            exchangeability: EXCHANGEABILITY_STATEMENT.to_string(),
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.bytes(THRESHOLD_CARD_FORMAT)
            .str(&self.procedure_id)
            .u16(self.procedure_version)
            .str(&self.parameter_name)
            .i128(self.selected_threshold)
            .u32(self.alpha_bps)
            .u32(self.delta_bps)
            .u64(self.sample_size)
            .list(&self.clean_scores, |w, &s| {
                w.i128(s);
            })
            .list(&self.calibration_entries, |w, d| {
                w.fixed(d);
            });
        for c in self.selected_counts {
            w.u64(c);
        }
        for c in self.fallback_counts {
            w.u64(c);
        }
        w.i128(self.analytic_score)
            .i64(self.expected_benefit_interval.lower_bps)
            .i64(self.expected_benefit_interval.upper_bps)
            .str(&self.exchangeability);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.bytes(64, "threshold_card.format")? != THRESHOLD_CARD_FORMAT {
            return Err(r.invalid("threshold_card.format"));
        }
        let procedure_id = r.str(128, "threshold_card.procedure")?.to_string();
        let procedure_version = r.u16("threshold_card.version")?;
        let parameter_name = r.str(128, "threshold_card.parameter")?.to_string();
        let selected_threshold = r.i128("threshold_card.threshold")?;
        let alpha_bps = r.u32("threshold_card.alpha_bps")?;
        let delta_bps = r.u32("threshold_card.delta_bps")?;
        let sample_size = r.u64("threshold_card.sample_size")?;
        let clean_scores = r.list(1_000_000, "threshold_card.clean_scores", |r| {
            r.i128("threshold_card.score")
        })?;
        let calibration_entries = r.list(1_000_000, "threshold_card.entries", |r| {
            r.fixed::<32>("threshold_card.entry")
        })?;
        let selected_counts = [
            r.u64("threshold_card.selected_tp")?,
            r.u64("threshold_card.selected_fp")?,
            r.u64("threshold_card.selected_tn")?,
            r.u64("threshold_card.selected_fn")?,
        ];
        let fallback_counts = [
            r.u64("threshold_card.fallback_tp")?,
            r.u64("threshold_card.fallback_fp")?,
            r.u64("threshold_card.fallback_tn")?,
            r.u64("threshold_card.fallback_fn")?,
        ];
        let analytic_score = r.i128("threshold_card.analytic_score")?;
        let lower_bps = r.i64("threshold_card.benefit_lower_bps")?;
        let upper_bps = r.i64("threshold_card.benefit_upper_bps")?;
        let exchangeability = r.str(1024, "threshold_card.exchangeability")?.to_string();
        if sample_size == 0 || clean_scores.len() as u64 != sample_size {
            return Err(r.invalid("threshold_card.sample_size"));
        }
        if !clean_scores.windows(2).all(|w| w[0] <= w[1]) {
            return Err(r.invalid("threshold_card.clean_scores"));
        }
        if calibration_entries.len() as u64 != sample_size
            || !calibration_entries.windows(2).all(|w| w[0] < w[1])
        {
            return Err(r.invalid("threshold_card.entries"));
        }
        if alpha_bps == 0 || alpha_bps >= 10_000 || delta_bps == 0 || delta_bps >= 10_000 {
            return Err(r.invalid("threshold_card.alpha_bps"));
        }
        let recomputed = calibrate_split_conformal(&clean_scores, alpha_bps, delta_bps)
            .map_err(|_| r.invalid("threshold_card.conformal"))?;
        if selected_threshold != recomputed.calibrated_threshold {
            return Err(r.invalid("threshold_card.threshold"));
        }
        let selected_metrics = LabeledDetectorMetrics::from_counts(
            selected_counts[0],
            selected_counts[1],
            selected_counts[2],
            selected_counts[3],
        );
        let fallback_metrics = LabeledDetectorMetrics::from_counts(
            fallback_counts[0],
            fallback_counts[1],
            fallback_counts[2],
            fallback_counts[3],
        );
        let (recomputed_score, recomputed_interval) =
            benefit_interval_vs_fallback(&selected_metrics, &fallback_metrics);
        if analytic_score != recomputed_score
            || lower_bps != recomputed_interval.lower_bps
            || upper_bps != recomputed_interval.upper_bps
        {
            return Err(r.invalid("threshold_card.benefit"));
        }
        r.finish()?;
        Ok(Self {
            procedure_id,
            procedure_version,
            parameter_name,
            selected_threshold,
            alpha_bps,
            delta_bps,
            sample_size,
            clean_scores,
            calibration_entries,
            selected_counts,
            fallback_counts,
            analytic_score,
            expected_benefit_interval: BenefitInterval {
                lower_bps,
                upper_bps,
            },
            exchangeability,
        })
    }

    pub fn digest(&self) -> Result<[u8; 32], EncodeError> {
        let bytes = self.canonical_bytes()?;
        let mut h = Hasher::new();
        h.update(THRESHOLD_CARD_DIGEST_DOMAIN);
        h.update(&bytes);
        Ok(h.finalize().0)
    }

    /// Validate that the card's calibration corpus size, unique sorted entry
    /// list, split-conformal quantile, analytic score, and Wilson benefit
    /// interval all agree with its retained scores and counts (`fa-r8zg.20`).
    pub fn validate_conformal_integrity(&self) -> Result<(), ThresholdCitationError> {
        if self.sample_size == 0 || self.clean_scores.len() as u64 != self.sample_size {
            return Err(ThresholdCitationError::NonPositiveSampleSize);
        }
        if self.alpha_bps == 0
            || self.alpha_bps >= 10_000
            || self.delta_bps == 0
            || self.delta_bps >= 10_000
        {
            return Err(ThresholdCitationError::InvalidAlphaBps(self.alpha_bps));
        }
        if self.calibration_entries.len() as u64 != self.sample_size
            || !self.calibration_entries.windows(2).all(|w| w[0] < w[1])
        {
            return Err(ThresholdCitationError::IncompleteCalibrationEntries {
                expected: self.sample_size,
                actual: self.calibration_entries.len(),
            });
        }
        let recomputed =
            calibrate_split_conformal(&self.clean_scores, self.alpha_bps, self.delta_bps)
                .map_err(|_| ThresholdCitationError::InvalidAlphaBps(self.alpha_bps))?;
        if self.selected_threshold != recomputed.calibrated_threshold {
            return Err(ThresholdCitationError::ConformalThresholdMismatch {
                declared: self.selected_threshold,
                recomputed: recomputed.calibrated_threshold,
            });
        }
        let selected_metrics = LabeledDetectorMetrics::from_counts(
            self.selected_counts[0],
            self.selected_counts[1],
            self.selected_counts[2],
            self.selected_counts[3],
        );
        let fallback_metrics = LabeledDetectorMetrics::from_counts(
            self.fallback_counts[0],
            self.fallback_counts[1],
            self.fallback_counts[2],
            self.fallback_counts[3],
        );
        let (recomputed_score, recomputed_interval) =
            benefit_interval_vs_fallback(&selected_metrics, &fallback_metrics);
        if self.analytic_score != recomputed_score
            || self.expected_benefit_interval != recomputed_interval
        {
            return Err(ThresholdCitationError::ConformalThresholdMismatch {
                declared: self.analytic_score,
                recomputed: recomputed_score,
            });
        }
        Ok(())
    }

    /// Refuse a run of `procedure` over `snapshot` if the card fails its
    /// integrity checks or if a calibration entry is also tested
    /// (`fa-r8zg.20` items 2 & 5).
    pub fn check_disjoint_from_snapshot(
        &self,
        procedure: &str,
        snapshot: &Snapshot,
    ) -> Result<(), LanternError> {
        self.validate_conformal_integrity()
            .map_err(|error| LanternError::Parameter {
                procedure: procedure.into(),
                name: "threshold_card".into(),
                message: error.to_string(),
            })?;
        let shared = snapshot.entries.iter().find(|entry| {
            self.calibration_entries
                .binary_search(&entry.entry.entry_digest)
                .is_ok()
        });
        shared.map_or(Ok(()), |entry| {
            Err(LanternError::CalibrationOverlap {
                procedure: procedure.into(),
                parameter: self.parameter_name.clone(),
                entry: entry.vid,
            })
        })
    }

    /// Convert to the policy layer's [`CitedThresholdCard`] binding its digest.
    pub fn to_cited(&self) -> Result<CitedThresholdCard, LanternError> {
        let card_digest = self.digest()?;
        Ok(CitedThresholdCard {
            procedure: self.procedure_id.clone(),
            version: self.procedure_version,
            parameter: self.parameter_name.clone(),
            threshold: self.selected_threshold,
            alpha_bps: self.alpha_bps,
            sample_size: self.sample_size,
            analytic_score: self.analytic_score,
            expected_benefit_interval: self.expected_benefit_interval,
            card_digest,
        })
    }
}

/// Scale for basis-point probabilities and intervals (`10_000 == 100.00%`).
pub const BPS_SCALE: i128 = 10_000;

/// Fixed scale for exact integer e-values (`10_000 == e-value 1.0000`).
pub const E_VALUE_SCALE: u128 = 10_000;

/// Valid p-to-e calibrator converting a finite-sample split-conformal p-value
/// $p = \frac{1 + |\{s \in \text{clean}: s \ge x\}|}{n + 1}$ into a conservative
/// non-negative e-value ($\mathbb{E}_{H_0}[E] \le 1$) in exact integer arithmetic
/// (`fa-4psc`, plan §11.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EValueCalibrator {
    /// Shafer / Vovk-Wang calibrator $E(p) = \frac{1}{2\sqrt{p}}$, floored to the
    /// exact integer multiple of `1 / E_VALUE_SCALE` so $\mathbb{E}_{H_0}[E] \le 1$
    /// holds unconditionally even after integer truncation.
    VovkWangHalf,
    /// All-or-nothing step calibrator $E(p) = \mathbf{1}[p \le \alpha] / \alpha$,
    /// floored to `1 / E_VALUE_SCALE` at `alpha_bps` ($1 \dots 9999$).
    Threshold { alpha_bps: u32 },
}

/// Convert a candidate nonconformity `score` against `clean_scores` into a valid
/// finite-sample split-conformal e-value at fixed scale [`E_VALUE_SCALE`].
pub fn conformal_e_value_scaled(
    clean_scores: &[i128],
    score: i128,
    calibrator: EValueCalibrator,
) -> Result<u128, LanternError> {
    if clean_scores.is_empty() {
        return Err(LanternError::Parameter {
            procedure: "lantern.ebh".into(),
            name: "clean_scores".into(),
            message: "calibration corpus must contain at least one clean item".into(),
        });
    }
    let overflow = || LanternError::Overflow("conformal e-value");
    let n = u128::try_from(clean_scores.len()).map_err(|_| overflow())?;
    let n_plus_1 = n.checked_add(1).ok_or_else(overflow)?;
    let ge_count = u128::try_from(clean_scores.iter().filter(|&&s| s >= score).count())
        .map_err(|_| overflow())?;
    let c_plus_1 = ge_count.checked_add(1).ok_or_else(overflow)?;

    match calibrator {
        EValueCalibrator::VovkWangHalf => {
            // Exact integer floor of (E_VALUE_SCALE / 2) * sqrt((n + 1) / (c + 1))
            // = isqrt(floor(25_000_000 * (n + 1) / (c + 1))).
            let half_scale = E_VALUE_SCALE.checked_div(2).ok_or_else(overflow)?;
            let half_scale_sq = half_scale.checked_mul(half_scale).ok_or_else(overflow)?;
            let numer = U256::from_product(half_scale_sq, n_plus_1);
            let denom = U256::from_u128(c_plus_1);
            let (quot, _) = numer.checked_div_rem(denom).ok_or_else(overflow)?;
            Ok(quot.isqrt())
        }
        EValueCalibrator::Threshold { alpha_bps } => {
            if alpha_bps == 0 || alpha_bps >= 10_000 {
                return Err(LanternError::Parameter {
                    procedure: "lantern.ebh".into(),
                    name: "alpha_bps".into(),
                    message: "alpha_bps must lie in 1..=9999".into(),
                });
            }
            // Exact cross-multiplied test: (c + 1) / (n + 1) <= alpha_bps / 10_000.
            let lhs = U256::from_product(c_plus_1, 10_000);
            let rhs = U256::from_product(u128::from(alpha_bps), n_plus_1);
            if lhs <= rhs {
                let scaled_one = E_VALUE_SCALE.checked_mul(10_000).ok_or_else(overflow)?;
                scaled_one
                    .checked_div(u128::from(alpha_bps))
                    .ok_or_else(overflow)
            } else {
                Ok(0)
            }
        }
    }
}

/// One hypothesis entering an e-BH multi-procedure findings run (`fa-4psc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EbhFindingInput {
    pub procedure_id: String,
    pub finding_key: String,
    /// Non-negative e-value scaled by [`E_VALUE_SCALE`] (`10_000 == 1.0000`).
    pub e_value_scaled: u128,
}

/// Ranked outcome of one hypothesis under Wang & Ramdas (2022) e-BH FDR control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EbhFindingOutcome {
    pub procedure_id: String,
    pub finding_key: String,
    pub e_value_scaled: u128,
    /// 1-based descending rank among all $m$ hypotheses (deterministic tie-break
    /// by ascending `(procedure_id, finding_key)`).
    pub rank_1based: usize,
    /// Exact minimum `e_value_scaled` needed to satisfy the rank-$k$ step-up
    /// threshold $\lceil m \cdot 10\,000^2 / (k \cdot \alpha_{\text{bps}}) \rceil$.
    pub threshold_e_scaled: u128,
    /// Whether this finding is admitted as an FDR-controlled discovery under the
    /// active decision card (step-up when policy epoch matches, Bonferroni
    /// conservative fallback otherwise).
    pub rejected: bool,
}

/// Replayable multi-procedure e-BH FDR decision card (`fa-4psc`, plan §11.10).
///
/// Wang & Ramdas (2022) guarantees $\mathrm{FDR} \le \alpha$ under **arbitrary
/// dependence** among the e-values (essential when correlated Lantern detectors
/// evaluate the same journal). Claim class is strictly [`Claim::Statistical`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EbhFindingsCard {
    pub target_fdr_bps: u32,
    pub claim_class: Claim,
    pub hypothesis_count: usize,
    pub ebh_rejection_count: usize,
    pub bonferroni_fallback_rejection_count: usize,
    pub selected_rejection_count: usize,
    pub outcomes: Vec<EbhFindingOutcome>,
    pub decision_card: DecisionCard,
    pub decision_card_digest: [u8; 32],
}

/// Run exact integer e-BH FDR control at level `target_fdr_bps` ($1 \dots 9999$)
/// across a multi-procedure findings set, emitting a replayable [`DecisionCard`]
/// (`DecisionKind::LanternThreshold`, [`Claim::Statistical`]) whose conservative
/// pinned fallback is e-Bonferroni ($e_i \ge m / \alpha$, controlling FWER $\le \alpha$).
pub fn calibrate_findings_ebh(
    hypotheses: &[EbhFindingInput],
    target_fdr_bps: u32,
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
    subject: VId,
) -> Result<EbhFindingsCard, LanternError> {
    if hypotheses.is_empty() {
        return Err(LanternError::Parameter {
            procedure: "lantern.ebh".into(),
            name: "hypotheses".into(),
            message: "e-BH requires at least one hypothesis".into(),
        });
    }
    if target_fdr_bps == 0 || target_fdr_bps >= 10_000 {
        return Err(LanternError::Parameter {
            procedure: "lantern.ebh".into(),
            name: "target_fdr_bps".into(),
            message: "target_fdr_bps must lie in 1..=9999".into(),
        });
    }
    for item in hypotheses {
        if item.procedure_id.trim().is_empty() {
            return Err(LanternError::Parameter {
                procedure: "lantern.ebh".into(),
                name: "procedure_id".into(),
                message: "hypothesis procedure_id must be non-empty".into(),
            });
        }
        if item.finding_key.trim().is_empty() {
            return Err(LanternError::Parameter {
                procedure: item.procedure_id.clone(),
                name: "finding_key".into(),
                message: "hypothesis finding_key must be non-empty".into(),
            });
        }
    }

    let overflow = || LanternError::Overflow("e-BH FDR threshold");
    let mut ranked: Vec<&EbhFindingInput> = hypotheses.iter().collect();
    ranked.sort_by(|a, b| {
        b.e_value_scaled
            .cmp(&a.e_value_scaled)
            .then_with(|| a.procedure_id.cmp(&b.procedure_id))
            .then_with(|| a.finding_key.cmp(&b.finding_key))
    });

    let m = ranked.len();
    let m_u128 = u128::try_from(m).map_err(|_| overflow())?;
    let scale_sq = E_VALUE_SCALE.checked_mul(10_000).ok_or_else(overflow)?;
    let rhs = U256::from_product(m_u128, scale_sq);
    let alpha = u128::from(target_fdr_bps);

    let mut ebh_rejection_count = 0usize;
    let mut bonferroni_fallback_rejection_count = 0usize;
    let mut thresholds = Vec::with_capacity(m);

    for (idx, item) in ranked.iter().enumerate() {
        let rank_1based = idx.checked_add(1).ok_or_else(overflow)?;
        let k_u128 = u128::try_from(rank_1based).map_err(|_| overflow())?;
        let k_alpha = k_u128.checked_mul(alpha).ok_or_else(overflow)?;
        let lhs = U256::from_product(item.e_value_scaled, k_alpha);
        if lhs >= rhs {
            ebh_rejection_count = rank_1based;
        }
        let bonf_lhs = U256::from_product(item.e_value_scaled, alpha);
        if bonf_lhs >= rhs {
            bonferroni_fallback_rejection_count = bonferroni_fallback_rejection_count
                .checked_add(1)
                .ok_or_else(overflow)?;
        }
        let (q, rem) = rhs
            .checked_div_rem(U256::from_u128(k_alpha))
            .ok_or_else(overflow)?;
        let threshold_q = q.to_u128().ok_or_else(overflow)?;
        let threshold_e_scaled = if rem.is_zero() {
            threshold_q
        } else {
            threshold_q.checked_add(1).ok_or_else(overflow)?
        };
        thresholds.push(threshold_e_scaled);
    }

    let mut state_hasher = Hasher::new();
    state_hasher.update(b"fa:lantern:ebh-state:v1");
    state_hasher.update(&subject.0.to_le_bytes());
    state_hasher.update(&target_fdr_bps.to_le_bytes());
    state_hasher.update(&(u64::try_from(m).map_err(|_| overflow())?).to_le_bytes());
    for item in &ranked {
        let p_len = u64::try_from(item.procedure_id.len()).map_err(|_| overflow())?;
        let k_len = u64::try_from(item.finding_key.len()).map_err(|_| overflow())?;
        state_hasher.update(&p_len.to_le_bytes());
        state_hasher.update(item.procedure_id.as_bytes());
        state_hasher.update(&k_len.to_le_bytes());
        state_hasher.update(item.finding_key.as_bytes());
        state_hasher.update(&item.e_value_scaled.to_le_bytes());
    }
    let state_space_digest = state_hasher.finalize().0;

    let bonf_param = i128::try_from(bonferroni_fallback_rejection_count).map_err(|_| overflow())?;
    let ebh_param = i128::try_from(ebh_rejection_count).map_err(|_| overflow())?;
    let extra_discoveries = ebh_rejection_count.saturating_sub(bonferroni_fallback_rejection_count);
    let ebh_utility = if extra_discoveries > 0 {
        i128::try_from(extra_discoveries)
            .ok()
            .and_then(|d| d.checked_mul(100))
            .and_then(|s| s.checked_add(100))
            .ok_or_else(overflow)?
    } else {
        100
    };

    let card_candidates = vec![
        DecisionCandidate {
            action: "ebh.bonferroni_fallback".into(),
            parameter: bonf_param,
            analytic_score: 100,
        },
        DecisionCandidate {
            action: "ebh.step_up".into(),
            parameter: ebh_param,
            analytic_score: ebh_utility,
        },
    ];

    let features = vec![
        DecisionFeature {
            name: "hypothesis_count".into(),
            value: i128::try_from(m).map_err(|_| overflow())?,
            advisory: false,
        },
        DecisionFeature {
            name: "target_fdr_bps".into(),
            value: i128::from(target_fdr_bps),
            advisory: false,
        },
        DecisionFeature {
            name: "ebh_rejection_count".into(),
            value: i128::try_from(ebh_rejection_count).map_err(|_| overflow())?,
            advisory: false,
        },
        DecisionFeature {
            name: "bonferroni_fallback_rejection_count".into(),
            value: i128::try_from(bonferroni_fallback_rejection_count).map_err(|_| overflow())?,
            advisory: false,
        },
    ];

    let decision_card = evaluate_decision(
        policy_epoch,
        enforced_policy_epoch,
        DecisionKind::LanternThreshold,
        state_space_digest.to_vec(),
        card_candidates,
        features,
        BenefitInterval {
            lower_bps: 100,
            upper_bps: 600,
        },
    );
    let decision_card_digest = decision_card.digest()?;
    let selected_rejection_count = if decision_card.used_fallback() {
        bonferroni_fallback_rejection_count
    } else {
        ebh_rejection_count
    };

    let mut outcomes = Vec::with_capacity(m);
    for ((idx, item), threshold_e_scaled) in ranked.into_iter().enumerate().zip(thresholds) {
        let rank_1based = idx.checked_add(1).ok_or_else(overflow)?;
        outcomes.push(EbhFindingOutcome {
            procedure_id: item.procedure_id.clone(),
            finding_key: item.finding_key.clone(),
            e_value_scaled: item.e_value_scaled,
            rank_1based,
            threshold_e_scaled,
            rejected: rank_1based <= selected_rejection_count,
        });
    }

    Ok(EbhFindingsCard {
        target_fdr_bps,
        claim_class: Claim::Statistical,
        hypothesis_count: m,
        ebh_rejection_count,
        bonferroni_fallback_rejection_count,
        selected_rejection_count,
        outcomes,
        decision_card,
        decision_card_digest,
    })
}

/// Finite-sample split-conformal calibration result over clean nonconformity scores.
///
/// Under exchangeability of calibration scores $S_1, \dots, S_n$ and a fresh clean
/// test item $S_{n+1}$, the split-conformal quantile $\hat{q}_{1-\alpha} = S_{(k)}$
/// at order statistic
/// $$k = \lceil (n + 1)(1 - \alpha) \rceil$$
/// satisfies the exact finite-sample marginal false-positive guarantee:
/// $$\mathbb{P}(S_{n+1} > \hat{q}_{1-\alpha}) \le \alpha.$$
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitConformalBound {
    /// Number of clean calibration items $n$.
    pub calibration_n: usize,
    /// Target miscoverage $\alpha$ in basis points ($1 \dots 9999$, e.g. $500 = 5.00\%$).
    pub target_alpha_bps: u32,
    /// Confidence parameter $\delta$ in basis points for conditional coverage concentration.
    pub delta_bps: u32,
    /// 1-based order-statistic index $k = \lceil (n + 1)(1 - \alpha) \rceil$.
    pub quantile_rank_1based: usize,
    /// Calibrated threshold $\hat{q}_{1-\alpha}$ (or `i128::MAX` when $(n+1)(1-\alpha) > n$).
    pub calibrated_threshold: i128,
    /// Upper bound on marginal false-positive rate in basis points:
    /// $\lfloor 10000 \cdot (n + 1 - k) / (n + 1) \rfloor$.
    pub marginal_fpr_bound_bps: u32,
    /// Empirical false-positive rate on the calibration sample at `calibrated_threshold` (bps).
    pub empirical_clean_fpr_bps: u32,
}

/// Compute the exact finite-sample split-conformal quantile and false-positive
/// guarantee over `clean_scores` at target miscoverage `target_alpha_bps` ($1 \dots 9999$).
pub fn calibrate_split_conformal(
    clean_scores: &[i128],
    target_alpha_bps: u32,
    delta_bps: u32,
) -> Result<SplitConformalBound, LanternError> {
    if clean_scores.is_empty() {
        return Err(LanternError::Parameter {
            procedure: "lantern.conformal".into(),
            name: "clean_scores".into(),
            message: "calibration corpus must contain at least one clean item".into(),
        });
    }
    if target_alpha_bps == 0 || target_alpha_bps >= 10_000 {
        return Err(LanternError::Parameter {
            procedure: "lantern.conformal".into(),
            name: "target_alpha_bps".into(),
            message: "target_alpha_bps must lie in 1..=9999".into(),
        });
    }
    if delta_bps == 0 || delta_bps >= 10_000 {
        return Err(LanternError::Parameter {
            procedure: "lantern.conformal".into(),
            name: "delta_bps".into(),
            message: "delta_bps must lie in 1..=9999".into(),
        });
    }

    let mut sorted = clean_scores.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();

    let overflow = || LanternError::Overflow("conformal quantile");
    let n_plus_1 = u128::try_from(n)
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or_else(overflow)?;
    let num = 10_000u128
        .checked_sub(u128::from(target_alpha_bps))
        .and_then(|one_minus_alpha| n_plus_1.checked_mul(one_minus_alpha))
        .ok_or_else(overflow)?;
    let k = usize::try_from(num.div_ceil(10_000)).map_err(|_| overflow())?;

    let (quantile_rank_1based, calibrated_threshold, marginal_fpr_bound_bps) = if k == 0 {
        (1, sorted[0], target_alpha_bps)
    } else if k <= n {
        let thresh = sorted[k - 1];
        let tail = n_plus_1
            .checked_sub(u128::try_from(k).map_err(|_| overflow())?)
            .ok_or_else(overflow)?;
        let bound_bps = tail
            .checked_mul(10_000)
            .and_then(|scaled| scaled.checked_div(n_plus_1))
            .and_then(|bps| u32::try_from(bps).ok())
            .ok_or_else(overflow)?;
        (k, thresh, bound_bps)
    } else {
        (n + 1, i128::MAX, 0)
    };

    let clean_flagged = sorted.iter().filter(|&&s| s > calibrated_threshold).count() as u128;
    let empirical_clean_fpr_bps = clean_flagged
        .checked_mul(10_000)
        .and_then(|scaled| scaled.checked_div(u128::try_from(n).ok()?))
        .and_then(|bps| u32::try_from(bps).ok())
        .ok_or_else(overflow)?;

    Ok(SplitConformalBound {
        calibration_n: n,
        target_alpha_bps,
        delta_bps,
        quantile_rank_1based,
        calibrated_threshold,
        marginal_fpr_bound_bps,
        empirical_clean_fpr_bps,
    })
}

/// Exact integer Wilson score 95% confidence interval (`z = 1.96 = 196/100`)
/// in basis points ($0 \dots 10_000$).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WilsonIntervalBps {
    pub successes: u64,
    pub trials: u64,
    pub point_estimate_bps: u32,
    pub lower_bps: u32,
    pub upper_bps: u32,
}

/// Compute the 95% Wilson score confidence interval (`z = 196 / 100`) in basis
/// points ($0 \dots 10_000$) using exact integer arithmetic: the products are
/// exact 256-bit values, so every pair of `u64` counts has its interval.
#[must_use]
pub fn wilson_interval_95_bps(successes: u64, trials: u64) -> WilsonIntervalBps {
    // The interval that claims nothing: never narrower than the truth.
    let vacuous = WilsonIntervalBps {
        successes,
        trials,
        point_estimate_bps: 0,
        lower_bps: 0,
        upper_bps: 10_000,
    };
    if trials == 0 {
        return WilsonIntervalBps {
            successes: 0,
            trials: 0,
            ..vacuous
        };
    }
    // With k <= n < 2^64 every intermediate is below 2^210, so each checked
    // step below succeeds; were one ever to fail, the vacuous interval is the
    // answer, never a narrower one.
    wilson_exact(successes, trials).unwrap_or(vacuous)
}

/// The Wilson interval of `successes` out of `trials > 0`, every product in
/// exact 256-bit arithmetic (fa-4aym: the u128 form overflowed, and so
/// panicked, beyond about 3 * 10^11 trials).
fn wilson_exact(successes: u64, trials: u64) -> Option<WilsonIntervalBps> {
    let k = u128::from(successes.min(trials));
    let n = u128::from(trials);
    let quotient = |num: U256, den: U256| -> Option<u128> { num.checked_div_rem(den)?.0.to_u128() };
    let point = quotient(U256::from_product(k, 10_000), U256::from_u128(n))?;
    // denom = n (10_000 n + 38_416)
    let denom = U256::from_product(n, n.checked_mul(10_000)?.checked_add(38_416)?);
    // center = 10_000 n (10_000 k + 19_208)
    let center = U256::from_product(
        n.checked_mul(10_000)?,
        k.checked_mul(10_000)?.checked_add(19_208)?,
    );
    // radicand = n (40_000 k (n - k) + 38_416 n)
    let radicand = U256::from_product(k.checked_mul(40_000)?, n.checked_sub(k)?)
        .checked_add(U256::from_product(38_416, n))?
        .checked_mul_u128(n)?;
    // half = 10_000 * 98 * sqrt(radicand), z/2 = 98/100 scaled by 10_000.
    let half = U256::from_product(980_000, radicand.isqrt());
    let lower = match center.checked_sub(half) {
        Some(below) => quotient(below, denom)?,
        None => 0,
    };
    let (upper, rest) = center.checked_add(half)?.checked_div_rem(denom)?;
    let upper = upper.to_u128()?;
    let upper = if rest.is_zero() {
        upper
    } else {
        upper.checked_add(1)?
    };
    let point = u32::try_from(point).ok()?;
    let lower = u32::try_from(lower).ok()?;
    let upper = u32::try_from(upper.min(10_000)).ok()?;
    Some(WilsonIntervalBps {
        successes,
        trials,
        point_estimate_bps: point,
        lower_bps: lower.min(point),
        upper_bps: upper.max(point),
    })
}

/// Precision and recall evaluation with 95% Wilson confidence intervals on a
/// labeled corpus (`fa-gen`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LabeledDetectorMetrics {
    pub true_positives: u64,
    pub false_positives: u64,
    pub true_negatives: u64,
    pub false_negatives: u64,
    pub precision: WilsonIntervalBps,
    pub recall: WilsonIntervalBps,
    pub clean_fpr: WilsonIntervalBps,
}

impl LabeledDetectorMetrics {
    /// Compute precision, recall, and clean FPR with 95% Wilson confidence intervals.
    #[must_use]
    pub fn from_counts(
        true_positives: u64,
        false_positives: u64,
        true_negatives: u64,
        false_negatives: u64,
    ) -> Self {
        let interval = |successes: u64, failures: u64| match successes.checked_add(failures) {
            Some(trials) => wilson_interval_95_bps(successes, trials),
            None => WilsonIntervalBps {
                successes,
                trials: u64::MAX,
                point_estimate_bps: 0,
                lower_bps: 0,
                upper_bps: 10_000,
            },
        };
        let precision = interval(true_positives, false_positives);
        let recall = interval(true_positives, false_negatives);
        let clean_fpr = interval(false_positives, true_negatives);
        Self {
            true_positives,
            false_positives,
            true_negatives,
            false_negatives,
            precision,
            recall,
            clean_fpr,
        }
    }
}

/// A candidate threshold evaluated on clean calibration scores and labeled fraud items.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdCandidateEvaluation {
    pub threshold: i128,
    pub metrics: LabeledDetectorMetrics,
    pub satisfies_conformal_bound: bool,
}

/// Compute the analytic score and conservative 95% Wilson benefit interval for
/// a candidate threshold relative to the pinned fallback (`fa-r8zg.20`):
///
/// - Point benefit (Youden's J difference, bps):
///   `benefit = (recall_t - fpr_t) - (recall_f - fpr_f)`.
/// - Conservative interval from the 95% Wilson bounds already computed on each rate:
///   `lower = (recall_t.lower - fpr_t.upper) - (recall_f.upper - fpr_f.lower)`
///   `upper = (recall_t.upper - fpr_t.lower) - (recall_f.lower - fpr_f.upper)`.
/// - Analytic score against `registry_default`'s baseline of `100`: `0` when the
///   candidate catches zero anomalies (`recall_t == 0`) or has `benefit <= 0`,
///   and `100 + benefit` otherwise (no artificial floor).
#[must_use]
pub fn benefit_interval_vs_fallback(
    candidate: &LabeledDetectorMetrics,
    fallback: &LabeledDetectorMetrics,
) -> (i128, BenefitInterval) {
    let cand_j = i64::from(candidate.recall.point_estimate_bps)
        - i64::from(candidate.clean_fpr.point_estimate_bps);
    let fb_j = i64::from(fallback.recall.point_estimate_bps)
        - i64::from(fallback.clean_fpr.point_estimate_bps);
    let benefit_bps = cand_j - fb_j;

    let lower_bps = (i64::from(candidate.recall.lower_bps)
        - i64::from(candidate.clean_fpr.upper_bps))
        - (i64::from(fallback.recall.upper_bps) - i64::from(fallback.clean_fpr.lower_bps));
    let upper_bps = (i64::from(candidate.recall.upper_bps)
        - i64::from(candidate.clean_fpr.lower_bps))
        - (i64::from(fallback.recall.lower_bps) - i64::from(fallback.clean_fpr.upper_bps));

    let analytic_score = if candidate.recall.point_estimate_bps == 0 || benefit_bps <= 0 {
        0
    } else {
        i128::from(100i64 + benefit_bps)
    };

    (
        analytic_score,
        BenefitInterval {
            lower_bps,
            upper_bps,
        },
    )
}

/// Calibrated detector threshold decision card with conformal guarantee and
/// Wilson precision/recall intervals (bead `fa-dh9g`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectorThresholdCard {
    pub procedure_id: String,
    pub parameter_name: String,
    pub claim_class: Claim,
    pub pinned_fallback_threshold: i128,
    pub selected_threshold: i128,
    pub conformal_bound: SplitConformalBound,
    pub selected_metrics: LabeledDetectorMetrics,
    pub fallback_metrics: LabeledDetectorMetrics,
    pub candidates: Vec<ThresholdCandidateEvaluation>,
    pub decision_card: DecisionCard,
    pub decision_card_digest: [u8; 32],
}

/// Calibrate a thresholded detector on clean nonconformity scores and labeled
/// fraud scenario items `(score, is_planted_anomaly)`, producing a replayable
/// [`DetectorThresholdCard`] with claim class [`Claim::Statistical`].
#[allow(clippy::too_many_arguments)]
pub fn calibrate_detector_threshold(
    procedure_id: &str,
    parameter_name: &str,
    clean_calibration_scores: &[i128],
    labeled_eval_items: &[(i128, bool)],
    candidate_thresholds: &[i128],
    target_alpha_bps: u32,
    delta_bps: u32,
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
    subject: VId,
) -> Result<DetectorThresholdCard, LanternError> {
    let defaults = Params::defaults(procedure_id)?;
    let pinned_fallback_threshold = defaults.get(parameter_name)?;

    let conformal_bound =
        calibrate_split_conformal(clean_calibration_scores, target_alpha_bps, delta_bps)?;

    let mut all_thresholds: Vec<i128> = candidate_thresholds.to_vec();
    all_thresholds.push(pinned_fallback_threshold);
    if conformal_bound.calibrated_threshold < i128::MAX {
        all_thresholds.push(conformal_bound.calibrated_threshold);
    }
    all_thresholds.sort_unstable();
    all_thresholds.dedup();

    let evaluate_at = |thresh: i128| -> LabeledDetectorMetrics {
        let mut tp = 0u64;
        let mut fp = 0u64;
        let mut tn = 0u64;
        let mut fn_count = 0u64;
        for &(score, is_anomaly) in labeled_eval_items {
            let flagged = score > thresh;
            match (flagged, is_anomaly) {
                (true, true) => tp += 1,
                (true, false) => fp += 1,
                (false, false) => tn += 1,
                (false, true) => fn_count += 1,
            }
        }
        LabeledDetectorMetrics::from_counts(tp, fp, tn, fn_count)
    };

    let fallback_metrics = evaluate_at(pinned_fallback_threshold);
    let mut evaluations = Vec::with_capacity(all_thresholds.len());
    let mut card_candidates = Vec::with_capacity(all_thresholds.len() + 1);

    // Always include the registered pinned fallback candidate.
    card_candidates.push(DecisionCandidate {
        action: "registry_default".into(),
        parameter: 0,
        analytic_score: 100,
    });

    let mut best_admissible: Option<(i128, i128, BenefitInterval)> = None;
    for &t in &all_thresholds {
        let metrics = evaluate_at(t);
        let satisfies = t >= conformal_bound.calibrated_threshold
            && metrics.clean_fpr.point_estimate_bps <= target_alpha_bps;
        let (raw_score, interval) = benefit_interval_vs_fallback(&metrics, &fallback_metrics);
        let utility = if satisfies { raw_score } else { 0 };

        if satisfies
            && best_admissible.is_none_or(|(best_u, best_t, _)| {
                utility > best_u || (utility == best_u && t < best_t)
            })
        {
            best_admissible = Some((utility, t, interval));
        }

        card_candidates.push(DecisionCandidate {
            action: format!("conformal.{parameter_name}"),
            parameter: t,
            analytic_score: utility,
        });
        evaluations.push(ThresholdCandidateEvaluation {
            threshold: t,
            metrics,
            satisfies_conformal_bound: satisfies,
        });
    }

    let measured_interval = best_admissible.map_or_else(
        || {
            let m = evaluate_at(conformal_bound.calibrated_threshold);
            benefit_interval_vs_fallback(&m, &fallback_metrics).1
        },
        |(_, _, interval)| interval,
    );

    let mut state_hasher = Hasher::new();
    state_hasher.update(b"fa:lantern:conformal-state:v1");
    state_hasher.update(procedure_id.as_bytes());
    state_hasher.update(parameter_name.as_bytes());
    state_hasher.update(&subject.0.to_le_bytes());
    state_hasher.update(&(clean_calibration_scores.len() as u64).to_le_bytes());
    for &s in clean_calibration_scores {
        state_hasher.update(&s.to_le_bytes());
    }
    state_hasher.update(&target_alpha_bps.to_le_bytes());
    state_hasher.update(&delta_bps.to_le_bytes());
    let state_space_digest = state_hasher.finalize().0;

    let preliminary_card = evaluate_decision(
        policy_epoch,
        enforced_policy_epoch,
        DecisionKind::LanternThreshold,
        state_space_digest.to_vec(),
        card_candidates.clone(),
        vec![DecisionFeature {
            name: "calibration_n".into(),
            value: clean_calibration_scores.len() as i128,
            advisory: false,
        }],
        measured_interval,
    );

    let selected_threshold = if preliminary_card.used_fallback() {
        pinned_fallback_threshold
    } else {
        preliminary_card.chosen.parameter
    };
    let selected_metrics = evaluate_at(selected_threshold);

    let features = vec![
        DecisionFeature {
            name: "calibration_n".into(),
            value: clean_calibration_scores.len() as i128,
            advisory: false,
        },
        DecisionFeature {
            name: "target_alpha_bps".into(),
            value: i128::from(target_alpha_bps),
            advisory: false,
        },
        DecisionFeature {
            name: "delta_bps".into(),
            value: i128::from(delta_bps),
            advisory: false,
        },
        DecisionFeature {
            name: "conformal_quantile_threshold".into(),
            value: conformal_bound.calibrated_threshold,
            advisory: false,
        },
        DecisionFeature {
            name: "marginal_fpr_bound_bps".into(),
            value: i128::from(conformal_bound.marginal_fpr_bound_bps),
            advisory: false,
        },
        DecisionFeature {
            name: "precision_bps".into(),
            value: i128::from(selected_metrics.precision.point_estimate_bps),
            advisory: false,
        },
        DecisionFeature {
            name: "precision_wilson_lo_bps".into(),
            value: i128::from(selected_metrics.precision.lower_bps),
            advisory: false,
        },
        DecisionFeature {
            name: "precision_wilson_hi_bps".into(),
            value: i128::from(selected_metrics.precision.upper_bps),
            advisory: false,
        },
        DecisionFeature {
            name: "recall_bps".into(),
            value: i128::from(selected_metrics.recall.point_estimate_bps),
            advisory: false,
        },
        DecisionFeature {
            name: "recall_wilson_lo_bps".into(),
            value: i128::from(selected_metrics.recall.lower_bps),
            advisory: false,
        },
        DecisionFeature {
            name: "recall_wilson_hi_bps".into(),
            value: i128::from(selected_metrics.recall.upper_bps),
            advisory: false,
        },
    ];

    let decision_card = evaluate_decision(
        policy_epoch,
        enforced_policy_epoch,
        DecisionKind::LanternThreshold,
        state_space_digest.to_vec(),
        card_candidates,
        features,
        measured_interval,
    );
    let decision_card_digest = decision_card.digest()?;

    Ok(DetectorThresholdCard {
        procedure_id: procedure_id.to_owned(),
        parameter_name: parameter_name.to_owned(),
        claim_class: Claim::Statistical,
        pinned_fallback_threshold,
        selected_threshold,
        conformal_bound,
        selected_metrics,
        fallback_metrics,
        candidates: evaluations,
        decision_card,
        decision_card_digest,
    })
}

/// Side-by-side precision and clean-corpus flag-rate comparison between the
/// sterile easy corpus (`CleanRetailer`) and the ordinary-business near-miss
/// corpus (`fa-4psc`), computed in exact 95% Wilson basis points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearMissVsEasyRow {
    pub procedure_id: String,
    pub true_positives: u64,
    pub easy_false_positives: u64,
    pub easy_precision: WilsonIntervalBps,
    pub near_miss_false_positives: u64,
    pub near_miss_precision: WilsonIntervalBps,
    pub easy_clean_flagged: u64,
    pub easy_clean_entries: u64,
    pub easy_clean_rate: WilsonIntervalBps,
    pub near_miss_clean_flagged: u64,
    pub near_miss_clean_entries: u64,
    pub near_miss_clean_rate: WilsonIntervalBps,
}

impl NearMissVsEasyRow {
    #[must_use]
    pub fn from_counts(
        procedure_id: impl Into<String>,
        true_positives: u64,
        fraud_scenario_false_positives: u64,
        easy_clean_flagged: u64,
        easy_clean_entries: u64,
        near_miss_clean_flagged: u64,
        near_miss_clean_entries: u64,
    ) -> Self {
        let easy_false_positives =
            fraud_scenario_false_positives.saturating_add(easy_clean_flagged);
        let near_miss_false_positives =
            fraud_scenario_false_positives.saturating_add(near_miss_clean_flagged);
        let easy_precision = wilson_interval_95_bps(
            true_positives,
            true_positives.saturating_add(easy_false_positives),
        );
        let near_miss_precision = wilson_interval_95_bps(
            true_positives,
            true_positives.saturating_add(near_miss_false_positives),
        );
        let easy_clean_rate = wilson_interval_95_bps(easy_clean_flagged, easy_clean_entries);
        let near_miss_clean_rate =
            wilson_interval_95_bps(near_miss_clean_flagged, near_miss_clean_entries);
        Self {
            procedure_id: procedure_id.into(),
            true_positives,
            easy_false_positives,
            easy_precision,
            near_miss_false_positives,
            near_miss_precision,
            easy_clean_flagged,
            easy_clean_entries,
            easy_clean_rate,
            near_miss_clean_flagged,
            near_miss_clean_entries,
            near_miss_clean_rate,
        }
    }

    /// Render a deterministic plain-text comparison table publishing near-miss
    /// precision directly beside easy-corpus precision.
    #[must_use]
    pub fn render_table(rows: &[Self]) -> String {
        use core::fmt::Write;
        let mut out = String::new();
        out.push_str(
            "procedure | easy_precision | near_miss_precision | easy_clean_fp | near_miss_clean_fp\n",
        );
        for r in rows {
            let _ = writeln!(
                out,
                "{} | {}.{:02}% [{}.{:02}%..{}.{:02}%] | {}.{:02}% [{}.{:02}%..{}.{:02}%] | {}/{} ({}.{:02}%) | {}/{} ({}.{:02}%)",
                r.procedure_id,
                r.easy_precision.point_estimate_bps / 100,
                r.easy_precision.point_estimate_bps % 100,
                r.easy_precision.lower_bps / 100,
                r.easy_precision.lower_bps % 100,
                r.easy_precision.upper_bps / 100,
                r.easy_precision.upper_bps % 100,
                r.near_miss_precision.point_estimate_bps / 100,
                r.near_miss_precision.point_estimate_bps % 100,
                r.near_miss_precision.lower_bps / 100,
                r.near_miss_precision.lower_bps % 100,
                r.near_miss_precision.upper_bps / 100,
                r.near_miss_precision.upper_bps % 100,
                r.easy_clean_flagged,
                r.easy_clean_entries,
                r.easy_clean_rate.point_estimate_bps / 100,
                r.easy_clean_rate.point_estimate_bps % 100,
                r.near_miss_clean_flagged,
                r.near_miss_clean_entries,
                r.near_miss_clean_rate.point_estimate_bps / 100,
                r.near_miss_clean_rate.point_estimate_bps % 100,
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_reference::lantern::{
        naive_conformal_e_value_vovk_wang_scaled, naive_ebh_rejections,
        naive_split_conformal_quantile, naive_wilson_interval_bps,
    };

    #[test]
    fn split_conformal_calibration_holds_finite_sample_coverage_and_matches_oracle() {
        let clean: Vec<i128> = (1..=99).collect();
        let bound = calibrate_split_conformal(&clean, 500, 500).unwrap();
        assert_eq!(bound.quantile_rank_1based, 95);
        assert_eq!(bound.calibrated_threshold, 95);
        assert!(bound.marginal_fpr_bound_bps <= 500);
        assert!(bound.empirical_clean_fpr_bps <= 500);

        let (oracle_k, oracle_q) = naive_split_conformal_quantile(&clean, 500);
        assert_eq!(bound.quantile_rank_1based, oracle_k);
        assert_eq!(bound.calibrated_threshold, oracle_q);

        let held_out_clean: Vec<i128> = (1..=100).collect();
        let false_positives = held_out_clean
            .iter()
            .filter(|&&s| s > bound.calibrated_threshold)
            .count();
        assert!(
            false_positives <= 5,
            "held-out FPR {false_positives}/100 exceeded 5% conformal bound"
        );
    }

    #[test]
    fn wilson_confidence_interval_is_exact_and_matches_reference_oracle() {
        for (k, n) in [(0, 10), (5, 10), (18, 20), (95, 100), (100, 100)] {
            let w = wilson_interval_95_bps(k, n);
            let (oracle_pt, oracle_lo, oracle_hi) = naive_wilson_interval_bps(k, n);
            assert_eq!(w.point_estimate_bps, oracle_pt);
            assert_eq!(w.lower_bps, oracle_lo);
            assert_eq!(w.upper_bps, oracle_hi);
            assert!(w.lower_bps <= w.point_estimate_bps);
            assert!(w.point_estimate_bps <= w.upper_bps);
            assert!(w.upper_bps <= 10_000);
        }
    }

    /// fa-4aym: every pair of u64 counts has its interval. The u128 form
    /// overflowed, and so panicked, beyond about 3 * 10^11 trials; below
    /// that bound the 256-bit form agrees with the reference oracle exactly.
    #[test]
    fn wilson_interval_is_total_over_u64_counts_and_agrees_with_the_oracle_below_its_bound() {
        for n in [1u64, 2, 3, 7, 1_000, 999_983, 100_000_000_000] {
            for k in [0, 1, n / 3, n / 2, n - 1, n] {
                let w = wilson_interval_95_bps(k, n);
                assert_eq!(
                    (w.point_estimate_bps, w.lower_bps, w.upper_bps),
                    naive_wilson_interval_bps(k, n),
                    "{k}/{n}"
                );
            }
        }
        for (k, n) in [
            (0, u64::MAX),
            (1, u64::MAX),
            (u64::MAX / 2, u64::MAX),
            (u64::MAX, u64::MAX),
        ] {
            let w = wilson_interval_95_bps(k, n);
            assert!(
                w.lower_bps <= w.point_estimate_bps
                    && w.point_estimate_bps <= w.upper_bps
                    && w.upper_bps <= 10_000,
                "{w:?}"
            );
            assert!(
                w.upper_bps - w.lower_bps <= 2,
                "nearly degenerate at 2^64 trials: {w:?}"
            );
        }
        let half = wilson_interval_95_bps(u64::MAX / 2, u64::MAX);
        assert_eq!(half.point_estimate_bps, 4_999, "(2^63 - 1) / (2^64 - 1)");
        assert_eq!(wilson_interval_95_bps(0, u64::MAX).lower_bps, 0);
        assert_eq!(wilson_interval_95_bps(u64::MAX, u64::MAX).upper_bps, 10_000);
    }

    #[test]
    fn detector_threshold_card_replays_bit_for_bit_and_pins_fallback_when_epoch_absent() {
        let clean: Vec<i128> = (20..=119).chain(20..=119).collect();
        let mut labeled: Vec<(i128, bool)> = clean.iter().map(|&s| (s, false)).collect();
        for fraud_score in 150..350 {
            labeled.push((fraud_score, true));
        }

        let epoch = [0x42; 32];
        let candidates = [80, 100, 115, 120, 200];
        let card = calibrate_detector_threshold(
            "benford.first_digit",
            "mad_marginal",
            &clean,
            &labeled,
            &candidates,
            500,
            500,
            Some(epoch),
            epoch,
            VId(77),
        )
        .unwrap();

        assert_eq!(card.claim_class, Claim::Statistical);
        assert_eq!(card.pinned_fallback_threshold, 15);
        assert_eq!(card.selected_threshold, 120);
        assert_eq!(card.selected_metrics.recall.point_estimate_bps, 10_000);
        assert_eq!(card.selected_metrics.clean_fpr.point_estimate_bps, 0);
        assert!(!card.decision_card.used_fallback());
        assert!(card.decision_card.expected_benefit_interval.width_bps() <= 1_500);
        assert!(card.decision_card.expected_benefit_interval.lower_bps >= 100);

        let replayed = card
            .decision_card
            .verify_replay(epoch)
            .expect("replay succeeds");
        assert_eq!(replayed, card.decision_card_digest);

        let fallback_card = calibrate_detector_threshold(
            "benford.first_digit",
            "mad_marginal",
            &clean,
            &labeled,
            &candidates,
            500,
            500,
            None,
            epoch,
            VId(77),
        )
        .unwrap();
        assert_eq!(
            fallback_card.selected_threshold,
            fallback_card.pinned_fallback_threshold
        );

        // Zero-recall threshold must never beat registry_default.
        let zero_recall_labeled: Vec<(i128, bool)> = clean
            .iter()
            .map(|&s| (s, false))
            .chain((0..200).map(|_| (50i128, true)))
            .collect();
        let zero_recall = calibrate_detector_threshold(
            "benford.first_digit",
            "mad_marginal",
            &clean,
            &zero_recall_labeled,
            &[120],
            500,
            500,
            Some(epoch),
            epoch,
            VId(77),
        )
        .unwrap();
        assert!(zero_recall.decision_card.used_fallback());
        assert_eq!(
            zero_recall.selected_threshold,
            zero_recall.pinned_fallback_threshold
        );

        // Too few labeled anomalies (4) yields an interval wider than the policy bound (1500 bps).
        let tiny_labeled: Vec<(i128, bool)> = clean
            .iter()
            .map(|&s| (s, false))
            .chain([150, 180, 210, 250].into_iter().map(|s| (s, true)))
            .collect();
        let too_wide = calibrate_detector_threshold(
            "benford.first_digit",
            "mad_marginal",
            &clean,
            &tiny_labeled,
            &[120],
            500,
            500,
            Some(epoch),
            epoch,
            VId(77),
        )
        .unwrap();
        assert!(too_wide.decision_card.used_fallback());
        assert!(matches!(
            too_wide.decision_card.reason,
            fa_policy::DecisionReason::IntervalTooWide { .. }
        ));

        let extreme = LabeledDetectorMetrics::from_counts(u64::MAX, 1, u64::MAX, 1);
        assert_eq!(extreme.precision.lower_bps, 0);
        assert_eq!(extreme.precision.upper_bps, 10_000);
        assert_eq!(extreme.recall.lower_bps, 0);
        assert_eq!(extreme.recall.upper_bps, 10_000);
        assert_eq!(extreme.clean_fpr.lower_bps, 0);
        assert_eq!(extreme.clean_fpr.upper_bps, 10_000);
    }

    #[test]
    fn ebh_step_up_controls_fdr_under_dependence_and_matches_reference_oracle() {
        // 1. Exact Vovk-Wang p->e calibration agrees with fa-reference and obeys E_H0[E] <= 1.
        let clean: Vec<i128> = (1..=99).collect();
        let mut null_sum = 0u128;
        for probe in 1..=100 {
            let e = conformal_e_value_scaled(&clean, probe, EValueCalibrator::VovkWangHalf)
                .expect("vovk-wang e-value");
            let oracle = naive_conformal_e_value_vovk_wang_scaled(&clean, probe);
            assert_eq!(e, oracle, "probe {probe}");
            null_sum = null_sum.checked_add(e).expect("sum");
        }
        // Uniform rank average under H0 must be <= E_VALUE_SCALE (1.0000).
        assert!(
            null_sum <= 100 * E_VALUE_SCALE,
            "null expectation exceeded 1.0: mean = {null_sum} / {}",
            100 * E_VALUE_SCALE
        );
        // Strict outlier above max(clean) gets p = 1/100 => 1/(2*sqrt(1/100)) = 5.0000 = 50_000.
        assert_eq!(
            conformal_e_value_scaled(&clean, 100, EValueCalibrator::VovkWangHalf).unwrap(),
            50_000
        );
        // Threshold calibrator at alpha=5% yields 20.0000 (200_000) when p <= 0.05 else 0.
        assert_eq!(
            conformal_e_value_scaled(&clean, 96, EValueCalibrator::Threshold { alpha_bps: 500 })
                .unwrap(),
            200_000
        );
        assert_eq!(
            conformal_e_value_scaled(&clean, 95, EValueCalibrator::Threshold { alpha_bps: 500 })
                .unwrap(),
            0
        );

        // 2. e-BH at m = 4, alpha = 10% (1000 bps):
        //    thresholds: k=1 -> 40.0 (400_000), k=2 -> 20.0 (200_000), k=3 -> 13.3334 (133_334), k=4 -> 10.0 (100_000).
        //    With [450_000, 150_000, 133_334, 50_000]:
        //    Bonferroni accepts only k=1 (450_000 >= 400_000), while e-BH step-up accepts k=3 (133_334 >= 133_334)!
        let epoch = [0xA5; 32];
        let inputs = vec![
            EbhFindingInput {
                procedure_id: "jet.weekend".into(),
                finding_key: "f-low".into(),
                e_value_scaled: 50_000,
            },
            EbhFindingInput {
                procedure_id: "jet.round_amounts".into(),
                finding_key: "f-high".into(),
                e_value_scaled: 450_000,
            },
            EbhFindingInput {
                procedure_id: "numbers.threshold_splitting".into(),
                finding_key: "f-edge".into(),
                e_value_scaled: 133_334,
            },
            EbhFindingInput {
                procedure_id: "jet.period_end_timing".into(),
                finding_key: "f-mid".into(),
                e_value_scaled: 150_000,
            },
        ];
        let card = calibrate_findings_ebh(&inputs, 1_000, Some(epoch), epoch, VId(99)).unwrap();
        let raw: Vec<u128> = inputs.iter().map(|h| h.e_value_scaled).collect();
        assert_eq!(card.claim_class, Claim::Statistical);
        assert_eq!(card.ebh_rejection_count, naive_ebh_rejections(&raw, 1_000));
        assert_eq!(card.ebh_rejection_count, 3);
        assert_eq!(card.bonferroni_fallback_rejection_count, 1);
        assert_eq!(card.selected_rejection_count, 3);
        assert!(!card.decision_card.used_fallback());
        assert_eq!(
            card.decision_card.verify_replay(epoch).unwrap(),
            card.decision_card_digest
        );
        assert_eq!(
            card.outcomes
                .iter()
                .map(|o| (o.finding_key.as_str(), o.rejected))
                .collect::<Vec<_>>(),
            vec![
                ("f-high", true),
                ("f-mid", true),
                ("f-edge", true),
                ("f-low", false),
            ]
        );

        // One unit below the exact k=3 boundary (133_333 < 400_000/3) drops k=3 and k=2 (150_000 < 200_000) -> only k=1!
        let mut just_below = inputs.clone();
        just_below[2].e_value_scaled = 133_333;
        let below_card =
            calibrate_findings_ebh(&just_below, 1_000, Some(epoch), epoch, VId(99)).unwrap();
        assert_eq!(below_card.ebh_rejection_count, 1);
        assert_eq!(
            below_card.ebh_rejection_count,
            naive_ebh_rejections(
                &just_below
                    .iter()
                    .map(|h| h.e_value_scaled)
                    .collect::<Vec<_>>(),
                1_000
            )
        );

        // Missing policy epoch forces conservative e-Bonferroni fallback (1 rejection instead of 3).
        let fallback = calibrate_findings_ebh(&inputs, 1_000, None, epoch, VId(99)).unwrap();
        assert!(fallback.decision_card.used_fallback());
        assert_eq!(fallback.selected_rejection_count, 1);
        assert_eq!(fallback.outcomes.iter().filter(|o| o.rejected).count(), 1);

        // Permutation invariance: reversed input order produces the exact same card digest.
        let mut reversed = inputs;
        reversed.reverse();
        let rev_card =
            calibrate_findings_ebh(&reversed, 1_000, Some(epoch), epoch, VId(99)).unwrap();
        assert_eq!(rev_card.decision_card_digest, card.decision_card_digest);
    }

    #[test]
    fn measured_synthetic_is_not_claimed_for_non_default_parameters() {
        let defaults = Params::defaults("jet.round_amounts").unwrap();
        let latest_ver = Procedures::embedded()
            .unwrap()
            .get("jet.round_amounts")
            .unwrap()
            .version;
        let at_defaults = CalibrationStatus::for_procedure_with_params(
            "jet.round_amounts",
            latest_ver,
            &defaults.values(),
            None,
        );
        assert!(
            matches!(at_defaults, CalibrationStatus::MeasuredSynthetic { .. }),
            "default parameters should report MeasuredSynthetic: {at_defaults:?}"
        );

        let altered = defaults.set("round_power", 4).unwrap();
        let at_altered = CalibrationStatus::for_procedure_with_params(
            "jet.round_amounts",
            latest_ver,
            &altered.values(),
            None,
        );
        assert_eq!(
            at_altered,
            CalibrationStatus::Uncalibrated,
            "non-default parameters were never measured and must report Uncalibrated"
        );
    }

    #[test]
    fn retained_threshold_card_decode_enforces_entry_count_and_recomputes_conformal_quantile() {
        let epoch = [0x42; 32];
        let clean_scores = vec![4i128; 200];
        let labeled: Vec<(i128, bool)> = clean_scores
            .iter()
            .map(|&s| (s, false))
            .chain((0..200).map(|_| (5i128, true)))
            .collect();
        let card = calibrate_detector_threshold(
            "jet.round_amounts",
            "round_power",
            &clean_scores,
            &labeled,
            &[2, 3, 4],
            500,
            500,
            Some(epoch),
            epoch,
            VId(7),
        )
        .unwrap();
        let entries: Vec<[u8; 32]> = (0u16..200)
            .map(|i| {
                let mut d = [0xEE; 32];
                d[0..2].copy_from_slice(&i.to_be_bytes());
                d
            })
            .collect();
        let valid = RetainedThresholdCard::from_card(&card, 2, clean_scores, entries);
        assert_eq!(valid.selected_threshold, 4);
        assert!(valid.analytic_score > 100);
        assert!(valid.expected_benefit_interval.width_bps() <= 1_500);
        assert!(valid.expected_benefit_interval.lower_bps >= 100);
        let bytes = valid.canonical_bytes().unwrap();
        assert_eq!(RetainedThresholdCard::decode(&bytes).unwrap(), valid);
        valid.validate_conformal_integrity().unwrap();

        // Planted negative 1: empty calibration entries refused by decode and integrity check.
        let mut empty_entries = valid.clone();
        empty_entries.calibration_entries.clear();
        assert!(RetainedThresholdCard::decode(&empty_entries.canonical_bytes().unwrap()).is_err());
        assert!(matches!(
            empty_entries.validate_conformal_integrity(),
            Err(ThresholdCitationError::IncompleteCalibrationEntries {
                expected: 200,
                actual: 0,
            })
        ));

        // Planted negative 2: short/duplicate calibration entries refused.
        let mut dup_entries = valid.clone();
        dup_entries.calibration_entries[1] = dup_entries.calibration_entries[0];
        assert!(RetainedThresholdCard::decode(&dup_entries.canonical_bytes().unwrap()).is_err());
        assert!(matches!(
            dup_entries.validate_conformal_integrity(),
            Err(ThresholdCitationError::IncompleteCalibrationEntries { .. })
        ));

        // Planted negative 3: tampered selected_threshold disagrees with clean_scores quantile.
        for bad_thresh in [3i128, 5i128] {
            let mut tampered = valid.clone();
            tampered.selected_threshold = bad_thresh;
            assert!(
                RetainedThresholdCard::decode(&tampered.canonical_bytes().unwrap()).is_err(),
                "tampered threshold {bad_thresh} must fail decode"
            );
            assert!(matches!(
                tampered.validate_conformal_integrity(),
                Err(ThresholdCitationError::ConformalThresholdMismatch {
                    declared,
                    recomputed: 4,
                }) if declared == bad_thresh
            ));
        }

        // Planted negative 4: forged analytic_score or benefit interval disagrees with counts.
        let mut forged_score = valid.clone();
        forged_score.analytic_score = forged_score.analytic_score.checked_add(1).unwrap();
        assert!(RetainedThresholdCard::decode(&forged_score.canonical_bytes().unwrap()).is_err());
        assert!(forged_score.validate_conformal_integrity().is_err());

        let mut forged_interval = valid;
        forged_interval.expected_benefit_interval.lower_bps += 10;
        assert!(
            RetainedThresholdCard::decode(&forged_interval.canonical_bytes().unwrap()).is_err()
        );
        assert!(forged_interval.validate_conformal_integrity().is_err());
    }
}
