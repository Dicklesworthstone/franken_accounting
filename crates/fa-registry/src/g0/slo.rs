//! Typed §17 SLO targets and exact binomial order-statistic recomputation
//! (plan §17, bead `fa-r8zg.44`).
//!
//! Every clause of `provisional_gate` in `registries/slo.toml` is a typed
//! `[[target]]` row (`latency_percentile`, `throughput`, `bytes`, `ratio`,
//! `check`, or `reported_only`). A row's published state (`unmeasured`,
//! `measured, misses target`, or `measured, meets target`) is always recomputed
//! from its retained raw samples and scale witness — never trusted from a
//! stored verdict.

use std::fmt;

use crate::evidence_artifacts::{ArtifactWitness, BenchmarkWitness, EvidenceArtifacts};
use crate::g0::SloRow;

/// Three honest published states per §17 SLO row (`fa-r8zg.44`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SloPublishedState {
    Unmeasured,
    MeasuredMissesTarget,
    MeasuredMeetsTarget,
}

impl SloPublishedState {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unmeasured => "unmeasured",
            Self::MeasuredMissesTarget => "measured, misses target",
            Self::MeasuredMeetsTarget => "measured, meets target",
        }
    }
}

impl fmt::Display for SloPublishedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Typed clause of a §17 performance promise (`registries/slo.toml` `[[target]]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SloTargetKind {
    /// One-sided 95% exact binomial upper confidence bound on quantile
    /// `percentile_bps / 10_000` must be at or under `max_us` microseconds.
    LatencyPercentile { percentile_bps: u16, max_us: u64 },
    /// One-sided 95% lower confidence bound on repeated-run throughput must be
    /// at or above `min_per_sec` units per second.
    Throughput { min_per_sec: u64 },
    /// Observed maximum memory footprint must be at or under `max_bytes`.
    Bytes { max_bytes: u64 },
    /// Ratio of this row's 95% quantile UCB to `reference_slo_id`'s 95% LCB
    /// must be at or under `max_ratio_bps / 10_000`.
    Ratio {
        reference_slo_id: String,
        percentile_bps: u16,
        max_ratio_bps: u64,
    },
    /// Exact correctness or stability predicate that passes or fails.
    Check { predicate: String },
    /// Explicitly informational ("reported, never gated").
    ReportedOnly { note: String },
}

/// One typed `[[target]]` row attached to a `[[slo]]` row in `registries/slo.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SloTargetRow {
    pub slo_id: String,
    pub clause: String,
    pub kind: SloTargetKind,
    pub unit: String,
    pub direction: String,
    pub gating: bool,
}

/// Recomputed judgement for one typed clause of an SLO row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SloClauseJudgement {
    pub clause: String,
    pub gating: bool,
    pub state: SloPublishedState,
    pub sample_count: usize,
    pub min_required_samples: usize,
    pub detail: String,
}

/// Complete recomputed judgement for one `[[slo]]` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SloRowJudgement {
    pub slo_id: String,
    pub name: String,
    pub state: SloPublishedState,
    pub clauses: Vec<SloClauseJudgement>,
    pub reason: String,
}

impl SloRowJudgement {
    #[must_use]
    pub fn log_line(&self) -> String {
        format!(
            "slo_registry_judgement row={} name={} state=\"{}\" clauses={} reason=\"{}\"",
            self.slo_id,
            self.name,
            self.state.label(),
            self.clauses.len(),
            self.reason,
        )
    }
}

/// One-sided 95% confidence level (`alpha = 0.05`).
pub const SLO_CONFIDENCE_ALPHA: f64 = 0.05;

/// Minimum sample count `n` required for a one-sided `(1 - alpha)` exact
/// binomial upper confidence bound on quantile `p = percentile_bps / 10_000`
/// to exist (`p^n <= alpha`). Computed directly from `p` and `alpha` — never
/// hardcoded (for `p = 0.99, alpha = 0.05`, yields `299` because
/// `0.99^298 = 0.050037 > 0.05` while `0.99^299 = 0.049537 <= 0.05`).
#[must_use]
pub fn min_samples_for_quantile_ucb(percentile_bps: u16, alpha: f64) -> Option<usize> {
    if percentile_bps == 0
        || percentile_bps >= 10_000
        || !(alpha > 0.0 && alpha < 1.0 && alpha.is_finite())
    {
        return None;
    }
    let p = f64::from(percentile_bps) / 10_000.0;
    let approx = (alpha.ln() / p.ln()).ceil().max(1.0);
    if !approx.is_finite() || approx > 10_000_000.0 {
        return None;
    }
    let mut n = approx as usize;
    while n > 1 && p.powi((n - 1) as i32) <= alpha {
        n -= 1;
    }
    while p.powi(n as i32) > alpha {
        n = n.checked_add(1)?;
    }
    Some(n)
}

/// Lanczos `ln(Gamma(x))` for positive real `x` (accurate to `< 1e-13`).
fn ln_gamma(z: f64) -> f64 {
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let z = z - 1.0;
    let mut x = COEFFS[0];
    for (i, &c) in COEFFS.iter().enumerate().skip(1) {
        x += c / (z + i as f64);
    }
    let t = z + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + x.ln()
}

/// Exact `P(Binomial(n, p) == k)` computed in log-space.
fn binomial_pmf(n: usize, p: f64, k: usize) -> f64 {
    if k > n {
        return 0.0;
    }
    let nf = n as f64;
    let kf = k as f64;
    let log_comb = ln_gamma(nf + 1.0) - ln_gamma(kf + 1.0) - ln_gamma(nf - kf + 1.0);
    let log_prob = log_comb + kf * p.ln() + (nf - kf) * (1.0 - p).ln();
    log_prob.exp()
}

/// Exact 1-based order-statistic index `k* in 1..=n` for the tightest
/// one-sided `(1 - alpha)` upper confidence bound on quantile
/// `p = percentile_bps / 10_000`: smallest `k` with `P(Binomial(n, p) >= k) <= alpha`.
/// Returns `None` when `n` is too small for any `(1 - alpha)` upper bound to exist.
#[must_use]
pub fn exact_binomial_upper_quantile_index(
    n: usize,
    percentile_bps: u16,
    alpha: f64,
) -> Option<usize> {
    let min_n = min_samples_for_quantile_ucb(percentile_bps, alpha)?;
    if n < min_n {
        return None;
    }
    let p = f64::from(percentile_bps) / 10_000.0;
    let mut tail = 0.0f64;
    let mut best_k = n;
    for k in (1..=n).rev() {
        let next_tail = tail + binomial_pmf(n, p, k);
        if next_tail <= alpha {
            tail = next_tail;
            best_k = k;
        } else {
            break;
        }
    }
    Some(best_k)
}

/// Exact 1-based order-statistic index `k* in 1..=n` for the tightest
/// one-sided `(1 - alpha)` lower confidence bound on quantile
/// `p = percentile_bps / 10_000`: largest `k` such that
/// `P(X_(k) > q_p) = P(Binomial(n, 1 - p) >= n - k + 1) <= alpha`.
#[must_use]
pub fn exact_binomial_lower_quantile_index(
    n: usize,
    percentile_bps: u16,
    alpha: f64,
) -> Option<usize> {
    if percentile_bps == 0 || percentile_bps >= 10_000 {
        return None;
    }
    let complement_bps = 10_000u16 - percentile_bps;
    let k_upper_comp = exact_binomial_upper_quantile_index(n, complement_bps, alpha)?;
    n.checked_add(1)?.checked_sub(k_upper_comp)
}

fn check_scale_witness(row: &SloRow, bench: &BenchmarkWitness) -> Result<(), String> {
    if let Some(req_legs) = row.required_leg_count
        && bench.scale_witness.leg_count < req_legs
    {
        return Err(format!(
            "reduced-scale run: leg_count {} < stated {}",
            bench.scale_witness.leg_count, req_legs
        ));
    }
    if let Some(req_entries) = row.required_entry_count
        && bench.scale_witness.entry_count < req_entries
    {
        return Err(format!(
            "reduced-scale run: entry_count {} < stated {}",
            bench.scale_witness.entry_count, req_entries
        ));
    }
    if let Some(req_bytes) = row.required_bundle_bytes
        && bench.scale_witness.bundle_bytes < req_bytes
    {
        return Err(format!(
            "reduced-scale run: bundle_bytes {} < stated {}",
            bench.scale_witness.bundle_bytes, req_bytes
        ));
    }
    if row.name == "trial_balance_100k"
        && bench.scale_witness.entry_count < 100_000
        && bench.scale_witness.leg_count < 100_000
    {
        return Err(format!(
            "reduced-scale run: trial_balance_100k requires >= 100_000 entries/legs, got entries={} legs={}",
            bench.scale_witness.entry_count, bench.scale_witness.leg_count
        ));
    }
    if row.name == "bundle_verify_50mb" && bench.scale_witness.bundle_bytes < 50_000_000 {
        return Err(format!(
            "reduced-scale run: bundle_verify_50mb requires >= 50_000_000 bundle_bytes, got {}",
            bench.scale_witness.bundle_bytes
        ));
    }
    Ok(())
}

fn samples_for_latency_clause<'a>(
    row: &SloRow,
    clause: &str,
    bench: &'a BenchmarkWitness,
) -> Option<&'a [u64]> {
    if let Some((_, samples)) = bench.clause_samples_ns.iter().find(|(c, _)| c == clause) {
        return Some(samples.as_slice());
    }
    let latency_clauses: Vec<&SloTargetRow> = row
        .targets
        .iter()
        .filter(|t| matches!(t.kind, SloTargetKind::LatencyPercentile { .. }))
        .collect();
    // Rows whose latency clauses measure distinct percentiles of the same sample
    // stream (e.g. FA-BENCH-01 p50_warm and p99_warm) share `quantile_samples_ns`.
    let distinct_percentiles = {
        let mut seen = std::collections::BTreeSet::new();
        latency_clauses.iter().all(|t| match t.kind {
            SloTargetKind::LatencyPercentile { percentile_bps, .. } => seen.insert(percentile_bps),
            _ => true,
        })
    };
    if latency_clauses.len() == 1 || distinct_percentiles {
        Some(bench.quantile_samples_ns.as_slice())
    } else {
        None
    }
}

fn judge_clause(
    row: &SloRow,
    target: &SloTargetRow,
    bench: &BenchmarkWitness,
    artifacts: &EvidenceArtifacts,
    all_rows: &[SloRow],
) -> SloClauseJudgement {
    match &target.kind {
        SloTargetKind::ReportedOnly { note } => SloClauseJudgement {
            clause: target.clause.clone(),
            gating: false,
            state: SloPublishedState::MeasuredMeetsTarget,
            sample_count: 0,
            min_required_samples: 0,
            detail: format!("reported only ({note})"),
        },
        SloTargetKind::LatencyPercentile {
            percentile_bps,
            max_us,
        } => {
            let min_n =
                min_samples_for_quantile_ucb(*percentile_bps, SLO_CONFIDENCE_ALPHA).unwrap_or(0);
            let Some(samples) = samples_for_latency_clause(row, &target.clause, bench) else {
                return SloClauseJudgement {
                    clause: target.clause.clone(),
                    gating: true,
                    state: SloPublishedState::Unmeasured,
                    sample_count: 0,
                    min_required_samples: min_n,
                    detail: format!(
                        "missing per-clause samples for `{}` in benchmark artifact",
                        target.clause
                    ),
                };
            };
            let n = samples.len();
            let Some(k_ucb) =
                exact_binomial_upper_quantile_index(n, *percentile_bps, SLO_CONFIDENCE_ALPHA)
            else {
                return SloClauseJudgement {
                    clause: target.clause.clone(),
                    gating: true,
                    state: SloPublishedState::Unmeasured,
                    sample_count: n,
                    min_required_samples: min_n,
                    detail: format!(
                        "only {n} sample(s); exact 95% UCB for percentile_bps={percentile_bps} needs >= {min_n}"
                    ),
                };
            };
            let mut sorted = samples.to_vec();
            sorted.sort_unstable();
            let ucb_ns = sorted[k_ucb - 1];
            let target_ns = u128::from(*max_us) * 1_000;
            // One-sided 95% upper confidence bound is at or under the target (fa-r8zg.44).
            let meets = u128::from(ucb_ns) <= target_ns;
            let state = if meets {
                SloPublishedState::MeasuredMeetsTarget
            } else {
                SloPublishedState::MeasuredMissesTarget
            };
            SloClauseJudgement {
                clause: target.clause.clone(),
                gating: true,
                state,
                sample_count: n,
                min_required_samples: min_n,
                detail: format!(
                    "exact 95% UCB = {ucb_ns} ns (order stat {k_ucb}/{n}) vs target {target_ns} ns ({max_us} us)"
                ),
            }
        }
        SloTargetKind::Throughput { min_per_sec } => {
            // Exact 95% lower confidence bound on median repeated-run throughput.
            let min_n = min_samples_for_quantile_ucb(5_000, SLO_CONFIDENCE_ALPHA).unwrap_or(0);
            let samples = &bench.throughput_samples_per_sec;
            let n = samples.len();
            let Some(k_lcb) = exact_binomial_lower_quantile_index(n, 5_000, SLO_CONFIDENCE_ALPHA)
            else {
                return SloClauseJudgement {
                    clause: target.clause.clone(),
                    gating: true,
                    state: SloPublishedState::Unmeasured,
                    sample_count: n,
                    min_required_samples: min_n,
                    detail: format!(
                        "only {n} throughput run(s); exact 95% LCB requires >= {min_n} repeated runs"
                    ),
                };
            };
            let mut sorted = samples.to_vec();
            sorted.sort_unstable();
            let lcb = sorted[k_lcb - 1];
            let state = if lcb >= *min_per_sec {
                SloPublishedState::MeasuredMeetsTarget
            } else {
                SloPublishedState::MeasuredMissesTarget
            };
            SloClauseJudgement {
                clause: target.clause.clone(),
                gating: true,
                state,
                sample_count: n,
                min_required_samples: min_n,
                detail: format!(
                    "exact 95% LCB = {lcb} /s (order stat {k_lcb}/{n}) vs target >= {min_per_sec} /s"
                ),
            }
        }
        SloTargetKind::Bytes { max_bytes } => {
            let samples = &bench.bytes_per_leg_samples;
            let Some(&observed_max) = samples.iter().max() else {
                return SloClauseJudgement {
                    clause: target.clause.clone(),
                    gating: true,
                    state: SloPublishedState::Unmeasured,
                    sample_count: 0,
                    min_required_samples: 1,
                    detail: "missing bytes_per_leg_samples in benchmark artifact".into(),
                };
            };
            let state = if observed_max <= *max_bytes {
                SloPublishedState::MeasuredMeetsTarget
            } else {
                SloPublishedState::MeasuredMissesTarget
            };
            SloClauseJudgement {
                clause: target.clause.clone(),
                gating: true,
                state,
                sample_count: samples.len(),
                min_required_samples: 1,
                detail: format!("observed max = {observed_max} B vs ceiling {max_bytes} B"),
            }
        }
        SloTargetKind::Ratio {
            reference_slo_id,
            percentile_bps,
            max_ratio_bps,
        } => {
            let min_n =
                min_samples_for_quantile_ucb(*percentile_bps, SLO_CONFIDENCE_ALPHA).unwrap_or(0);
            let samples = &bench.quantile_samples_ns;
            let Some(k_ucb) = exact_binomial_upper_quantile_index(
                samples.len(),
                *percentile_bps,
                SLO_CONFIDENCE_ALPHA,
            ) else {
                return SloClauseJudgement {
                    clause: target.clause.clone(),
                    gating: true,
                    state: SloPublishedState::Unmeasured,
                    sample_count: samples.len(),
                    min_required_samples: min_n,
                    detail: format!(
                        "only {} sample(s); ratio UCB for percentile_bps={percentile_bps} needs >= {min_n}",
                        samples.len()
                    ),
                };
            };
            let ref_samples: Option<&[u64]> = if !bench.ratio_reference_samples_ns.is_empty() {
                Some(bench.ratio_reference_samples_ns.as_slice())
            } else {
                all_rows
                    .iter()
                    .find(|r| r.id == *reference_slo_id)
                    .and_then(|r| r.artifact.as_deref())
                    .and_then(|art_id| artifacts.get(art_id))
                    .and_then(|art| match &art.witness {
                        ArtifactWitness::Benchmark(ref_b) => {
                            Some(ref_b.quantile_samples_ns.as_slice())
                        }
                        _ => None,
                    })
            };
            let Some(ref_samples) = ref_samples else {
                return SloClauseJudgement {
                    clause: target.clause.clone(),
                    gating: true,
                    state: SloPublishedState::Unmeasured,
                    sample_count: samples.len(),
                    min_required_samples: min_n,
                    detail: format!(
                        "reference row `{reference_slo_id}` has no retained benchmark samples"
                    ),
                };
            };
            let Some(k_ref_lcb) = exact_binomial_lower_quantile_index(
                ref_samples.len(),
                *percentile_bps,
                SLO_CONFIDENCE_ALPHA,
            ) else {
                return SloClauseJudgement {
                    clause: target.clause.clone(),
                    gating: true,
                    state: SloPublishedState::Unmeasured,
                    sample_count: ref_samples.len(),
                    min_required_samples: min_n,
                    detail: format!(
                        "reference row `{reference_slo_id}` has too few samples ({}) for 95% LCB",
                        ref_samples.len()
                    ),
                };
            };
            let mut sorted = samples.to_vec();
            sorted.sort_unstable();
            let ucb_ns = sorted[k_ucb - 1];
            let mut ref_sorted = ref_samples.to_vec();
            ref_sorted.sort_unstable();
            let ref_lcb_ns = ref_sorted[k_ref_lcb - 1];
            if ref_lcb_ns == 0 {
                return SloClauseJudgement {
                    clause: target.clause.clone(),
                    gating: true,
                    state: SloPublishedState::MeasuredMissesTarget,
                    sample_count: samples.len(),
                    min_required_samples: min_n,
                    detail: "reference 95% LCB is 0 ns".into(),
                };
            }
            let lhs = u128::from(ucb_ns) * 10_000;
            let rhs = u128::from(*max_ratio_bps) * u128::from(ref_lcb_ns);
            let state = if lhs <= rhs {
                SloPublishedState::MeasuredMeetsTarget
            } else {
                SloPublishedState::MeasuredMissesTarget
            };
            SloClauseJudgement {
                clause: target.clause.clone(),
                gating: true,
                state,
                sample_count: samples.len(),
                min_required_samples: min_n,
                detail: format!(
                    "UCB {ucb_ns} ns / ref LCB {ref_lcb_ns} ns vs max_ratio_bps={max_ratio_bps}"
                ),
            }
        }
        SloTargetKind::Check { predicate } => {
            let Some((_, passed)) = bench
                .check_results
                .iter()
                .find(|(c, _)| c == &target.clause)
            else {
                return SloClauseJudgement {
                    clause: target.clause.clone(),
                    gating: true,
                    state: SloPublishedState::Unmeasured,
                    sample_count: 0,
                    min_required_samples: 1,
                    detail: format!(
                        "missing check_results entry for `{}` ({predicate})",
                        target.clause
                    ),
                };
            };
            let state = if *passed {
                SloPublishedState::MeasuredMeetsTarget
            } else {
                SloPublishedState::MeasuredMissesTarget
            };
            SloClauseJudgement {
                clause: target.clause.clone(),
                gating: true,
                state,
                sample_count: 1,
                min_required_samples: 1,
                detail: format!(
                    "check `{predicate}` = {}",
                    if *passed { "pass" } else { "fail" }
                ),
            }
        }
    }
}

/// Recompute the honest published state (`unmeasured`, `measured, misses target`,
/// or `measured, meets target`) of one `[[slo]]` row purely from its retained
/// raw samples and scale witness (`fa-r8zg.44`).
#[must_use]
pub fn recompute_slo_row_state(
    row: &SloRow,
    artifacts: &EvidenceArtifacts,
    all_rows: &[SloRow],
) -> SloRowJudgement {
    let Some(art_id) = row.artifact.as_deref() else {
        return SloRowJudgement {
            slo_id: row.id.clone(),
            name: row.name.clone(),
            state: SloPublishedState::Unmeasured,
            clauses: Vec::new(),
            reason: "no benchmark artifact cited".into(),
        };
    };
    let Some(art) = artifacts.get(art_id) else {
        return SloRowJudgement {
            slo_id: row.id.clone(),
            name: row.name.clone(),
            state: SloPublishedState::Unmeasured,
            clauses: Vec::new(),
            reason: format!("cited artifact `{art_id}` is absent from evidence_artifacts.toml"),
        };
    };
    let ArtifactWitness::Benchmark(bench) = &art.witness else {
        return SloRowJudgement {
            slo_id: row.id.clone(),
            name: row.name.clone(),
            state: SloPublishedState::Unmeasured,
            clauses: Vec::new(),
            reason: format!("artifact `{art_id}` is not a benchmark artifact"),
        };
    };
    if let Err(scale_err) = check_scale_witness(row, bench) {
        return SloRowJudgement {
            slo_id: row.id.clone(),
            name: row.name.clone(),
            state: SloPublishedState::Unmeasured,
            clauses: Vec::new(),
            reason: scale_err,
        };
    }

    let clauses: Vec<SloClauseJudgement> = row
        .targets
        .iter()
        .map(|t| judge_clause(row, t, bench, artifacts, all_rows))
        .collect();

    if let Some(miss) = clauses
        .iter()
        .find(|c| c.gating && c.state == SloPublishedState::MeasuredMissesTarget)
    {
        return SloRowJudgement {
            slo_id: row.id.clone(),
            name: row.name.clone(),
            state: SloPublishedState::MeasuredMissesTarget,
            reason: format!("clause `{}` missed target: {}", miss.clause, miss.detail),
            clauses,
        };
    }
    if let Some(unm) = clauses
        .iter()
        .find(|c| c.gating && c.state == SloPublishedState::Unmeasured)
    {
        return SloRowJudgement {
            slo_id: row.id.clone(),
            name: row.name.clone(),
            state: SloPublishedState::Unmeasured,
            reason: format!("clause `{}` unmeasured: {}", unm.clause, unm.detail),
            clauses,
        };
    }
    SloRowJudgement {
        slo_id: row.id.clone(),
        name: row.name.clone(),
        state: SloPublishedState::MeasuredMeetsTarget,
        reason: format!(
            "all {} gating target clause(s) met at stated scale from `{art_id}`",
            clauses.iter().filter(|c| c.gating).count()
        ),
        clauses,
    }
}

/// Render every §17 SLO row's recomputed performance state (`unmeasured`,
/// `measured, misses target`, or `measured, meets target`) directly from
/// `registries/slo.toml` and `registries/evidence_artifacts.toml` (`fa-r8zg.44` item 6).
///
/// Both the scoreboard and README consume this derived table — never a
/// hand-written performance claim.
#[must_use]
pub fn render_performance_states_markdown(judgements: &[SloRowJudgement]) -> String {
    let mut out = String::from("| SLO | Operation | Published State | Basis |\n");
    out.push_str("|---|---|---|---|\n");
    for j in judgements {
        let name = j.name.replace('|', "\\|");
        let reason = j.reason.replace('|', "\\|");
        out.push_str(&format!(
            "| `{}` | {} | `{}` | {} |\n",
            j.slo_id,
            name,
            j.state.label(),
            reason
        ));
    }
    out
}
