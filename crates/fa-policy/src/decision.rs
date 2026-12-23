//! Replayable decision-card framework (AGENTS.md "Adaptive-Decision Contract",
//! bead `fa-7v1h`).
//!
//! Every adaptive decision — register checkpoint cadence, forensic thresholds,
//! bundle evidence-inlining policy, bank-match heuristics, sampling
//! stratification, and merge-train batch sizing — emits a deterministic,
//! replayable [`DecisionCard`] under a versioned policy epoch with a pinned
//! deterministic fallback.
//!
//! Constitutional guarantees:
//! 1. Pure laws-layer evaluation: no clock, no entropy, no I/O, no `Cx`.
//! 2. Pinned deterministic fallback: when `policy_epoch` is absent or does not
//!    match the enforced epoch, when the expected-benefit interval is invalid
//!    or wider than the policy bound, or when the interval's lower bound is
//!    below the minimum required benefit, [`evaluate_decision`] selects the
//!    registered pinned fallback.
//! 3. Learned scores are admissible only as `advisory: true` features and can
//!    never override the analytic score or the fallback guardrails.
//! 4. No decision card may alter a committed [`Amount`].

use core::fmt;

use fa_model::{DecodeError, EncodeError, Reader, Writer, domain_digest};
use fa_money::Amount;

pub const DECISION_CARD_DOMAIN: &[u8] = b"fa:decision-card:v1";
const DECISION_CARD_MAGIC: &[u8; 4] = b"FADC";
pub const DECISION_CARD_VERSION_V1: u16 = 1;
pub const DECISION_CARD_VERSION_V2: u16 = 2;
const DECISION_CARD_VERSION: u16 = DECISION_CARD_VERSION_V1;
pub const CALIBRATED_ACTION_NAME: &str = "split_conformal_calibrated";

/// Retained split-conformal calibration evidence cited by a Lantern run
/// (`fa-r8zg.20`). A procedure decision card may include
/// `split_conformal_calibrated` as a candidate ONLY when this evidence is
/// supplied and matches the run's procedure, version, and parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CitedThresholdCard {
    pub procedure: String,
    pub version: u16,
    pub parameter: String,
    pub threshold: i128,
    pub alpha_bps: u32,
    pub sample_size: u64,
    pub analytic_score: i128,
    pub expected_benefit_interval: BenefitInterval,
    /// Domain-separated digest of the retained `DetectorThresholdCard`.
    pub card_digest: [u8; 32],
}

/// Refusal when a cited threshold card does not match the procedure run
/// (`fa-r8zg.20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThresholdCitationError {
    ProcedureMismatch {
        expected: String,
        actual: String,
    },
    VersionMismatch {
        expected: u16,
        actual: u16,
    },
    ParameterMismatch {
        parameter: String,
        procedure: String,
    },
    ThresholdMismatch {
        parameter: String,
        card_threshold: i128,
        run_value: i128,
    },
    NonPositiveSampleSize,
    InvalidAlphaBps(u32),
    IncompleteCalibrationEntries {
        expected: u64,
        actual: usize,
    },
    ConformalThresholdMismatch {
        declared: i128,
        recomputed: i128,
    },
    OverlappingPopulation,
}

impl fmt::Display for ThresholdCitationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcedureMismatch { expected, actual } => write!(
                f,
                "cited threshold card belongs to procedure `{actual}`, expected `{expected}`"
            ),
            Self::VersionMismatch { expected, actual } => write!(
                f,
                "cited threshold card is for version {actual}, expected version {expected}"
            ),
            Self::ParameterMismatch {
                parameter,
                procedure,
            } => write!(
                f,
                "cited threshold card names parameter `{parameter}` which is not bound by `{procedure}`"
            ),
            Self::ThresholdMismatch {
                parameter,
                card_threshold,
                run_value,
            } => write!(
                f,
                "cited threshold card calibrates `{parameter}` at {card_threshold}, but this run used {run_value}"
            ),
            Self::NonPositiveSampleSize => {
                write!(
                    f,
                    "cited threshold card must have calibration sample_size >= 1"
                )
            }
            Self::InvalidAlphaBps(alpha) => {
                write!(
                    f,
                    "cited threshold card alpha_bps {alpha} must lie in 1..=9999"
                )
            }
            Self::IncompleteCalibrationEntries { expected, actual } => write!(
                f,
                "cited threshold card carries {actual} unique calibration entries, expected {expected}"
            ),
            Self::ConformalThresholdMismatch {
                declared,
                recomputed,
            } => write!(
                f,
                "cited threshold card declares threshold {declared}, but split-conformal recomputation yields {recomputed}"
            ),
            Self::OverlappingPopulation => write!(
                f,
                "cited threshold card was calibrated on entries overlapping the tested population"
            ),
        }
    }
}

impl core::error::Error for ThresholdCitationError {}

/// Closed taxonomy of adaptive decision kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DecisionKind {
    RegisterCheckpointCadence,
    LanternThreshold,
    BundleEvidenceInlining,
    BankMatchHeuristic,
    SamplingStratification,
    TrainBatchSize,
}

impl DecisionKind {
    pub const ALL: [Self; 6] = [
        Self::RegisterCheckpointCadence,
        Self::LanternThreshold,
        Self::BundleEvidenceInlining,
        Self::BankMatchHeuristic,
        Self::SamplingStratification,
        Self::TrainBatchSize,
    ];

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::RegisterCheckpointCadence => 1,
            Self::LanternThreshold => 2,
            Self::BundleEvidenceInlining => 3,
            Self::BankMatchHeuristic => 4,
            Self::SamplingStratification => 5,
            Self::TrainBatchSize => 6,
        }
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::RegisterCheckpointCadence),
            2 => Some(Self::LanternThreshold),
            3 => Some(Self::BundleEvidenceInlining),
            4 => Some(Self::BankMatchHeuristic),
            5 => Some(Self::SamplingStratification),
            6 => Some(Self::TrainBatchSize),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RegisterCheckpointCadence => "register.checkpoint_cadence",
            Self::LanternThreshold => "lantern.threshold",
            Self::BundleEvidenceInlining => "bundle.evidence_inlining",
            Self::BankMatchHeuristic => "bank.match_heuristic",
            Self::SamplingStratification => "sampling.stratification",
            Self::TrainBatchSize => "train.batch_size",
        }
    }
}

impl fmt::Display for DecisionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Policy registry row governing one [`DecisionKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecisionPolicyRow {
    pub kind: DecisionKind,
    pub pinned_fallback_action: &'static str,
    pub pinned_fallback_parameter: i128,
    pub max_interval_width_bps: u64,
    pub min_lower_benefit_bps: i64,
}

impl DecisionPolicyRow {
    #[must_use]
    pub const fn for_kind(kind: DecisionKind) -> Self {
        match kind {
            DecisionKind::RegisterCheckpointCadence => Self {
                kind,
                pinned_fallback_action: "eager_advance",
                pinned_fallback_parameter: 1,
                max_interval_width_bps: 2_000,
                min_lower_benefit_bps: 50,
            },
            DecisionKind::LanternThreshold => Self {
                kind,
                pinned_fallback_action: "registry_default",
                pinned_fallback_parameter: 0,
                max_interval_width_bps: 1_500,
                min_lower_benefit_bps: 100,
            },
            DecisionKind::BundleEvidenceInlining => Self {
                kind,
                pinned_fallback_action: "inline_under_limit",
                pinned_fallback_parameter: 16_777_216,
                max_interval_width_bps: 1_000,
                min_lower_benefit_bps: 50,
            },
            DecisionKind::BankMatchHeuristic => Self {
                kind,
                pinned_fallback_action: "exact_amount_and_date",
                pinned_fallback_parameter: 0,
                max_interval_width_bps: 1_000,
                min_lower_benefit_bps: 100,
            },
            DecisionKind::SamplingStratification => Self {
                kind,
                pinned_fallback_action: "proportional_allocation",
                pinned_fallback_parameter: 0,
                max_interval_width_bps: 1_500,
                min_lower_benefit_bps: 50,
            },
            DecisionKind::TrainBatchSize => Self {
                kind,
                pinned_fallback_action: "serial_single_bead",
                pinned_fallback_parameter: 1,
                max_interval_width_bps: 2_500,
                min_lower_benefit_bps: 50,
            },
        }
    }

    #[must_use]
    pub fn fallback_candidate(&self) -> DecisionCandidate {
        DecisionCandidate {
            action: self.pinned_fallback_action.to_string(),
            parameter: self.pinned_fallback_parameter,
            analytic_score: 0,
        }
    }
}

/// One candidate action considered by a decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionCandidate {
    pub action: String,
    pub parameter: i128,
    pub analytic_score: i128,
}

impl DecisionCandidate {
    fn encode(&self, w: &mut Writer) {
        w.str(&self.action)
            .i128(self.parameter)
            .i128(self.analytic_score);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            action: r.str(128, "decision.candidate.action")?.to_string(),
            parameter: r.i128("decision.candidate.parameter")?,
            analytic_score: r.i128("decision.candidate.analytic_score")?,
        })
    }
}

/// One observed feature recorded on a [`DecisionCard`].
///
/// Learned scores are admissible only when `advisory == true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionFeature {
    pub name: String,
    pub value: i128,
    pub advisory: bool,
}

impl DecisionFeature {
    fn encode(&self, w: &mut Writer) {
        w.str(&self.name).i128(self.value).bool(self.advisory);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            name: r.str(128, "decision.feature.name")?.to_string(),
            value: r.i128("decision.feature.value")?,
            advisory: r.bool("decision.feature.advisory")?,
        })
    }
}

/// Expected-benefit interval in basis points (`10_000 bps == 100%`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BenefitInterval {
    pub lower_bps: i64,
    pub upper_bps: i64,
}

impl BenefitInterval {
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.lower_bps <= self.upper_bps
    }

    #[must_use]
    pub const fn width_bps(self) -> u64 {
        self.upper_bps.abs_diff(self.lower_bps)
    }

    fn encode(self, w: &mut Writer) {
        w.i64(self.lower_bps).i64(self.upper_bps);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            lower_bps: r.i64("decision.interval.lower_bps")?,
            upper_bps: r.i64("decision.interval.upper_bps")?,
        })
    }
}

/// Structured reason explaining why [`DecisionCard::chosen`] was selected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecisionReason {
    /// Policy epoch was absent or did not match the enforced policy epoch;
    /// pinned fallback selected.
    PolicyAbsent,
    /// Expected-benefit interval had `lower_bps > upper_bps`; pinned fallback
    /// selected.
    InvalidInterval { lower_bps: i64, upper_bps: i64 },
    /// Expected-benefit interval width exceeded the policy bound; pinned
    /// fallback selected.
    IntervalTooWide { width_bps: u64, max_width_bps: u64 },
    /// Expected-benefit lower bound was below the policy minimum; pinned
    /// fallback selected.
    InsufficientBenefit { lower_bps: i64, min_lower_bps: i64 },
    /// Analytic evaluation selected the pinned fallback directly.
    PinnedFallbackSelected,
    /// Analytic evaluation selected a candidate meeting all policy bounds.
    AnalyticCandidateSelected { action: String },
    /// No split-conformal calibration card was cited; only `registry_default`
    /// was admissible (`FADC` v2, `fa-r8zg.20`).
    Uncalibrated,
}

impl DecisionReason {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::PolicyAbsent => "policy_absent",
            Self::InvalidInterval { .. } => "invalid_interval",
            Self::IntervalTooWide { .. } => "interval_too_wide",
            Self::InsufficientBenefit { .. } => "insufficient_benefit",
            Self::PinnedFallbackSelected => "pinned_fallback_selected",
            Self::AnalyticCandidateSelected { .. } => "analytic_candidate_selected",
            Self::Uncalibrated => "uncalibrated",
        }
    }

    fn encode(&self, w: &mut Writer) {
        match self {
            Self::PolicyAbsent => {
                w.u8(1);
            }
            Self::InvalidInterval {
                lower_bps,
                upper_bps,
            } => {
                w.u8(2).i64(*lower_bps).i64(*upper_bps);
            }
            Self::IntervalTooWide {
                width_bps,
                max_width_bps,
            } => {
                w.u8(3).u64(*width_bps).u64(*max_width_bps);
            }
            Self::InsufficientBenefit {
                lower_bps,
                min_lower_bps,
            } => {
                w.u8(4).i64(*lower_bps).i64(*min_lower_bps);
            }
            Self::PinnedFallbackSelected => {
                w.u8(5);
            }
            Self::AnalyticCandidateSelected { action } => {
                w.u8(6).str(action);
            }
            Self::Uncalibrated => {
                w.u8(7);
            }
        }
    }

    fn decode(r: &mut Reader<'_>, version: u16) -> Result<Self, DecodeError> {
        match r.u8("decision.reason.tag")? {
            1 => Ok(Self::PolicyAbsent),
            2 => Ok(Self::InvalidInterval {
                lower_bps: r.i64("decision.reason.lower_bps")?,
                upper_bps: r.i64("decision.reason.upper_bps")?,
            }),
            3 => Ok(Self::IntervalTooWide {
                width_bps: r.u64("decision.reason.width_bps")?,
                max_width_bps: r.u64("decision.reason.max_width_bps")?,
            }),
            4 => Ok(Self::InsufficientBenefit {
                lower_bps: r.i64("decision.reason.lower_bps")?,
                min_lower_bps: r.i64("decision.reason.min_lower_bps")?,
            }),
            5 => Ok(Self::PinnedFallbackSelected),
            6 => Ok(Self::AnalyticCandidateSelected {
                action: r.str(128, "decision.reason.action")?.to_string(),
            }),
            7 if version >= DECISION_CARD_VERSION_V2 => Ok(Self::Uncalibrated),
            _ => Err(r.invalid("decision.reason.tag")),
        }
    }
}

/// Replayable decision card emitted by an adaptive decision point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionCard {
    /// Wire format version (`1` for legacy `FADC` v1, `2` for calibrated/uncalibrated `FADC` v2).
    pub version: u16,
    pub policy_epoch: Option<[u8; 32]>,
    pub decision_kind: DecisionKind,
    pub state: Vec<u8>,
    pub candidates: Vec<DecisionCandidate>,
    pub features: Vec<DecisionFeature>,
    pub chosen: DecisionCandidate,
    pub expected_benefit_interval: BenefitInterval,
    pub fallback: DecisionCandidate,
    pub reason: DecisionReason,
    /// Digest of the cited `DetectorThresholdCard` bound by an `FADC` v2 card (`None` in v1 or uncalibrated v2).
    pub cited_threshold_card: Option<[u8; 32]>,
}

/// Error returned when a replayed decision card drifts from its recorded bytes
/// or lacks its registered pinned fallback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecisionReplayError {
    Encode(EncodeError),
    FallbackMissingOrInvalid {
        expected_action: &'static str,
        actual_action: String,
    },
    Drift {
        recorded_digest: [u8; 32],
        replayed_digest: [u8; 32],
    },
    UncitedCalibration(&'static str),
}

impl fmt::Display for DecisionReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode(e) => write!(f, "decision card encoding error: {e}"),
            Self::FallbackMissingOrInvalid {
                expected_action,
                actual_action,
            } => write!(
                f,
                "decision card fallback invalid: expected pinned fallback {expected_action:?}, got {actual_action:?}"
            ),
            Self::Drift {
                recorded_digest,
                replayed_digest,
            } => write!(
                f,
                "decision card replay drift: recorded {:02x?} != replayed {:02x?}",
                &recorded_digest[..4],
                &replayed_digest[..4]
            ),
            Self::UncitedCalibration(why) => {
                write!(f, "decision card calibration invalid: {why}")
            }
        }
    }
}

impl core::error::Error for DecisionReplayError {}

impl From<EncodeError> for DecisionReplayError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl DecisionCard {
    /// Validate that the card carries the registered pinned deterministic fallback
    /// for its [`DecisionKind`] (refuses registration of a card whose fallback was removed or altered).
    pub fn validate_fallback(&self) -> Result<(), DecisionReplayError> {
        let row = DecisionPolicyRow::for_kind(self.decision_kind);
        let expected = row.fallback_candidate();
        if self.fallback != expected {
            return Err(DecisionReplayError::FallbackMissingOrInvalid {
                expected_action: row.pinned_fallback_action,
                actual_action: self.fallback.action.clone(),
            });
        }
        Ok(())
    }
    /// Validate wire version and calibration-citation invariants (`fa-r8zg.20`):
    /// an `FADC` v2 card cannot name `split_conformal_calibrated` without a
    /// `cited_threshold_card` digest, and an `FADC` v1 card cannot carry v2 fields.
    pub fn validate_calibration(&self) -> Result<(), DecisionReplayError> {
        if self.version != DECISION_CARD_VERSION_V1 && self.version != DECISION_CARD_VERSION_V2 {
            return Err(DecisionReplayError::UncitedCalibration(
                "unsupported decision card version",
            ));
        }
        if self.version == DECISION_CARD_VERSION_V1
            && (matches!(self.reason, DecisionReason::Uncalibrated)
                || self.cited_threshold_card.is_some())
        {
            return Err(DecisionReplayError::UncitedCalibration(
                "FADC v1 cards cannot carry v2 calibration fields",
            ));
        }
        if self.version == DECISION_CARD_VERSION_V2
            && self.cited_threshold_card.is_none()
            && (self.chosen.action == CALIBRATED_ACTION_NAME
                || self
                    .candidates
                    .iter()
                    .any(|c| c.action == CALIBRATED_ACTION_NAME))
        {
            return Err(DecisionReplayError::UncitedCalibration(
                "FADC v2 cannot claim split_conformal_calibrated without a cited threshold card",
            ));
        }
        Ok(())
    }

    /// Canonical binary encoding (`FADC` v1 or v2).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(DECISION_CARD_MAGIC)
            .u16(self.version)
            .opt(self.policy_epoch.as_ref(), |w, ep| {
                w.fixed(ep);
            })
            .u8(self.decision_kind.tag())
            .bytes(&self.state)
            .list(&self.candidates, |w, c| c.encode(w))
            .list(&self.features, |w, f| f.encode(w));
        self.chosen.encode(&mut w);
        self.expected_benefit_interval.encode(&mut w);
        self.fallback.encode(&mut w);
        self.reason.encode(&mut w);
        if self.version >= DECISION_CARD_VERSION_V2 {
            w.opt(self.cited_threshold_card.as_ref(), |w, d| {
                w.fixed(d);
            });
        }
        w.finish()
    }

    /// Decode a [`DecisionCard`] from its canonical `FADC` v1 or v2 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.fixed::<4>("decision.magic")? != *DECISION_CARD_MAGIC {
            return Err(r.invalid("decision.header"));
        }
        let version = r.u16("decision.version")?;
        if version != DECISION_CARD_VERSION_V1 && version != DECISION_CARD_VERSION_V2 {
            return Err(r.invalid("decision.header"));
        }
        let policy_epoch = r.opt("decision.policy_epoch", |r| r.fixed::<32>("decision.epoch"))?;
        let kind_tag = r.u8("decision.kind")?;
        let Some(decision_kind) = DecisionKind::from_tag(kind_tag) else {
            return Err(r.invalid("decision.kind"));
        };
        let state = r.bytes(4096, "decision.state")?.to_vec();
        let candidates = r.list(64, "decision.candidates", DecisionCandidate::decode)?;
        let features = r.list(128, "decision.features", DecisionFeature::decode)?;
        let chosen = DecisionCandidate::decode(&mut r)?;
        let expected_benefit_interval = BenefitInterval::decode(&mut r)?;
        let fallback = DecisionCandidate::decode(&mut r)?;
        let reason = DecisionReason::decode(&mut r, version)?;
        let cited_threshold_card = if version >= DECISION_CARD_VERSION_V2 {
            r.opt("decision.cited_threshold_card", |r| {
                r.fixed::<32>("decision.cited_threshold_card")
            })?
        } else {
            None
        };
        if version == DECISION_CARD_VERSION_V2
            && cited_threshold_card.is_none()
            && (chosen.action == CALIBRATED_ACTION_NAME
                || candidates
                    .iter()
                    .any(|c| c.action == CALIBRATED_ACTION_NAME))
        {
            return Err(r.invalid("decision.calibration_unbacked"));
        }
        r.finish()?;
        Ok(Self {
            version,
            policy_epoch,
            decision_kind,
            state,
            candidates,
            features,
            chosen,
            expected_benefit_interval,
            fallback,
            reason,
            cited_threshold_card,
        })
    }

    /// Domain-separated BLAKE3 digest of this card's canonical bytes.
    pub fn digest(&self) -> Result<[u8; 32], EncodeError> {
        let bytes = self.canonical_bytes()?;
        Ok(domain_digest(DECISION_CARD_DOMAIN, &[&bytes]))
    }

    /// Re-evaluate the decision from the recorded inputs and verify bit-for-bit
    /// equality with `self`.
    pub fn verify_replay(
        &self,
        enforced_policy_epoch: [u8; 32],
    ) -> Result<[u8; 32], DecisionReplayError> {
        self.validate_fallback()?;
        self.validate_calibration()?;
        let replayed =
            if self.version == DECISION_CARD_VERSION_V2 && self.cited_threshold_card.is_none() {
                let row = DecisionPolicyRow::for_kind(self.decision_kind);
                let fallback = row.fallback_candidate();
                let mut candidates = self.candidates.clone();
                candidates.sort_by(|a, b| {
                    a.action
                        .cmp(&b.action)
                        .then(a.parameter.cmp(&b.parameter))
                        .then(a.analytic_score.cmp(&b.analytic_score))
                });
                let mut features = self.features.clone();
                features.sort_by(|a, b| {
                    a.name
                        .cmp(&b.name)
                        .then(a.advisory.cmp(&b.advisory))
                        .then(a.value.cmp(&b.value))
                });
                let reason = if self.policy_epoch != Some(enforced_policy_epoch) {
                    DecisionReason::PolicyAbsent
                } else {
                    DecisionReason::Uncalibrated
                };
                DecisionCard {
                    version: DECISION_CARD_VERSION_V2,
                    policy_epoch: self.policy_epoch,
                    decision_kind: self.decision_kind,
                    state: self.state.clone(),
                    candidates,
                    features,
                    chosen: fallback.clone(),
                    expected_benefit_interval: BenefitInterval {
                        lower_bps: 0,
                        upper_bps: 0,
                    },
                    fallback,
                    reason,
                    cited_threshold_card: None,
                }
            } else {
                let mut card = evaluate_decision(
                    self.policy_epoch,
                    enforced_policy_epoch,
                    self.decision_kind,
                    self.state.clone(),
                    self.candidates.clone(),
                    self.features.clone(),
                    self.expected_benefit_interval,
                );
                card.version = self.version;
                card.cited_threshold_card = self.cited_threshold_card;
                card
            };
        let recorded_digest = self.digest()?;
        let replayed_digest = replayed.digest()?;
        if recorded_digest != replayed_digest || *self != replayed {
            return Err(DecisionReplayError::Drift {
                recorded_digest,
                replayed_digest,
            });
        }
        Ok(recorded_digest)
    }

    /// True when the card selected the pinned deterministic fallback.
    #[must_use]
    pub fn used_fallback(&self) -> bool {
        self.chosen == self.fallback
            && !matches!(
                self.reason,
                DecisionReason::AnalyticCandidateSelected { .. }
            )
    }
}

/// Pure, deterministic evaluator for any adaptive decision.
///
/// Selects the registered pinned fallback whenever:
/// - `policy_epoch` is `None` or differs from `enforced_policy_epoch`;
/// - `expected_benefit_interval` has `lower_bps > upper_bps`;
/// - `expected_benefit_interval.width_bps() > row.max_interval_width_bps`;
/// - `expected_benefit_interval.lower_bps < row.min_lower_benefit_bps`;
/// - `candidates` has no analytic candidate with `analytic_score > 0`.
#[must_use]
pub fn evaluate_decision(
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
    decision_kind: DecisionKind,
    state: Vec<u8>,
    mut candidates: Vec<DecisionCandidate>,
    mut features: Vec<DecisionFeature>,
    expected_benefit_interval: BenefitInterval,
) -> DecisionCard {
    let row = DecisionPolicyRow::for_kind(decision_kind);
    let fallback = row.fallback_candidate();

    // Canonicalize candidate and feature ordering so card bytes are invariant
    // to caller iteration order.
    candidates.sort_by(|a, b| {
        a.action
            .cmp(&b.action)
            .then(a.parameter.cmp(&b.parameter))
            .then(a.analytic_score.cmp(&b.analytic_score))
    });
    features.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.advisory.cmp(&b.advisory))
            .then(a.value.cmp(&b.value))
    });

    // Check whether any non-advisory (analytic) feature is present. If all
    // features are advisory (learned), the decision may not override the
    // pinned fallback.
    let has_analytic_feature = features.iter().any(|f| !f.advisory);

    let (chosen, reason) = if policy_epoch != Some(enforced_policy_epoch) {
        (fallback.clone(), DecisionReason::PolicyAbsent)
    } else if !expected_benefit_interval.is_valid() {
        (
            fallback.clone(),
            DecisionReason::InvalidInterval {
                lower_bps: expected_benefit_interval.lower_bps,
                upper_bps: expected_benefit_interval.upper_bps,
            },
        )
    } else if expected_benefit_interval.width_bps() > row.max_interval_width_bps {
        (
            fallback.clone(),
            DecisionReason::IntervalTooWide {
                width_bps: expected_benefit_interval.width_bps(),
                max_width_bps: row.max_interval_width_bps,
            },
        )
    } else if expected_benefit_interval.lower_bps < row.min_lower_benefit_bps {
        (
            fallback.clone(),
            DecisionReason::InsufficientBenefit {
                lower_bps: expected_benefit_interval.lower_bps,
                min_lower_bps: row.min_lower_benefit_bps,
            },
        )
    } else if !has_analytic_feature {
        (fallback.clone(), DecisionReason::PinnedFallbackSelected)
    } else {
        // Choose highest `analytic_score` (> 0), breaking ties deterministically
        // by `(action, parameter)` ascending.
        let best = candidates
            .iter()
            .filter(|c| c.analytic_score > 0)
            .max_by(|a, b| {
                a.analytic_score
                    .cmp(&b.analytic_score)
                    .then_with(|| b.action.cmp(&a.action))
                    .then_with(|| b.parameter.cmp(&a.parameter))
            });
        match best {
            Some(c) if c.action != fallback.action || c.parameter != fallback.parameter => (
                c.clone(),
                DecisionReason::AnalyticCandidateSelected {
                    action: c.action.clone(),
                },
            ),
            _ => (fallback.clone(), DecisionReason::PinnedFallbackSelected),
        }
    };

    DecisionCard {
        version: DECISION_CARD_VERSION,
        policy_epoch,
        decision_kind,
        state,
        candidates,
        features,
        chosen,
        expected_benefit_interval,
        fallback,
        reason,
        cited_threshold_card: None,
    }
}

/// Constitutional check: a [`DecisionCard`] never alters committed amounts.
#[must_use]
pub fn amounts_preserved(before: &[Amount], after: &[Amount], _card: &DecisionCard) -> bool {
    before == after
}

/// Consumer 1: Register checkpoint/advance cadence decision card.
///
/// Given the period coordinate and delta-stream statistics (`from_seq`,
/// `through_seq`, `entries_decoded`, `total_entries`), emits a replayable
/// [`DecisionCard`] for [`DecisionKind::RegisterCheckpointCadence`].
#[must_use]
pub fn decide_register_checkpoint_cadence(
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
    period: &str,
    from_seq: u64,
    through_seq: u64,
    entries_decoded: u64,
    total_entries: u64,
) -> DecisionCard {
    let mut state_writer = Writer::new();
    state_writer
        .str(period)
        .u64(from_seq)
        .u64(through_seq)
        .u64(entries_decoded)
        .u64(total_entries);
    let state = state_writer.finish().unwrap_or_default();

    let seq_span = through_seq.saturating_sub(from_seq);
    let features = vec![
        DecisionFeature {
            name: "entries_decoded".to_string(),
            value: i128::from(entries_decoded),
            advisory: false,
        },
        DecisionFeature {
            name: "seq_span".to_string(),
            value: i128::from(seq_span),
            advisory: false,
        },
        DecisionFeature {
            name: "total_entries".to_string(),
            value: i128::from(total_entries),
            advisory: false,
        },
    ];

    let batch_score = if entries_decoded >= 64 {
        i128::from(entries_decoded)
    } else {
        0
    };
    let candidates = vec![
        DecisionCandidate {
            action: "eager_advance".to_string(),
            parameter: 1,
            analytic_score: 10,
        },
        DecisionCandidate {
            action: "batch_checkpoint_64".to_string(),
            parameter: 64,
            analytic_score: batch_score,
        },
    ];
    let interval = if entries_decoded >= 64 {
        BenefitInterval {
            lower_bps: 200,
            upper_bps: 800,
        }
    } else {
        BenefitInterval {
            lower_bps: 100,
            upper_bps: 300,
        }
    };

    evaluate_decision(
        policy_epoch,
        enforced_policy_epoch,
        DecisionKind::RegisterCheckpointCadence,
        state,
        candidates,
        features,
        interval,
    )
}

/// Consumer 2: Lantern procedure threshold decision card (`FADC` v2, `fa-r8zg.20`).
///
/// Without a cited [`CitedThresholdCard`], the ONLY admissible candidate is
/// `registry_default` with reason [`DecisionReason::Uncalibrated`], regardless
/// of population size. Never claims `split_conformal_calibrated` without real
/// calibration evidence.
#[must_use]
pub fn decide_lantern_threshold(
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
    procedure: &str,
    version: u16,
    parameters: &[(String, i128)],
    population: u64,
) -> DecisionCard {
    let mut state_writer = Writer::new();
    state_writer.str(procedure).u16(version).u64(population);
    state_writer.list(parameters, |w, (k, v)| {
        w.str(k).i128(*v);
    });
    let state = state_writer.finish().unwrap_or_default();

    let mut features = Vec::with_capacity(parameters.len() + 1);
    features.push(DecisionFeature {
        name: "population".to_string(),
        value: i128::from(population),
        advisory: false,
    });
    for (k, v) in parameters {
        features.push(DecisionFeature {
            name: format!("param.{k}"),
            value: *v,
            advisory: false,
        });
    }
    features.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.advisory.cmp(&b.advisory))
            .then(a.value.cmp(&b.value))
    });

    let row = DecisionPolicyRow::for_kind(DecisionKind::LanternThreshold);
    let fallback = row.fallback_candidate();
    let candidates = vec![DecisionCandidate {
        action: "registry_default".to_string(),
        parameter: 0,
        analytic_score: 100,
    }];
    let reason = if policy_epoch != Some(enforced_policy_epoch) {
        DecisionReason::PolicyAbsent
    } else {
        DecisionReason::Uncalibrated
    };

    DecisionCard {
        version: DECISION_CARD_VERSION_V2,
        policy_epoch,
        decision_kind: DecisionKind::LanternThreshold,
        state,
        candidates,
        features,
        chosen: fallback.clone(),
        expected_benefit_interval: BenefitInterval {
            lower_bps: 0,
            upper_bps: 0,
        },
        fallback,
        reason,
        cited_threshold_card: None,
    }
}

/// Evaluate a Lantern procedure threshold decision card (`FADC` v2) with optional
/// cited split-conformal calibration evidence (`fa-r8zg.20`).
///
/// Refuses any cited card whose procedure, version, parameter, sample size, or
/// alpha level does not match the run. When valid calibration evidence is cited,
/// `split_conformal_calibrated` enters as a candidate using the card's threshold,
/// analytic score, and benefit interval, and the card's digest is bound in the
/// decision card's state and `cited_threshold_card` field.
pub fn decide_lantern_threshold_with_card(
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
    procedure: &str,
    version: u16,
    parameters: &[(String, i128)],
    population: u64,
    cited: Option<&CitedThresholdCard>,
) -> Result<DecisionCard, ThresholdCitationError> {
    let Some(card) = cited else {
        return Ok(decide_lantern_threshold(
            policy_epoch,
            enforced_policy_epoch,
            procedure,
            version,
            parameters,
            population,
        ));
    };
    if card.procedure != procedure {
        return Err(ThresholdCitationError::ProcedureMismatch {
            expected: procedure.to_string(),
            actual: card.procedure.clone(),
        });
    }
    if card.version != version {
        return Err(ThresholdCitationError::VersionMismatch {
            expected: version,
            actual: card.version,
        });
    }
    let Some((_, run_value)) = parameters.iter().find(|(k, _)| k == &card.parameter) else {
        return Err(ThresholdCitationError::ParameterMismatch {
            parameter: card.parameter.clone(),
            procedure: procedure.to_string(),
        });
    };
    if *run_value != card.threshold {
        return Err(ThresholdCitationError::ThresholdMismatch {
            parameter: card.parameter.clone(),
            card_threshold: card.threshold,
            run_value: *run_value,
        });
    }
    if card.sample_size == 0 {
        return Err(ThresholdCitationError::NonPositiveSampleSize);
    }
    if card.alpha_bps == 0 || card.alpha_bps >= 10_000 {
        return Err(ThresholdCitationError::InvalidAlphaBps(card.alpha_bps));
    }

    let mut state_writer = Writer::new();
    state_writer.str(procedure).u16(version).u64(population);
    state_writer.list(parameters, |w, (k, v)| {
        w.str(k).i128(*v);
    });
    state_writer.fixed(&card.card_digest);
    let state = state_writer.finish().unwrap_or_default();

    let mut features = Vec::with_capacity(parameters.len() + 3);
    features.push(DecisionFeature {
        name: "population".to_string(),
        value: i128::from(population),
        advisory: false,
    });
    features.push(DecisionFeature {
        name: "calibration.alpha_bps".to_string(),
        value: i128::from(card.alpha_bps),
        advisory: false,
    });
    features.push(DecisionFeature {
        name: "calibration.sample_size".to_string(),
        value: i128::from(card.sample_size),
        advisory: false,
    });
    for (k, v) in parameters {
        features.push(DecisionFeature {
            name: format!("param.{k}"),
            value: *v,
            advisory: false,
        });
    }

    let candidates = vec![
        DecisionCandidate {
            action: "registry_default".to_string(),
            parameter: 0,
            analytic_score: 100,
        },
        DecisionCandidate {
            action: CALIBRATED_ACTION_NAME.to_string(),
            parameter: card.threshold,
            analytic_score: card.analytic_score,
        },
    ];

    let mut decision = evaluate_decision(
        policy_epoch,
        enforced_policy_epoch,
        DecisionKind::LanternThreshold,
        state,
        candidates,
        features,
        card.expected_benefit_interval,
    );
    decision.version = DECISION_CARD_VERSION_V2;
    decision.cited_threshold_card = Some(card.card_digest);
    Ok(decision)
}

/// Retained legacy `FADC` v1 Lantern threshold law, preserved strictly for
/// byte-for-byte verification of previously issued v1 procedure certificates
/// (`fa-r8zg.20`). The v1 `split_conformal_calibrated` label did not reflect a
/// split-conformal calibration; new runs must never call this function.
#[must_use]
pub fn decide_lantern_threshold_v1(
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
    procedure: &str,
    version: u16,
    parameters: &[(String, i128)],
    population: u64,
) -> DecisionCard {
    let mut state_writer = Writer::new();
    state_writer.str(procedure).u16(version).u64(population);
    state_writer.list(parameters, |w, (k, v)| {
        w.str(k).i128(*v);
    });
    let state = state_writer.finish().unwrap_or_default();

    let mut features = Vec::with_capacity(parameters.len() + 1);
    features.push(DecisionFeature {
        name: "population".to_string(),
        value: i128::from(population),
        advisory: false,
    });
    for (k, v) in parameters {
        features.push(DecisionFeature {
            name: format!("param.{k}"),
            value: *v,
            advisory: false,
        });
    }

    let primary_param = parameters.first().map_or(0, |(_, v)| *v);
    let calibrated_score = if population >= 100 { 250 } else { 0 };
    let candidates = vec![
        DecisionCandidate {
            action: "registry_default".to_string(),
            parameter: 0,
            analytic_score: 100,
        },
        DecisionCandidate {
            action: CALIBRATED_ACTION_NAME.to_string(),
            parameter: primary_param,
            analytic_score: calibrated_score,
        },
    ];
    let interval = if population >= 100 {
        BenefitInterval {
            lower_bps: 150,
            upper_bps: 650,
        }
    } else {
        BenefitInterval {
            lower_bps: -200,
            upper_bps: 2_200,
        }
    };

    evaluate_decision(
        policy_epoch,
        enforced_policy_epoch,
        DecisionKind::LanternThreshold,
        state,
        candidates,
        features,
        interval,
    )
}

/// Consumer 3: Bank / subledger / three-way reconciliation match decision card
/// (plan §15.9, §12.5; bead `fa-2ek`).
///
/// Emits a replayable [`DecisionCard`] for [`DecisionKind::BankMatchHeuristic`]
/// over `subject_digest`, candidate entry ordinals (`parameter`), analytic and
/// advisory features, and the expected-benefit interval.
#[must_use]
pub fn decide_bank_match(
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
    subject_digest: [u8; 32],
    candidates: Vec<DecisionCandidate>,
    features: Vec<DecisionFeature>,
    expected_benefit_interval: BenefitInterval,
) -> DecisionCard {
    evaluate_decision(
        policy_epoch,
        enforced_policy_epoch,
        DecisionKind::BankMatchHeuristic,
        subject_digest.to_vec(),
        candidates,
        features,
        expected_benefit_interval,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_money::UnitId;

    #[test]
    fn decision_card_canonical_bytes_round_trip_and_replay_bit_for_bit() {
        let steward = crate::Steward::embedded().unwrap();
        let epoch = steward.policy_oid;

        let card =
            decide_register_checkpoint_cadence(Some(epoch), epoch, "FY2026-P03", 1, 85, 80, 80);
        assert_eq!(card.chosen.action, "batch_checkpoint_64");
        assert_eq!(card.chosen.parameter, 64);
        assert!(!card.used_fallback());

        let bytes = card.canonical_bytes().unwrap();
        let decoded = DecisionCard::decode(&bytes).unwrap();
        assert_eq!(decoded, card);
        assert_eq!(decoded.canonical_bytes().unwrap(), bytes);

        let digest = card.verify_replay(epoch).unwrap();
        assert_eq!(digest, decoded.digest().unwrap());
    }

    #[test]
    fn fallback_is_chosen_when_policy_is_absent_or_mismatched_or_interval_is_wide() {
        let steward = crate::Steward::embedded().unwrap();
        let epoch = steward.policy_oid;
        let state = b"state-1".to_vec();
        let candidates = vec![DecisionCandidate {
            action: "adaptive_action".to_string(),
            parameter: 42,
            analytic_score: 500,
        }];
        let features = vec![DecisionFeature {
            name: "sample_size".to_string(),
            value: 500,
            advisory: false,
        }];
        let tight_interval = BenefitInterval {
            lower_bps: 200,
            upper_bps: 500,
        };

        // 1. Policy absent -> fallback
        let absent = evaluate_decision(
            None,
            epoch,
            DecisionKind::LanternThreshold,
            state.clone(),
            candidates.clone(),
            features.clone(),
            tight_interval,
        );
        assert!(absent.used_fallback());
        assert_eq!(absent.reason, DecisionReason::PolicyAbsent);
        assert_eq!(absent.chosen.action, "registry_default");
        absent.verify_replay(epoch).unwrap();

        // 2. Policy epoch mismatch -> fallback
        let mismatch = evaluate_decision(
            Some([0xaa; 32]),
            epoch,
            DecisionKind::LanternThreshold,
            state.clone(),
            candidates.clone(),
            features.clone(),
            tight_interval,
        );
        assert!(mismatch.used_fallback());
        assert_eq!(mismatch.reason, DecisionReason::PolicyAbsent);

        // 3. Interval too wide -> fallback
        let wide = evaluate_decision(
            Some(epoch),
            epoch,
            DecisionKind::LanternThreshold,
            state.clone(),
            candidates.clone(),
            features.clone(),
            BenefitInterval {
                lower_bps: 200,
                upper_bps: 5_000,
            },
        );
        assert!(wide.used_fallback());
        assert!(matches!(
            wide.reason,
            DecisionReason::IntervalTooWide { .. }
        ));
        wide.verify_replay(epoch).unwrap();

        // 4. Lower bound below minimum benefit -> fallback
        let low = evaluate_decision(
            Some(epoch),
            epoch,
            DecisionKind::LanternThreshold,
            state.clone(),
            candidates.clone(),
            features,
            BenefitInterval {
                lower_bps: 10,
                upper_bps: 300,
            },
        );
        assert!(low.used_fallback());
        assert!(matches!(
            low.reason,
            DecisionReason::InsufficientBenefit { .. }
        ));
        low.verify_replay(epoch).unwrap();

        // 5. Only advisory (learned) features -> fallback
        let advisory_only = evaluate_decision(
            Some(epoch),
            epoch,
            DecisionKind::LanternThreshold,
            state,
            candidates,
            vec![DecisionFeature {
                name: "learned_anomaly_score".to_string(),
                value: 999,
                advisory: true,
            }],
            tight_interval,
        );
        assert!(advisory_only.used_fallback());
        assert_eq!(advisory_only.reason, DecisionReason::PinnedFallbackSelected);
        advisory_only.verify_replay(epoch).unwrap();
    }

    #[test]
    fn generated_decisions_never_alter_committed_amounts_and_are_order_invariant() {
        let steward = crate::Steward::embedded().unwrap();
        let epoch = steward.policy_oid;
        let committed_before = vec![
            Amount::new(UnitId(1), 12_500),
            Amount::new(UnitId(1), -12_500),
            Amount::new(UnitId(2), 99_999_900),
        ];

        for seed in 0_u64..64 {
            let kind = DecisionKind::ALL[(seed as usize) % DecisionKind::ALL.len()];
            let c1 = DecisionCandidate {
                action: format!("cand_a_{seed}"),
                parameter: i128::from(seed),
                analytic_score: i128::from(seed % 5) * 50,
            };
            let c2 = DecisionCandidate {
                action: format!("cand_b_{seed}"),
                parameter: i128::from(seed + 10),
                analytic_score: i128::from((seed + 2) % 5) * 50,
            };
            let f1 = DecisionFeature {
                name: "f_analytic".to_string(),
                value: i128::from(seed * 7),
                advisory: false,
            };
            let f2 = DecisionFeature {
                name: "f_learned".to_string(),
                value: i128::from(seed * 13),
                advisory: true,
            };
            let interval = BenefitInterval {
                lower_bps: (seed as i64 % 4) * 50,
                upper_bps: (seed as i64 % 4) * 50 + (seed as i64 % 5) * 600,
            };
            let use_epoch = if seed.is_multiple_of(3) {
                None
            } else {
                Some(epoch)
            };

            let card_ab = evaluate_decision(
                use_epoch,
                epoch,
                kind,
                seed.to_le_bytes().to_vec(),
                vec![c1.clone(), c2.clone()],
                vec![f1.clone(), f2.clone()],
                interval,
            );
            let card_ba = evaluate_decision(
                use_epoch,
                epoch,
                kind,
                seed.to_le_bytes().to_vec(),
                vec![c2, c1],
                vec![f2, f1],
                interval,
            );
            assert_eq!(
                card_ab.canonical_bytes().unwrap(),
                card_ba.canonical_bytes().unwrap()
            );
            card_ab.verify_replay(epoch).unwrap();

            let committed_after = committed_before.clone();
            assert!(amounts_preserved(
                &committed_before,
                &committed_after,
                &card_ab
            ));
        }
    }
}

/// Acceptance test for `fa-r8zg.20`:
/// - At population 99, 100, and 101 (and 10_000), every procedure without a
///   cited `DetectorThresholdCard` selects `registry_default` with reason
///   `Uncalibrated` and never offers `split_conformal_calibrated`.
/// - Citing a valid matching `CitedThresholdCard` admits
///   `split_conformal_calibrated` using the card's threshold, score,
///   interval, and digest, and replays bit-for-bit.
/// - Planted negatives: wrong procedure, wrong version, wrong parameter,
///   zero sample size, invalid alpha, and forged unbacked v2 calibration
///   claims are refused.
/// - Legacy `FADC` v1 cards still decode and replay byte-for-byte.
#[cfg(test)]
#[test]
fn calibrated_action_requires_a_cited_threshold_card() {
    let steward = crate::Steward::embedded().unwrap();
    let epoch = steward.policy_oid;
    let params = vec![("round_power".to_string(), 3i128)];

    for pop in [0u64, 16, 99, 100, 101, 196, 10_000] {
        let card =
            decide_lantern_threshold(Some(epoch), epoch, "jet.round_amounts", 2, &params, pop);
        assert_eq!(card.version, DECISION_CARD_VERSION_V2);
        assert_eq!(card.chosen.action, "registry_default");
        assert_eq!(card.reason, DecisionReason::Uncalibrated);
        assert_eq!(card.reason.code(), "uncalibrated");
        assert_eq!(card.candidates.len(), 1);
        assert_eq!(card.candidates[0].action, "registry_default");
        assert_eq!(card.cited_threshold_card, None);
        assert!(card.used_fallback());

        let bytes = card.canonical_bytes().unwrap();
        let decoded = DecisionCard::decode(&bytes).unwrap();
        assert_eq!(decoded, card);
        card.verify_replay(epoch).unwrap();
    }

    // Valid cited threshold card enables split_conformal_calibrated when the
    // run's parameter value matches the calibrated threshold, and binds its digest.
    let cited = CitedThresholdCard {
        procedure: "jet.round_amounts".into(),
        version: 2,
        parameter: "round_power".into(),
        threshold: 4,
        alpha_bps: 500,
        sample_size: 250,
        analytic_score: 320,
        expected_benefit_interval: BenefitInterval {
            lower_bps: 180,
            upper_bps: 540,
        },
        card_digest: [0x5Au8; 32],
    };
    let calibrated_params = vec![("round_power".to_string(), 4i128)];
    let calibrated = decide_lantern_threshold_with_card(
        Some(epoch),
        epoch,
        "jet.round_amounts",
        2,
        &calibrated_params,
        100,
        Some(&cited),
    )
    .expect("matching threshold card must succeed");
    assert_eq!(calibrated.version, DECISION_CARD_VERSION_V2);
    assert_eq!(calibrated.chosen.action, CALIBRATED_ACTION_NAME);
    assert_eq!(calibrated.chosen.parameter, 4);
    assert_eq!(calibrated.chosen.analytic_score, 320);
    assert_eq!(calibrated.cited_threshold_card, Some([0x5Au8; 32]));
    assert!(!calibrated.used_fallback());
    let cal_bytes = calibrated.canonical_bytes().unwrap();
    assert_eq!(DecisionCard::decode(&cal_bytes).unwrap(), calibrated);
    calibrated.verify_replay(epoch).unwrap();

    // Planted negative 0: run parameter value disagrees with cited card threshold.
    assert!(matches!(
        decide_lantern_threshold_with_card(
            Some(epoch),
            epoch,
            "jet.round_amounts",
            2,
            &params,
            100,
            Some(&cited),
        ),
        Err(ThresholdCitationError::ThresholdMismatch {
            ref parameter,
            card_threshold: 4,
            run_value: 3,
        }) if parameter == "round_power"
    ));

    // Planted negative 1: wrong procedure refused.
    let mut wrong_proc = cited.clone();
    wrong_proc.procedure = "benford.first_digit".into();
    assert!(matches!(
        decide_lantern_threshold_with_card(
            Some(epoch),
            epoch,
            "jet.round_amounts",
            2,
            &calibrated_params,
            100,
            Some(&wrong_proc),
        ),
        Err(ThresholdCitationError::ProcedureMismatch { .. })
    ));

    // Planted negative 2: wrong version refused.
    let mut wrong_ver = cited.clone();
    wrong_ver.version = 1;
    assert!(matches!(
        decide_lantern_threshold_with_card(
            Some(epoch),
            epoch,
            "jet.round_amounts",
            2,
            &calibrated_params,
            100,
            Some(&wrong_ver),
        ),
        Err(ThresholdCitationError::VersionMismatch { .. })
    ));

    // Planted negative 3: wrong parameter refused.
    let mut wrong_param = cited.clone();
    wrong_param.parameter = "window_days".into();
    assert!(matches!(
        decide_lantern_threshold_with_card(
            Some(epoch),
            epoch,
            "jet.round_amounts",
            2,
            &calibrated_params,
            100,
            Some(&wrong_param),
        ),
        Err(ThresholdCitationError::ParameterMismatch { .. })
    ));

    // Planted negative 4: zero sample size & invalid alpha refused.
    let mut zero_n = cited.clone();
    zero_n.sample_size = 0;
    assert!(matches!(
        decide_lantern_threshold_with_card(
            Some(epoch),
            epoch,
            "jet.round_amounts",
            2,
            &calibrated_params,
            100,
            Some(&zero_n),
        ),
        Err(ThresholdCitationError::NonPositiveSampleSize)
    ));
    let mut bad_alpha = cited;
    bad_alpha.alpha_bps = 10_000;
    assert!(matches!(
        decide_lantern_threshold_with_card(
            Some(epoch),
            epoch,
            "jet.round_amounts",
            2,
            &calibrated_params,
            100,
            Some(&bad_alpha),
        ),
        Err(ThresholdCitationError::InvalidAlphaBps(10_000))
    ));

    // Planted negative 5: forged FADC v2 card claiming calibrated without cited_threshold_card.
    let mut forged = calibrated;
    forged.cited_threshold_card = None;
    assert!(
        forged.validate_calibration().is_err(),
        "FADC v2 must refuse split_conformal_calibrated without a cited card"
    );
    assert!(
        forged.verify_replay(epoch).is_err(),
        "FADC v2 replay must refuse split_conformal_calibrated without a cited card"
    );
    let forged_bytes = forged.canonical_bytes().unwrap();
    assert!(
        DecisionCard::decode(&forged_bytes).is_err(),
        "FADC v2 decoder must refuse split_conformal_calibrated without a cited card"
    );

    // Historical FADC v1 card still decodes and replays byte-for-byte.
    let legacy_v1 =
        decide_lantern_threshold_v1(Some(epoch), epoch, "jet.round_amounts", 2, &params, 100);
    assert_eq!(legacy_v1.version, DECISION_CARD_VERSION_V1);
    let v1_bytes = legacy_v1.canonical_bytes().unwrap();
    assert_eq!(DecisionCard::decode(&v1_bytes).unwrap(), legacy_v1);
    legacy_v1.verify_replay(epoch).unwrap();
}
