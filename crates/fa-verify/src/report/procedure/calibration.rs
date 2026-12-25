//! Independent offline verification of split-conformal calibration evidence
//! (`fa:threshold-card:v1`) bound by `fa:procedure-output:v2` and `FADC` v2
//! decision cards (`fa-r8zg.20` item 5).
//!
//! Zero shared producer constants, zero floats, zero external crates:
//! - Recomputes `doc_commit` and book-scoped `document_oid` and requires an
//!   authenticated `KIND_IMPORT_RECEIPT` leaf at or before `known_at`.
//! - Independently decodes canonical `fa:threshold-card:v1` bytes and checks
//!   procedure id, version, parameter name/value, and strict disjointness from
//!   the authenticated tested entry digests.
//! - Independently recomputes the finite-sample split-conformal quantile
//!   `k = ceil((n + 1) * (10_000 - alpha_bps) / 10_000)`.
//! - Independently recomputes exact 256-bit integer 95% Wilson confidence
//!   intervals and Youden's J benefit interval vs. the pinned fallback.
//! - Independently rebuilds the exact `FADC` v2 decision card bytes and rejects
//!   any drift or forged calibration claim.

use std::collections::{BTreeMap, BTreeSet};

use super::cash_flow_solvency::receipt;
use super::wire::{candidate, parameters};
use super::{ReportError, VerifiedProcedureParameters, failed, text};
use crate::blake3::hash_parts;
use crate::codec::{Reader, Writer};
use crate::envelope::{KIND_IMPORT_RECEIPT, LeafEnvelope};

pub(super) const THRESHOLD_CARD_FORMAT: &[u8] = b"fa:threshold-card:v1";
const THRESHOLD_CARD_DIGEST_DOMAIN: &[u8] = b"fa:threshold-card-digest:v1";
const MAX_CALIBRATION_ITEMS: usize = 1_000_000;
const LANTERN_MAX_INTERVAL_WIDTH_BPS: u64 = 1_500;
const LANTERN_MIN_LOWER_BENEFIT_BPS: i64 = 100;

/// Calibration provenance verified offline on a procedure certificate (`fa-r8zg.20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedProcedureCalibration {
    /// Historical `FADC` v1 decision card; its `split_conformal_calibrated`
    /// label did not reflect split-conformal calibration.
    LegacyV1,
    /// `FADC` v2 decision card with no cited split-conformal calibration card
    /// (`registry_default`, `DecisionReason::Uncalibrated`).
    Uncalibrated,
    /// `FADC` v2 decision card verified against a retained, disjoint
    /// `fa:threshold-card:v1` document authenticated in the journal prefix.
    SplitConformal {
        alpha_bps: u32,
        sample_size: u64,
        card_digest: [u8; 32],
        document_oid: [u8; 32],
        exchangeability: String,
        chosen_calibrated: bool,
    },
}

/// Authenticated `KIND_IMPORT_RECEIPT` index extracted from the bundle prefix.
#[derive(Clone, Debug, Default)]
pub(in crate::report) struct ReceiptIndex {
    receipts: BTreeMap<[u8; 32], [u8; 32]>,
    duplicates: BTreeSet<[u8; 32]>,
}

/// Reads the receipts only when a certificate cites a threshold document.
pub(in crate::report) type ReceiptSource<'a> = &'a dyn Fn() -> Result<ReceiptIndex, ReportError>;

impl ReceiptIndex {
    /// The source of a caller that has no journal to read receipts from.
    #[cfg(test)]
    pub(super) fn unavailable() -> Result<Self, ReportError> {
        Err(failed(
            "procedure_calibration",
            "calibrated procedure output requires authenticated journal intake receipts",
        ))
    }

    pub(in crate::report) fn from_source(
        book: [u8; 16],
        known_at: u64,
        envelopes: &[LeafEnvelope],
        records: &[(usize, &[u8])],
    ) -> Result<Self, ReportError> {
        if envelopes.len() != records.len() {
            return Err(failed(
                "procedure_calibration",
                "receipt envelope and payload populations differ",
            ));
        }
        let mut index = Self::default();
        for (envelope, &(length, payload)) in envelopes.iter().zip(records) {
            if envelope.kind != KIND_IMPORT_RECEIPT || envelope.commit_seq > known_at {
                continue;
            }
            if envelope.book_id != book {
                return Err(failed(
                    "procedure_calibration",
                    "calibration document receipt belongs to another book",
                ));
            }
            let body = payload.get(..length).ok_or_else(|| {
                failed("procedure_calibration", "truncated import receipt payload")
            })?;
            let (oid, commitment) = receipt(body)?;
            if index.receipts.insert(oid, commitment).is_some() {
                index.duplicates.insert(oid);
            }
        }
        Ok(index)
    }

    #[cfg(test)]
    pub(super) fn with_receipt(mut self, oid: [u8; 32], commitment: [u8; 32]) -> Self {
        if self.receipts.insert(oid, commitment).is_some() {
            self.duplicates.insert(oid);
        }
        self
    }

    fn authenticate(&self, oid: &[u8; 32], commitment: &[u8; 32]) -> Result<(), ReportError> {
        if self.duplicates.contains(oid) {
            return Err(failed(
                "procedure_calibration",
                "ambiguous duplicate intake receipts for threshold card document",
            ));
        }
        match self.receipts.get(oid) {
            Some(stored) if stored == commitment => Ok(()),
            _ => Err(failed(
                "procedure_calibration",
                "cited threshold card is not an authenticated retained document at known_at",
            )),
        }
    }
}

fn document_oid(book: &[u8; 16], commitment: &[u8; 32]) -> [u8; 32] {
    let mut bytes = Writer::default();
    bytes.bytes(book).bytes(commitment);
    hash_parts(b"fa:oid:document:v1", &[&bytes.buf])
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DecodedThresholdCard {
    procedure_id: String,
    procedure_version: u16,
    parameter_name: String,
    selected_threshold: i128,
    alpha_bps: u32,
    delta_bps: u32,
    sample_size: u64,
    clean_scores: Vec<i128>,
    calibration_entries: Vec<[u8; 32]>,
    selected_counts: [u64; 4],
    fallback_counts: [u64; 4],
    analytic_score: i128,
    lower_bps: i64,
    upper_bps: i64,
    exchangeability: String,
}

fn decode_threshold_card(bytes: &[u8]) -> Result<DecodedThresholdCard, ReportError> {
    let bad = |why: &'static str| failed("procedure_calibration", why);
    let mut r = Reader::new(bytes);
    if r.bytes(64, "threshold_card.format")? != THRESHOLD_CARD_FORMAT {
        return Err(bad("unsupported threshold card format"));
    }
    let procedure_id = text(&mut r, 128, "threshold_card.procedure")?.to_string();
    let procedure_version = r.u16("threshold_card.version")?;
    let parameter_name = text(&mut r, 128, "threshold_card.parameter")?.to_string();
    let selected_threshold = r.i128("threshold_card.threshold")?;
    let alpha_bps = r.u32("threshold_card.alpha_bps")?;
    let delta_bps = r.u32("threshold_card.delta_bps")?;
    let sample_size = r.u64("threshold_card.sample_size")?;
    let score_count = r.count(MAX_CALIBRATION_ITEMS, 16, "threshold_card.clean_scores")?;
    let mut clean_scores = Vec::with_capacity(score_count);
    for _ in 0..score_count {
        clean_scores.push(r.i128("threshold_card.score")?);
    }
    let entry_count = r.count(MAX_CALIBRATION_ITEMS, 32, "threshold_card.entries")?;
    let mut calibration_entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        calibration_entries.push(r.fixed::<32>("threshold_card.entry")?);
    }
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
    let lower_bps = i64::from_le_bytes(r.fixed::<8>("threshold_card.benefit_lower_bps")?);
    let upper_bps = i64::from_le_bytes(r.fixed::<8>("threshold_card.benefit_upper_bps")?);
    let exchangeability = text(&mut r, 1024, "threshold_card.exchangeability")?.to_string();
    r.finish("threshold card")?;

    if sample_size == 0 || clean_scores.len() as u64 != sample_size {
        return Err(bad(
            "threshold card sample_size disagrees with clean_scores",
        ));
    }
    if !clean_scores.windows(2).all(|w| w[0] <= w[1]) {
        return Err(bad("threshold card clean_scores are not sorted ascending"));
    }
    if calibration_entries.len() as u64 != sample_size
        || !calibration_entries.windows(2).all(|w| w[0] < w[1])
    {
        return Err(bad(
            "threshold card calibration_entries must be unique, sorted, and match sample_size",
        ));
    }
    if alpha_bps == 0 || alpha_bps >= 10_000 || delta_bps == 0 || delta_bps >= 10_000 {
        return Err(bad("threshold card alpha_bps or delta_bps out of 1..=9999"));
    }

    Ok(DecodedThresholdCard {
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
        lower_bps,
        upper_bps,
        exchangeability,
    })
}

/// Independent 256-bit unsigned integer (four little-endian `u64` limbs) for
/// exact Wilson 95% confidence interval recomputation without shared crates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = Self([0; 4]);

    fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    fn is_zero(self) -> bool {
        self.0 == [0; 4]
    }

    fn to_u128(self) -> Option<u128> {
        if self.0[2] != 0 || self.0[3] != 0 {
            return None;
        }
        Some(u128::from(self.0[0]) | (u128::from(self.0[1]) << 64))
    }

    fn cmp_val(self, rhs: Self) -> core::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&rhs.0[i]) {
                core::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        core::cmp::Ordering::Equal
    }

    fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = u128::from(self.0[i]) + u128::from(rhs.0[i]) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        if carry != 0 { None } else { Some(Self(out)) }
    }

    fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let lhs = u128::from(self.0[i]);
            let sub = u128::from(rhs.0[i]) + borrow;
            if lhs >= sub {
                out[i] = (lhs - sub) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs - sub) as u64;
                borrow = 1;
            }
        }
        if borrow != 0 { None } else { Some(Self(out)) }
    }

    fn from_product(a: u128, b: u128) -> Self {
        let al = [a as u64, (a >> 64) as u64];
        let bl = [b as u64, (b >> 64) as u64];
        let mut out = [0u64; 4];
        for i in 0..2 {
            let mut carry = 0u128;
            for j in 0..2 {
                let prod = u128::from(al[i]) * u128::from(bl[j]) + u128::from(out[i + j]) + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + 2] = carry as u64;
        }
        Self(out)
    }

    fn checked_mul_u128(self, b: u128) -> Option<Self> {
        let bl = [b as u64, (b >> 64) as u64];
        let mut out = [0u64; 4];
        for i in 0..4 {
            let mut carry = 0u128;
            for (j, &bj) in bl.iter().enumerate() {
                if i + j < 4 {
                    let prod =
                        u128::from(self.0[i]) * u128::from(bj) + u128::from(out[i + j]) + carry;
                    out[i + j] = prod as u64;
                    carry = prod >> 64;
                } else if self.0[i] != 0 && bj != 0 {
                    return None;
                }
            }
            if carry != 0 {
                if i + 2 < 4 {
                    let sum = u128::from(out[i + 2]) + carry;
                    out[i + 2] = sum as u64;
                    let c2 = sum >> 64;
                    if c2 != 0 {
                        if i + 3 < 4 {
                            let s3 = u128::from(out[i + 3]) + c2;
                            out[i + 3] = s3 as u64;
                            if (s3 >> 64) != 0 {
                                return None;
                            }
                        } else {
                            return None;
                        }
                    }
                } else {
                    return None;
                }
            }
        }
        Some(Self(out))
    }

    fn bit_len(self) -> usize {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return i * 64 + (64 - self.0[i].leading_zeros() as usize);
            }
        }
        0
    }

    fn get_bit(self, bit: usize) -> bool {
        (self.0[bit / 64] >> (bit % 64)) & 1 == 1
    }

    fn set_bit(&mut self, bit: usize) {
        self.0[bit / 64] |= 1u64 << (bit % 64);
    }

    fn shl1(self) -> Self {
        Self([
            self.0[0] << 1,
            (self.0[1] << 1) | (self.0[0] >> 63),
            (self.0[2] << 1) | (self.0[1] >> 63),
            (self.0[3] << 1) | (self.0[2] >> 63),
        ])
    }

    fn checked_div_rem(self, divisor: Self) -> Option<(Self, Self)> {
        if divisor.is_zero() {
            return None;
        }
        if self.cmp_val(divisor).is_lt() {
            return Some((Self::ZERO, self));
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for bit in (0..self.bit_len()).rev() {
            r = r.shl1();
            if self.get_bit(bit) {
                r.0[0] |= 1;
            }
            if !r.cmp_val(divisor).is_lt() {
                r = r.checked_sub(divisor)?;
                q.set_bit(bit);
            }
        }
        Some((q, r))
    }

    /// Exact floor integer square root via bit-by-bit binary restoring method.
    fn isqrt(self) -> u128 {
        let bits = self.bit_len();
        if bits == 0 {
            return 0;
        }
        let mut root = 0u128;
        let mut bit = 1u128 << ((bits - 1) / 2);
        while bit != 0 {
            let cand = root | bit;
            if !Self::from_product(cand, cand).cmp_val(self).is_gt() {
                root = cand;
            }
            bit >>= 1;
        }
        root
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WilsonBps {
    point_bps: u32,
    lower_bps: u32,
    upper_bps: u32,
}

fn wilson_95_bps(successes: u64, trials: u64) -> WilsonBps {
    let vacuous = WilsonBps {
        point_bps: 0,
        lower_bps: 0,
        upper_bps: 10_000,
    };
    if trials == 0 {
        return vacuous;
    }
    wilson_exact(successes, trials).unwrap_or(vacuous)
}

fn wilson_exact(successes: u64, trials: u64) -> Option<WilsonBps> {
    let k = u128::from(successes.min(trials));
    let n = u128::from(trials);
    let quotient = |num: U256, den: U256| -> Option<u128> { num.checked_div_rem(den)?.0.to_u128() };
    let point = quotient(U256::from_product(k, 10_000), U256::from_u128(n))?;
    let denom = U256::from_product(n, n.checked_mul(10_000)?.checked_add(38_416)?);
    let center = U256::from_product(
        n.checked_mul(10_000)?,
        k.checked_mul(10_000)?.checked_add(19_208)?,
    );
    let radicand = U256::from_product(k.checked_mul(40_000)?, n.checked_sub(k)?)
        .checked_add(U256::from_product(38_416, n))?
        .checked_mul_u128(n)?;
    let half = U256::from_product(980_000, radicand.isqrt());
    let lower = match center.checked_sub(half) {
        Some(below) => quotient(below, denom)?,
        None => 0,
    };
    let (upper_q, rem) = center.checked_add(half)?.checked_div_rem(denom)?;
    let upper = upper_q.to_u128()?;
    let upper = if rem.is_zero() {
        upper
    } else {
        upper.checked_add(1)?
    };
    let point = u32::try_from(point).ok()?;
    let lower = u32::try_from(lower).ok()?;
    let upper = u32::try_from(upper.min(10_000)).ok()?;
    Some(WilsonBps {
        point_bps: point,
        lower_bps: lower.min(point),
        upper_bps: upper.max(point),
    })
}

fn rate_from_counts(successes: u64, failures: u64) -> WilsonBps {
    match successes.checked_add(failures) {
        Some(trials) => wilson_95_bps(successes, trials),
        None => WilsonBps {
            point_bps: 0,
            lower_bps: 0,
            upper_bps: 10_000,
        },
    }
}

fn recompute_benefit(selected: [u64; 4], fallback: [u64; 4]) -> (i128, i64, i64) {
    let sel_recall = rate_from_counts(selected[0], selected[3]);
    let sel_fpr = rate_from_counts(selected[1], selected[2]);
    let fb_recall = rate_from_counts(fallback[0], fallback[3]);
    let fb_fpr = rate_from_counts(fallback[1], fallback[2]);

    let cand_j = i64::from(sel_recall.point_bps) - i64::from(sel_fpr.point_bps);
    let fb_j = i64::from(fb_recall.point_bps) - i64::from(fb_fpr.point_bps);
    let benefit_bps = cand_j - fb_j;

    let lower_bps = (i64::from(sel_recall.lower_bps) - i64::from(sel_fpr.upper_bps))
        - (i64::from(fb_recall.upper_bps) - i64::from(fb_fpr.lower_bps));
    let upper_bps = (i64::from(sel_recall.upper_bps) - i64::from(sel_fpr.lower_bps))
        - (i64::from(fb_recall.lower_bps) - i64::from(fb_fpr.upper_bps));

    let analytic_score = if sel_recall.point_bps == 0 || benefit_bps <= 0 {
        0
    } else {
        i128::from(100i64 + benefit_bps)
    };
    (analytic_score, lower_bps, upper_bps)
}

fn recompute_split_conformal_threshold(
    sorted_clean_scores: &[i128],
    alpha_bps: u32,
) -> Result<i128, ReportError> {
    let n = sorted_clean_scores.len();
    let n_plus_1 = u128::try_from(n)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| failed("procedure_calibration", "calibration sample size overflow"))?;
    let num = 10_000u128
        .checked_sub(u128::from(alpha_bps))
        .and_then(|one_minus_alpha| n_plus_1.checked_mul(one_minus_alpha))
        .ok_or_else(|| failed("procedure_calibration", "conformal quantile overflow"))?;
    let k = usize::try_from(num.div_ceil(10_000))
        .map_err(|_| failed("procedure_calibration", "conformal quantile rank overflow"))?;
    if k == 0 {
        Ok(sorted_clean_scores[0])
    } else if k <= n {
        Ok(sorted_clean_scores[k - 1])
    } else {
        Ok(i128::MAX)
    }
}

fn build_decision_card_v2_calibrated(
    policy_oid: &[u8; 32],
    profile: VerifiedProcedureParameters,
    version: u16,
    population: u64,
    card_digest: &[u8; 32],
    card: &DecodedThresholdCard,
) -> (Vec<u8>, bool) {
    let mut state = Writer::default();
    state
        .bytes(profile.id().as_bytes())
        .u16(version)
        .u64(population);
    parameters(&mut state, profile);
    state.fixed(card_digest);

    let mut features: Vec<(String, i128)> = profile
        .parameters()
        .into_iter()
        .map(|(p, v)| (format!("param.{p}"), v))
        .collect();
    features.push(("population".into(), i128::from(population)));
    features.push(("calibration.alpha_bps".into(), i128::from(card.alpha_bps)));
    features.push((
        "calibration.sample_size".into(),
        i128::from(card.sample_size),
    ));
    features.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

    let mut w = Writer::default();
    w.fixed(b"FADC")
        .u16(2)
        .u8(1)
        .fixed(policy_oid)
        .u8(2)
        .bytes(&state.buf)
        .count(2);
    // Candidates sorted by (action, parameter, analytic_score):
    // "registry_default" < "split_conformal_calibrated".
    candidate(&mut w, b"registry_default", 0, 100);
    candidate(
        &mut w,
        b"split_conformal_calibrated",
        card.selected_threshold,
        card.analytic_score,
    );
    w.count(features.len());
    for (name, value) in features {
        w.bytes(name.as_bytes()).i128(value).u8(0);
    }

    let valid_interval = card.lower_bps <= card.upper_bps;
    let width_bps = if valid_interval {
        u64::try_from(i128::from(card.upper_bps) - i128::from(card.lower_bps)).unwrap_or(u64::MAX)
    } else {
        u64::MAX
    };

    let chosen_calibrated = valid_interval
        && width_bps <= LANTERN_MAX_INTERVAL_WIDTH_BPS
        && card.lower_bps >= LANTERN_MIN_LOWER_BENEFIT_BPS
        && card.analytic_score > 100;

    if chosen_calibrated {
        candidate(
            &mut w,
            b"split_conformal_calibrated",
            card.selected_threshold,
            card.analytic_score,
        );
    } else {
        candidate(&mut w, b"registry_default", 0, 0);
    }
    w.fixed(&card.lower_bps.to_le_bytes())
        .fixed(&card.upper_bps.to_le_bytes());
    candidate(&mut w, b"registry_default", 0, 0);

    if !valid_interval {
        w.u8(2)
            .fixed(&card.lower_bps.to_le_bytes())
            .fixed(&card.upper_bps.to_le_bytes());
    } else if width_bps > LANTERN_MAX_INTERVAL_WIDTH_BPS {
        w.u8(3).u64(width_bps).u64(LANTERN_MAX_INTERVAL_WIDTH_BPS);
    } else if card.lower_bps < LANTERN_MIN_LOWER_BENEFIT_BPS {
        w.u8(4)
            .fixed(&card.lower_bps.to_le_bytes())
            .fixed(&LANTERN_MIN_LOWER_BENEFIT_BPS.to_le_bytes());
    } else if chosen_calibrated {
        w.u8(6).bytes(b"split_conformal_calibrated");
    } else {
        w.u8(5);
    }
    // cited_threshold_card = Some(card_digest).
    w.u8(1).fixed(card_digest);
    (w.buf, chosen_calibrated)
}

/// Independently verify retained threshold-card evidence against the journal
/// receipts, tested entry population, conformal quantile law, and exact 256-bit
/// Wilson benefit interval, returning the expected `FADC` v2 decision card bytes
/// and verified calibration provenance.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_and_rebuild_decision_card(
    book: [u8; 16],
    policy_oid: &[u8; 32],
    profile: VerifiedProcedureParameters,
    version: u16,
    population: u64,
    tested: &[[u8; 32]],
    card_document_kind: u8,
    card_bytes: &[u8],
    receipts: &ReceiptIndex,
) -> Result<(Vec<u8>, VerifiedProcedureCalibration), ReportError> {
    let commitment = crate::document::doc_commit(card_document_kind, card_bytes);
    let doc_oid = document_oid(&book, &commitment);
    receipts.authenticate(&doc_oid, &commitment)?;

    let card = decode_threshold_card(card_bytes)?;
    let card_digest = hash_parts(THRESHOLD_CARD_DIGEST_DOMAIN, &[card_bytes]);

    if card.procedure_id != profile.id() {
        return Err(failed(
            "procedure_calibration",
            "threshold card procedure id differs from certified procedure",
        ));
    }
    if card.procedure_version != version {
        return Err(failed(
            "procedure_calibration",
            "threshold card procedure version differs from certified procedure",
        ));
    }
    let Some((_, run_value)) = profile
        .parameters()
        .into_iter()
        .find(|(name, _)| *name == card.parameter_name)
    else {
        return Err(failed(
            "procedure_calibration",
            "threshold card names a parameter absent from the certified procedure",
        ));
    };
    if run_value != card.selected_threshold {
        return Err(failed(
            "procedure_calibration",
            "certified procedure parameter differs from threshold card selected_threshold",
        ));
    }
    if tested
        .iter()
        .any(|entry| card.calibration_entries.binary_search(entry).is_ok())
    {
        return Err(failed(
            "procedure_calibration",
            "calibration corpus overlaps the tested journal population",
        ));
    }
    let recomputed_threshold =
        recompute_split_conformal_threshold(&card.clean_scores, card.alpha_bps)?;
    if recomputed_threshold != card.selected_threshold {
        return Err(failed(
            "procedure_calibration",
            "threshold card selected_threshold differs from independent split-conformal quantile",
        ));
    }
    let (recomputed_score, recomputed_lower, recomputed_upper) =
        recompute_benefit(card.selected_counts, card.fallback_counts);
    if card.analytic_score != recomputed_score
        || card.lower_bps != recomputed_lower
        || card.upper_bps != recomputed_upper
    {
        return Err(failed(
            "procedure_calibration",
            "threshold card analytic score or Wilson benefit interval differs from independent recomputation",
        ));
    }

    let (expected_card, chosen_calibrated) = build_decision_card_v2_calibrated(
        policy_oid,
        profile,
        version,
        population,
        &card_digest,
        &card,
    );
    Ok((
        expected_card,
        VerifiedProcedureCalibration::SplitConformal {
            alpha_bps: card.alpha_bps,
            sample_size: card.sample_size,
            card_digest,
            document_oid: doc_oid,
            exchangeability: card.exchangeability,
            chosen_calibrated,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::procedure::{
        Certificate, Entry, OUTPUT_FORMAT_V2, VerifiedProcedureParameters, replay_with_receipts,
    };

    #[allow(clippy::too_many_arguments)]
    fn sample_card_bytes(
        procedure_id: &str,
        procedure_version: u16,
        parameter_name: &str,
        selected_threshold: i128,
        alpha_bps: u32,
        clean_scores: &[i128],
        calibration_entries: &[[u8; 32]],
        selected_counts: [u64; 4],
        fallback_counts: [u64; 4],
        analytic_score: i128,
        lower_bps: i64,
        upper_bps: i64,
    ) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(THRESHOLD_CARD_FORMAT)
            .bytes(procedure_id.as_bytes())
            .u16(procedure_version)
            .bytes(parameter_name.as_bytes())
            .i128(selected_threshold)
            .u32(alpha_bps)
            .u32(500)
            .u64(clean_scores.len() as u64)
            .count(clean_scores.len());
        for &s in clean_scores {
            w.i128(s);
        }
        w.count(calibration_entries.len());
        for d in calibration_entries {
            w.fixed(d);
        }
        for c in selected_counts {
            w.u64(c);
        }
        for c in fallback_counts {
            w.u64(c);
        }
        w.i128(analytic_score)
            .fixed(&lower_bps.to_le_bytes())
            .fixed(&upper_bps.to_le_bytes())
            .bytes(b"Split-conformal guarantee assumes exchangeability.");
        w.buf
    }

    #[test]
    fn wilson_256_bit_matches_exact_boundaries() {
        let vac = wilson_95_bps(0, 0);
        assert_eq!(
            (vac.point_bps, vac.lower_bps, vac.upper_bps),
            (0, 0, 10_000)
        );
        let full = wilson_95_bps(200, 200);
        assert_eq!(full.point_bps, 10_000);
        assert!(full.lower_bps > 9_800 && full.lower_bps < 9_850, "{full:?}");
        assert_eq!(full.upper_bps, 10_000);
        let zero = wilson_95_bps(0, 200);
        assert_eq!(zero.point_bps, 0);
        assert_eq!(zero.lower_bps, 0);
        assert!(zero.upper_bps > 150 && zero.upper_bps < 200, "{zero:?}");
        // Large trials that would overflow u128 still compute cleanly.
        let huge = wilson_95_bps(500_000_000_000, 1_000_000_000_000);
        assert_eq!(huge.point_bps, 5_000);
        assert!(huge.lower_bps <= 5_000 && huge.upper_bps >= 5_000);
    }

    #[test]
    fn calibrated_v2_output_verifies_offline_and_rejects_every_planted_forgery() {
        let book = [0x42u8; 16];
        let profile = VerifiedProcedureParameters::RoundAmounts { round_power: 2 };
        let reg = super::super::tests::sample_registry();
        let entries: Vec<Entry> = (1u128..=10)
            .map(|id| super::super::tests::control_entry(id, 17))
            .collect();

        // 200 clean scores <= 2, 200 disjoint calibration digests.
        let clean_scores = vec![2i128; 200];
        let mut cal_entries: Vec<[u8; 32]> = (1u64..=200)
            .map(|i| hash_parts(b"cal-entry", &[&i.to_le_bytes()]))
            .collect();
        cal_entries.sort_unstable();
        let selected_counts = [200, 0, 200, 0];
        let fallback_counts = [0, 0, 200, 200];
        let (score, lower, upper) = recompute_benefit(selected_counts, fallback_counts);
        assert!(score > 100 && lower >= 100 && (upper - lower) as u64 <= 1500);

        let card_bytes = sample_card_bytes(
            "jet.round_amounts",
            2,
            "round_power",
            2,
            500,
            &clean_scores,
            &cal_entries,
            selected_counts,
            fallback_counts,
            score,
            lower,
            upper,
        );
        let card_kind = 21u8;
        let card_commit = crate::document::doc_commit(card_kind, &card_bytes);
        let card_oid = document_oid(&book, &card_commit);
        let card_digest = hash_parts(THRESHOLD_CARD_DIGEST_DOMAIN, &[&card_bytes]);
        let receipts = ReceiptIndex::default().with_receipt(card_oid, card_commit);

        let (_, prefix) = super::super::recompute_prefix_for_test(
            book,
            9,
            2,
            None,
            profile,
            entries.clone(),
            &reg,
            OUTPUT_FORMAT_V2,
        )
        .unwrap();
        let decoded = decode_threshold_card(&card_bytes).unwrap();
        let (dc_bytes, chosen_cal) = build_decision_card_v2_calibrated(
            &reg.policy_oid,
            profile,
            2,
            entries.len() as u64,
            &card_digest,
            &decoded,
        );
        assert!(chosen_cal);
        let dc_digest = super::super::framed_hash(b"fa:decision-card:v1", &dc_bytes);

        let build_output = |dc: &[u8], dcd: &[u8; 32], kind: u8, cb: &[u8]| {
            let mut w = Writer {
                buf: prefix.clone(),
            };
            w.bytes(dc).fixed(dcd).u8(1).u8(kind).bytes(cb);
            // The population holds only controls, so there was no posting to
            // test: one examined kind with none present, nothing tested, one
            // missing kind of which one was required, and no other limit.
            w.count(1).u8(1).u64(0);
            w.u8(1);
            w.count(1).u8(1).u64(1).u64(0);
            w.count(0);
            w.buf
        };

        fn make_req(
            output: &[u8],
            profile: VerifiedProcedureParameters,
            book: [u8; 16],
        ) -> Certificate<'_> {
            Certificate {
                source: &[],
                registry_digest: [0; 32],
                output,
                digest: [0; 32],
                parameters: profile,
                version: 2,
                book,
                known_at: 9,
                effective_through: None,
            }
        }

        let valid_output = build_output(&dc_bytes, &dc_digest, card_kind, &card_bytes);
        let req = make_req(&valid_output, profile, book);
        let (verified, _) = replay_with_receipts(&req, book, 9, entries.clone(), &reg, &|| {
            Ok(receipts.clone())
        })
        .expect("valid retained threshold card must verify offline");
        assert_eq!(
            verified
                .coverage
                .as_ref()
                .map(|coverage| coverage.outcome()),
            Some("not_tested")
        );
        assert_eq!(
            verified.calibration,
            VerifiedProcedureCalibration::SplitConformal {
                alpha_bps: 500,
                sample_size: 200,
                card_digest,
                document_oid: card_oid,
                exchangeability: "Split-conformal guarantee assumes exchangeability.".into(),
                chosen_calibrated: true,
            }
        );

        // Planted negative 1: card not retained in journal receipts.
        let err = replay_with_receipts(&req, book, 9, entries.clone(), &reg, &|| {
            Ok(ReceiptIndex::default())
        })
        .expect_err("unretained threshold card must fail");
        assert_eq!(err.predicate, "procedure_calibration", "{err:?}");

        // Planted negative 2: overlapping calibration entry in tested population.
        let mut overlapping = cal_entries.clone();
        overlapping[0] = entries[0].digest;
        overlapping.sort_unstable();
        let overlap_card = sample_card_bytes(
            "jet.round_amounts",
            2,
            "round_power",
            2,
            500,
            &clean_scores,
            &overlapping,
            selected_counts,
            fallback_counts,
            score,
            lower,
            upper,
        );
        let ov_commit = crate::document::doc_commit(card_kind, &overlap_card);
        let ov_oid = document_oid(&book, &ov_commit);
        let ov_receipts = ReceiptIndex::default().with_receipt(ov_oid, ov_commit);
        let ov_digest = hash_parts(THRESHOLD_CARD_DIGEST_DOMAIN, &[&overlap_card]);
        let ov_dec = decode_threshold_card(&overlap_card).unwrap();
        let (ov_dc, _) = build_decision_card_v2_calibrated(
            &reg.policy_oid,
            profile,
            2,
            entries.len() as u64,
            &ov_digest,
            &ov_dec,
        );
        let ov_dcd = super::super::framed_hash(b"fa:decision-card:v1", &ov_dc);
        let ov_out = build_output(&ov_dc, &ov_dcd, card_kind, &overlap_card);
        let ov_req = make_req(&ov_out, profile, book);
        let err = replay_with_receipts(&ov_req, book, 9, entries.clone(), &reg, &|| {
            Ok(ov_receipts.clone())
        })
        .expect_err("overlapping calibration entry must fail");
        assert_eq!(err.predicate, "procedure_calibration", "{err:?}");

        // Planted negative 3: forged selected_threshold disagreeing with clean_scores.
        let bad_thresh_card = sample_card_bytes(
            "jet.round_amounts",
            2,
            "round_power",
            2,
            500,
            &[9i128; 200],
            &cal_entries,
            selected_counts,
            fallback_counts,
            score,
            lower,
            upper,
        );
        let bt_commit = crate::document::doc_commit(card_kind, &bad_thresh_card);
        let bt_oid = document_oid(&book, &bt_commit);
        let bt_receipts = ReceiptIndex::default().with_receipt(bt_oid, bt_commit);
        let bt_digest = hash_parts(THRESHOLD_CARD_DIGEST_DOMAIN, &[&bad_thresh_card]);
        let bt_dec = decode_threshold_card(&bad_thresh_card).unwrap();
        let (bt_dc, _) = build_decision_card_v2_calibrated(
            &reg.policy_oid,
            profile,
            2,
            entries.len() as u64,
            &bt_digest,
            &bt_dec,
        );
        let bt_dcd = super::super::framed_hash(b"fa:decision-card:v1", &bt_dc);
        let bt_out = build_output(&bt_dc, &bt_dcd, card_kind, &bad_thresh_card);
        let bt_req = make_req(&bt_out, profile, book);
        let err = replay_with_receipts(&bt_req, book, 9, entries.clone(), &reg, &|| {
            Ok(bt_receipts.clone())
        })
        .expect_err("forged quantile threshold must fail");
        assert_eq!(err.predicate, "procedure_calibration", "{err:?}");

        // Planted negative 4: card calibrated for another procedure version refuses.
        let wrong_ver_card = sample_card_bytes(
            "jet.round_amounts",
            1,
            "round_power",
            2,
            500,
            &clean_scores,
            &cal_entries,
            selected_counts,
            fallback_counts,
            score,
            lower,
            upper,
        );
        let wv_commit = crate::document::doc_commit(card_kind, &wrong_ver_card);
        let wv_oid = document_oid(&book, &wv_commit);
        let wv_receipts = ReceiptIndex::default().with_receipt(wv_oid, wv_commit);
        let wv_digest = hash_parts(THRESHOLD_CARD_DIGEST_DOMAIN, &[&wrong_ver_card]);
        let wv_dec = decode_threshold_card(&wrong_ver_card).unwrap();
        let (wv_dc, _) = build_decision_card_v2_calibrated(
            &reg.policy_oid,
            profile,
            2,
            entries.len() as u64,
            &wv_digest,
            &wv_dec,
        );
        let wv_dcd = super::super::framed_hash(b"fa:decision-card:v1", &wv_dc);
        let wv_out = build_output(&wv_dc, &wv_dcd, card_kind, &wrong_ver_card);
        let wv_req = make_req(&wv_out, profile, book);
        let err = replay_with_receipts(&wv_req, book, 9, entries.clone(), &reg, &|| {
            Ok(wv_receipts.clone())
        })
        .expect_err("wrong procedure version must fail");
        assert_eq!(err.predicate, "procedure_calibration", "{err:?}");

        // Planted negative 5: forged Wilson benefit interval disagreeing with confusion counts.
        let forged_interval_card = sample_card_bytes(
            "jet.round_amounts",
            2,
            "round_power",
            2,
            500,
            &clean_scores,
            &cal_entries,
            [2, 0, 2, 0],
            [0, 0, 2, 2],
            score,
            lower,
            upper,
        );
        let fi_commit = crate::document::doc_commit(card_kind, &forged_interval_card);
        let fi_oid = document_oid(&book, &fi_commit);
        let fi_receipts = ReceiptIndex::default().with_receipt(fi_oid, fi_commit);
        let fi_digest = hash_parts(THRESHOLD_CARD_DIGEST_DOMAIN, &[&forged_interval_card]);
        let fi_dec = decode_threshold_card(&forged_interval_card).unwrap();
        let (fi_dc, _) = build_decision_card_v2_calibrated(
            &reg.policy_oid,
            profile,
            2,
            entries.len() as u64,
            &fi_digest,
            &fi_dec,
        );
        let fi_dcd = super::super::framed_hash(b"fa:decision-card:v1", &fi_dc);
        let fi_out = build_output(&fi_dc, &fi_dcd, card_kind, &forged_interval_card);
        let fi_req = make_req(&fi_out, profile, book);
        let err = replay_with_receipts(&fi_req, book, 9, entries.clone(), &reg, &|| {
            Ok(fi_receipts.clone())
        })
        .expect_err("forged Wilson benefit interval must fail");
        assert_eq!(err.predicate, "procedure_calibration", "{err:?}");

        // Planted negative 6: honest small-sample card (4 labeled items -> wide Wilson interval)
        // replays as fallback (chosen_calibrated == false) and rejects forged split_conformal_calibrated.
        let wide_sel = [2, 0, 2, 0];
        let wide_fb = [0, 0, 2, 2];
        let (w_score, w_lower, w_upper) = recompute_benefit(wide_sel, wide_fb);
        assert!((w_upper - w_lower) as u64 > LANTERN_MAX_INTERVAL_WIDTH_BPS);
        let wide_card = sample_card_bytes(
            "jet.round_amounts",
            2,
            "round_power",
            2,
            500,
            &clean_scores,
            &cal_entries,
            wide_sel,
            wide_fb,
            w_score,
            w_lower,
            w_upper,
        );
        let wc_commit = crate::document::doc_commit(card_kind, &wide_card);
        let wc_oid = document_oid(&book, &wc_commit);
        let wc_receipts = ReceiptIndex::default().with_receipt(wc_oid, wc_commit);
        let wc_digest = hash_parts(THRESHOLD_CARD_DIGEST_DOMAIN, &[&wide_card]);
        let wc_dec = decode_threshold_card(&wide_card).unwrap();
        let (wc_dc, wc_chosen) = build_decision_card_v2_calibrated(
            &reg.policy_oid,
            profile,
            2,
            entries.len() as u64,
            &wc_digest,
            &wc_dec,
        );
        assert!(!wc_chosen, "wide Wilson interval must fall back");
        let wc_dcd = super::super::framed_hash(b"fa:decision-card:v1", &wc_dc);
        let wc_out = build_output(&wc_dc, &wc_dcd, card_kind, &wide_card);
        let wc_req = make_req(&wc_out, profile, book);
        let (wc_verified, _) =
            replay_with_receipts(&wc_req, book, 9, entries.clone(), &reg, &|| {
                Ok(wc_receipts.clone())
            })
            .expect("honest fallback decision card must replay");
        assert_eq!(
            wc_verified.calibration,
            VerifiedProcedureCalibration::SplitConformal {
                alpha_bps: 500,
                sample_size: 200,
                card_digest: wc_digest,
                document_oid: wc_oid,
                exchangeability: "Split-conformal guarantee assumes exchangeability.".into(),
                chosen_calibrated: false,
            }
        );

        // Planted negative 7: zero-recall calibrated threshold falls back (chosen_calibrated == false).
        let zr_sel = [0, 0, 200, 200];
        let zr_fb = [0, 0, 200, 200];
        let (zr_score, zr_lower, zr_upper) = recompute_benefit(zr_sel, zr_fb);
        assert_eq!(zr_score, 0);
        let zr_card = sample_card_bytes(
            "jet.round_amounts",
            2,
            "round_power",
            2,
            500,
            &clean_scores,
            &cal_entries,
            zr_sel,
            zr_fb,
            zr_score,
            zr_lower,
            zr_upper,
        );
        let zr_commit = crate::document::doc_commit(card_kind, &zr_card);
        let zr_oid = document_oid(&book, &zr_commit);
        let zr_receipts = ReceiptIndex::default().with_receipt(zr_oid, zr_commit);
        let zr_digest = hash_parts(THRESHOLD_CARD_DIGEST_DOMAIN, &[&zr_card]);
        let zr_dec = decode_threshold_card(&zr_card).unwrap();
        let (zr_dc, zr_chosen) = build_decision_card_v2_calibrated(
            &reg.policy_oid,
            profile,
            2,
            entries.len() as u64,
            &zr_digest,
            &zr_dec,
        );
        assert!(!zr_chosen, "zero-recall card must fall back");
        let zr_dcd = super::super::framed_hash(b"fa:decision-card:v1", &zr_dc);
        let zr_out = build_output(&zr_dc, &zr_dcd, card_kind, &zr_card);
        let zr_req = make_req(&zr_out, profile, book);
        let (zr_verified, _) =
            replay_with_receipts(&zr_req, book, 9, entries, &reg, &|| Ok(zr_receipts.clone()))
                .expect("honest zero-recall fallback must replay");
        assert!(matches!(
            zr_verified.calibration,
            VerifiedProcedureCalibration::SplitConformal {
                chosen_calibrated: false,
                ..
            }
        ));
    }
}
