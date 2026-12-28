//! Audit sampling: Monetary Unit Sampling (MUS), exact rational Stringer bound
//! evaluation, deterministic uniform selection, and stratified sampling with
//! Neyman optimal allocation (plan §11.7, §15.6; bead `fa-kaf7`).
//!
//! Constitutional guarantees:
//! - `#![forbid(unsafe_code)]`
//! - No entropy capability, no clock, no floats: every sample is a pure,
//!   deterministic function of `(population_digest, declared_seed, parameters)`
//!   using [`Pcg64Dxsm`].
//! - Stringer upper misstatement limits are computed in exact rationals
//!   ([`fa_money::Rate`]) and rounded conservatively upward (ceiling) to exact
//!   [`fa_money::Amount`] values.
//! - Stratified sample allocation under Neyman optimal allocation emits a
//!   replayable [`fa_policy::DecisionCard`] (`DecisionKind::SamplingStratification`).

use std::collections::BTreeMap;

use asupersync::Cx;
use fa_model::Oid;
use fa_money::wide::U256;
use fa_money::{Amount, ArithmeticBudget, BudgetLimits, Rate, RateError, UnitId};
use fa_policy::{
    BenefitInterval, DecisionCandidate, DecisionCard, DecisionFeature, DecisionKind,
    evaluate_decision,
};
use fgdb_crypto::Hasher;
use fgdb_types::VId;

use crate::LanternError;
use crate::amount::{amount_sum, ratio_cmp};

const POPULATION_DIGEST_DOMAIN: &[u8] = b"fa:lantern:sample-population:v1";
const SAMPLE_CERT_DOMAIN: &[u8] = b"fa:lantern:sample-certificate:v1";
const SAMPLE_SEED_COMMIT_DOMAIN: &[u8] = b"fa:sample-seed-commit:v1";
const SAMPLE_SEED_DERIVE_DOMAIN: &[u8] = b"fa:sample-seed:v1";

/// Fixed scale for sequential betting-martingale capitals ($10^{18}$, `fa-r8zg.54`).
pub const BETTING_CAPITAL_SCALE: u128 = 1_000_000_000_000_000_000;
/// Hard ceiling on factors and capitals ($2^{127} - 1$) so products stay inside `U256` and never wrap.
pub const BETTING_CAPITAL_CAP: u128 = (1u128 << 127) - 1;
/// Ten pinned betting fractions $b \in \{0.1, 0.2, \dots, 0.9, 0.99\}$ over denominator 100.
pub const BETTING_NUMERATORS: [u128; 10] = [10, 20, 30, 40, 50, 60, 70, 80, 90, 99];
pub const BETTING_DENOMINATOR: u128 = 100;
/// Ten pinned mixture weights summing to 20 (`fa-r8zg.54` item 4).
pub const BETTING_WEIGHTS: [u128; 10] = [1, 1, 1, 1, 1, 1, 2, 2, 4, 6];
pub const BETTING_WEIGHT_DENOMINATOR: u128 = 20;

/// Compute the draw-time seed commitment `H("fa:sample-seed-commit:v1", stated_seed, secret)` (`fa-r8zg.54`).
#[must_use]
pub fn compute_seed_commitment(stated_seed: u64, secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(SAMPLE_SEED_COMMIT_DOMAIN);
    h.update(&stated_seed.to_le_bytes());
    h.update(secret);
    h.finalize().0
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    core::hint::black_box(diff) == 0
}

/// Verify that `(stated_seed, secret)` opens `commitment`.
pub fn verify_seed_commitment(
    commitment: &[u8; 32],
    stated_seed: u64,
    secret: &[u8; 32],
) -> Result<(), LanternError> {
    let recomputed = compute_seed_commitment(stated_seed, secret);
    if !ct_eq_bytes(&recomputed, commitment) {
        return Err(LanternError::Parameter {
            procedure: "sample.seed".into(),
            name: "secret".into(),
            message: "seed secret does not match the recorded draw commitment".into(),
        });
    }
    Ok(())
}

/// Derive the un-foreseeable effective 64-bit seed as the first 8 bytes (little-endian)
/// of `H("fa:sample-seed:v1", stated_seed, secret, chain_commitment)` (`fa-r8zg.54`).
#[must_use]
pub fn derive_effective_seed(
    stated_seed: u64,
    secret: &[u8; 32],
    chain_commitment: &[u8; 32],
) -> u64 {
    let mut h = Hasher::new();
    h.update(SAMPLE_SEED_DERIVE_DOMAIN);
    h.update(&stated_seed.to_le_bytes());
    h.update(secret);
    h.update(chain_commitment);
    let digest = h.finalize().0;
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

const XSHIFT: u32 = 16;
const INIT_A: u32 = 0x43b0_d7e5;
const MULT_A: u32 = 0x931e_8875;
const INIT_B: u32 = 0x8b51_f9dd;
const MULT_B: u32 = 0x58f3_8ded;
const MIX_MULT_L: u32 = 0xca01_f9dd;
const MIX_MULT_R: u32 = 0x4973_f715;
const POOL_SIZE: usize = 4;
const CHEAP_MULTIPLIER: u64 = 0xda94_2042_e4dd_58b5;
const DEFAULT_MULTIPLIER: u128 = 0x2360_ed05_1fc6_5da4_4385_df64_9fcc_f645;

/// NumPy's default `SeedSequence` pool width in 32-bit words.
pub const DEFAULT_SEED_SEQUENCE_POOL_SIZE: usize = POOL_SIZE;

/// NumPy-compatible `SeedSequence` specialized to the canonical four-word pool
/// (`fnp-random-core`, bead `fa-vpk`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedSequence {
    pool: [u32; POOL_SIZE],
}

impl SeedSequence {
    /// Construct `SeedSequence(seed)` from an unsigned 64-bit integer.
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        Self::assemble(&entropy_words(seed), &[])
    }

    /// Construct `SeedSequence(entropy=seed, spawn_key=spawn_key)`.
    #[must_use]
    pub fn with_spawn_key(seed: u64, spawn_key: &[u32]) -> Self {
        Self::assemble(&entropy_words(seed), spawn_key)
    }

    /// Construct from NumPy-style little-endian entropy words.
    ///
    /// An empty entropy slice is normalized to the single word zero, matching
    /// integer seed zero rather than creating an unseeded host-entropy path.
    #[must_use]
    pub fn from_entropy_words(entropy: &[u32], spawn_key: &[u32]) -> Self {
        if entropy.is_empty() {
            Self::assemble(&[0], spawn_key)
        } else {
            Self::assemble(entropy, spawn_key)
        }
    }

    fn assemble(entropy: &[u32], spawn_key: &[u32]) -> Self {
        let mut assembled = entropy.to_vec();
        if !spawn_key.is_empty() && assembled.len() < POOL_SIZE {
            assembled.resize(POOL_SIZE, 0);
        }
        assembled.extend_from_slice(spawn_key);

        let mut pool = [0_u32; POOL_SIZE];
        let mut hash_const = INIT_A;
        for (index, slot) in pool.iter_mut().enumerate() {
            *slot = hashmix(assembled.get(index).copied().unwrap_or(0), &mut hash_const);
        }
        for source in 0..POOL_SIZE {
            for destination in 0..POOL_SIZE {
                if source != destination {
                    let hashed = hashmix(pool[source], &mut hash_const);
                    pool[destination] = mix(pool[destination], hashed);
                }
            }
        }
        for &extra in assembled.iter().skip(POOL_SIZE) {
            for slot in &mut pool {
                let hashed = hashmix(extra, &mut hash_const);
                *slot = mix(*slot, hashed);
            }
        }
        Self { pool }
    }

    /// Generate NumPy-compatible 32-bit state words.
    #[must_use]
    pub fn generate_state(&self, word_count: usize) -> Vec<u32> {
        let mut output = Vec::with_capacity(word_count);
        let mut hash_const = INIT_B;
        for index in 0..word_count {
            let mut value = self.pool[index % POOL_SIZE];
            value ^= hash_const;
            hash_const = hash_const.wrapping_mul(MULT_B);
            value = value.wrapping_mul(hash_const);
            value ^= value >> XSHIFT;
            output.push(value);
        }
        output
    }

    /// Generate NumPy-compatible 64-bit state words, pairing low word first.
    #[must_use]
    pub fn generate_state_u64(&self, word_count: usize) -> Vec<u64> {
        let state_word_count = word_count
            .checked_mul(2)
            .expect("SeedSequence u64 output word count overflow");
        let words = self.generate_state(state_word_count);
        words
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u64::from(pair[0]) | (u64::from(pair[1]) << 32))
            .collect()
    }
}

/// Deterministic NumPy-compatible `PCG64DXSM` pseudo-number generator seeded
/// from a declared `u64` input (`fnp-random-core`, no ambient entropy capability,
/// Doctrine 3).
///
/// # Python / NumPy Reproducibility Snippet
///
/// Every raw 64-bit word and bounded 128-bit integer drawn by [`Pcg64Dxsm`] matches
/// `numpy.random.PCG64DXSM(seed)` bit-for-bit:
///
/// ```text
/// import numpy as np
///
/// def next_bounded_u128(bg: np.random.PCG64DXSM, bound: int) -> int:
///     if bound <= 1:
///         return 0
///     u128_max = (1 << 128) - 1
///     zone = u128_max - (u128_max % bound)
///     while True:
///         hi = int(bg.random_raw())
///         lo = int(bg.random_raw())
///         v = (hi << 64) | lo
///         if v < zone:
///             return v % bound
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pcg64Dxsm {
    state: u128,
    increment: u128,
}

/// Compatibility alias matching `fnp-random-core`.
pub type Pcg64DxsmRng = Pcg64Dxsm;

impl Pcg64Dxsm {
    /// Construct a deterministic `Pcg64Dxsm` stream from `seed`, matching
    /// `numpy.random.PCG64DXSM(seed)`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self::from_seed(seed)
    }

    /// Seed from a NumPy-compatible [`SeedSequence`].
    #[must_use]
    pub fn from_seed_sequence(sequence: &SeedSequence) -> Self {
        let words = sequence.generate_state_u64(4);
        let initial_state = (u128::from(words[0]) << 64) | u128::from(words[1]);
        let initial_sequence = (u128::from(words[2]) << 64) | u128::from(words[3]);
        Self::seed(initial_state, initial_sequence)
    }

    /// Construct exactly as `numpy.random.PCG64DXSM(seed)`.
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        Self::from_seed_sequence(&SeedSequence::from_seed(seed))
    }

    /// Apply the standard PCG set-sequence seeding dance.
    #[must_use]
    #[allow(clippy::disallowed_methods)] // PCG64 state arithmetic is modulo 2^128 by definition, not an amount
    pub fn seed(initial_state: u128, initial_sequence: u128) -> Self {
        let increment = (initial_sequence << 1) | 1;
        let mut generator = Self {
            state: 0,
            increment,
        };
        generator.seed_step();
        generator.state = generator.state.wrapping_add(initial_state);
        generator.seed_step();
        generator
    }

    /// Restore an exact raw state without running the seeding transform.
    #[must_use]
    pub const fn from_raw_state(state: u128, increment: u128) -> Self {
        Self { state, increment }
    }

    /// Return the exact `(state, increment)` pair.
    #[must_use]
    pub const fn raw_state(&self) -> (u128, u128) {
        (self.state, self.increment)
    }

    /// Return the split state form used by portable journals and manifests.
    #[must_use]
    // Taking each 128-bit word's low 64 bits is the split itself.
    #[allow(clippy::cast_possible_truncation)]
    pub const fn split_state(&self) -> ([u64; 2], [u64; 2]) {
        (
            [(self.state >> 64) as u64, self.state as u64],
            [(self.increment >> 64) as u64, self.increment as u64],
        )
    }

    /// Restore a state emitted by [`Self::split_state`].
    #[must_use]
    pub const fn from_split_state(state: [u64; 2], increment: [u64; 2]) -> Self {
        Self {
            state: (state[0] as u128) << 64 | state[1] as u128,
            increment: (increment[0] as u128) << 64 | increment[1] as u128,
        }
    }

    #[allow(clippy::disallowed_methods)] // PCG64 state arithmetic is modulo 2^128 by definition, not an amount
    fn seed_step(&mut self) {
        self.state = self
            .state
            .wrapping_mul(DEFAULT_MULTIPLIER)
            .wrapping_add(self.increment);
    }

    #[inline]
    #[allow(clippy::disallowed_methods)] // PCG64 state arithmetic is modulo 2^128 by definition, not an amount
    fn step(&mut self) {
        self.state = self
            .state
            .wrapping_mul(u128::from(CHEAP_MULTIPLIER))
            .wrapping_add(self.increment);
    }

    /// Generate the next raw 64-bit DXSM word, then advance the state.
    #[inline]
    // DXSM's output function takes the state's low 64 bits by definition.
    #[allow(clippy::cast_possible_truncation)]
    pub fn next_u64(&mut self) -> u64 {
        let low = (self.state as u64) | 1;
        let mut high = (self.state >> 64) as u64;
        high ^= high >> 32;
        high = high.wrapping_mul(CHEAP_MULTIPLIER);
        high ^= high >> 48;
        high = high.wrapping_mul(low);
        self.step();
        high
    }

    /// Advance the state by `delta` steps (jump-ahead) in O(log delta)
    /// multiplications: the stream continues exactly as if `delta` values had
    /// been drawn.
    pub fn advance(&mut self, delta: u128) {
        self.state = lcg_advance_128(
            self.state,
            delta,
            u128::from(CHEAP_MULTIPLIER),
            self.increment,
        );
    }

    /// Draw an unbiased integer in `0..bound` via rejection over 128-bit raw draws.
    #[allow(clippy::arithmetic_side_effects)] // bound > 1 below; raw draws, not amounts
    pub fn next_bounded_u128(&mut self, bound: u128) -> u128 {
        if bound <= 1 {
            return 0;
        }
        let zone = u128::MAX - (u128::MAX % bound);
        loop {
            let hi = u128::from(self.next_u64());
            let lo = u128::from(self.next_u64());
            let v = (hi << 64) | lo;
            if v < zone {
                return v % bound;
            }
        }
    }
}

/// The state of the 128-bit LCG `state' = mult * state + inc` after `delta` steps:
/// `mult^delta * state + (mult^delta - 1) / (mult - 1) * inc`, by repeated squaring in
/// O(log delta) multiplications (Brown, "Random Number Generation with Arbitrary Strides").
#[must_use]
#[allow(clippy::disallowed_methods)] // PCG64 state arithmetic is modulo 2^128 by definition, not an amount
pub fn lcg_advance_128(state: u128, mut delta: u128, mult: u128, inc: u128) -> u128 {
    let mut cur_mult: u128 = mult;
    let mut cur_plus: u128 = inc;
    let mut acc_mult: u128 = 1;
    let mut acc_plus: u128 = 0;
    while delta > 0 {
        if delta & 1 != 0 {
            acc_mult = acc_mult.wrapping_mul(cur_mult);
            acc_plus = acc_plus.wrapping_mul(cur_mult).wrapping_add(cur_plus);
        }
        delta >>= 1;
        if delta > 0 {
            cur_plus = cur_mult.wrapping_add(1).wrapping_mul(cur_plus);
            cur_mult = cur_mult.wrapping_mul(cur_mult);
        }
    }
    acc_mult.wrapping_mul(state).wrapping_add(acc_plus)
}

// The seed's 32-bit words, low first: each narrowing takes a word.
#[allow(clippy::cast_possible_truncation)]
fn entropy_words(seed: u64) -> Vec<u32> {
    if seed == 0 {
        return vec![0];
    }
    let mut words = Vec::with_capacity(2);
    let mut value = seed;
    while value != 0 {
        words.push(value as u32);
        value >>= 32;
    }
    words
}

fn hashmix(value: u32, hash_const: &mut u32) -> u32 {
    let mut mixed = value ^ *hash_const;
    *hash_const = hash_const.wrapping_mul(MULT_A);
    mixed = mixed.wrapping_mul(*hash_const);
    mixed ^ (mixed >> XSHIFT)
}

fn mix(left: u32, right: u32) -> u32 {
    let mut mixed = left
        .wrapping_mul(MIX_MULT_L)
        .wrapping_sub(right.wrapping_mul(MIX_MULT_R));
    mixed ^= mixed >> XSHIFT;
    mixed
}

/// An item in an audit sampling population (an open item or GL detail leg).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PopulationItem {
    pub item_id: String,
    pub reference_vid: VId,
    pub stratum: Option<String>,
    pub book_value: Amount,
}

/// Canonical, content-addressed audit sampling population.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamplePopulation {
    pub name: String,
    pub unit: UnitId,
    pub items: Vec<PopulationItem>,
    pub total_book_value: Amount,
    pub population_digest: [u8; 32],
}

impl SamplePopulation {
    /// Construct and canonically sort a [`SamplePopulation`] by `(item_id, reference_vid)`,
    /// refusing empty populations, mixed units, or non-positive book values.
    pub fn new(
        name: impl Into<String>,
        unit: UnitId,
        mut items: Vec<PopulationItem>,
    ) -> Result<Self, LanternError> {
        let name = name.into();
        if items.is_empty() {
            return Err(LanternError::Parameter {
                procedure: "sample.population".into(),
                name: "items".into(),
                message: "sampling population must contain at least one positive-value item".into(),
            });
        }
        items.sort_by(|a, b| {
            a.item_id
                .cmp(&b.item_id)
                .then_with(|| a.reference_vid.0.cmp(&b.reference_vid.0))
        });
        let mut total: i128 = 0;
        for item in &items {
            if item.book_value.unit != unit {
                return Err(LanternError::Parameter {
                    procedure: "sample.population".into(),
                    name: "unit".into(),
                    message: format!(
                        "item `{}` has unit {:?}, expected {:?}",
                        item.item_id, item.book_value.unit, unit
                    ),
                });
            }
            if item.book_value.mantissa <= 0 {
                return Err(LanternError::Parameter {
                    procedure: "sample.population".into(),
                    name: "book_value".into(),
                    message: format!(
                        "item `{}` has non-positive book value {}",
                        item.item_id, item.book_value.mantissa
                    ),
                });
            }
            total = total
                .checked_add(item.book_value.mantissa)
                .ok_or(LanternError::Overflow("population total book value"))?;
        }

        let mut h = Hasher::new();
        h.update(POPULATION_DIGEST_DOMAIN);
        h.update(&(name.len() as u64).to_le_bytes());
        h.update(name.as_bytes());
        h.update(&unit.0.to_le_bytes());
        h.update(&(items.len() as u64).to_le_bytes());
        h.update(&total.to_le_bytes());
        for item in &items {
            h.update(&(item.item_id.len() as u64).to_le_bytes());
            h.update(item.item_id.as_bytes());
            h.update(&item.reference_vid.0.to_le_bytes());
            h.update(&item.book_value.mantissa.to_le_bytes());
            if let Some(s) = &item.stratum {
                h.update(&[1]);
                h.update(&(s.len() as u64).to_le_bytes());
                h.update(s.as_bytes());
            } else {
                h.update(&[0]);
            }
        }
        let population_digest = h.finalize().0;

        Ok(Self {
            name,
            unit,
            items,
            total_book_value: Amount::new(unit, total),
            population_digest,
        })
    }
}

/// Reason an item was selected in a Monetary Unit Sample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MusSelectionBasis {
    /// `book_value >= interval`: examined 100% in the top stratum.
    TopStratumHighValue,
    /// Selected by systematic cumulative dollar hit at `hit_dollar_mantissa`.
    SystematicHit { hit_dollar_mantissa: i128 },
}

/// A selected item in an MUS sample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MusSelectedItem {
    pub population_index: usize,
    pub item_id: String,
    pub reference_vid: VId,
    pub book_value: Amount,
    pub basis: MusSelectionBasis,
}

/// Reproducible certificate for a sample selection (`fa sample mus|uniform|stratified`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleCertificate {
    pub method: String,
    pub population_digest: [u8; 32],
    pub seed: u64,
    pub parameters_summary: String,
    pub selected_item_ids: Vec<String>,
    pub certificate_oid: Oid,
}

impl SampleCertificate {
    #[must_use]
    pub fn compute(
        method: &str,
        population_digest: [u8; 32],
        seed: u64,
        parameters_summary: &str,
        selected_item_ids: Vec<String>,
    ) -> Self {
        let mut h = Hasher::new();
        h.update(SAMPLE_CERT_DOMAIN);
        h.update(&(method.len() as u64).to_le_bytes());
        h.update(method.as_bytes());
        h.update(&population_digest);
        h.update(&seed.to_le_bytes());
        h.update(&(parameters_summary.len() as u64).to_le_bytes());
        h.update(parameters_summary.as_bytes());
        h.update(&(selected_item_ids.len() as u64).to_le_bytes());
        for id in &selected_item_ids {
            h.update(&(id.len() as u64).to_le_bytes());
            h.update(id.as_bytes());
        }
        let certificate_oid = Oid(h.finalize().0);
        Self {
            method: method.to_owned(),
            population_digest,
            seed,
            parameters_summary: parameters_summary.to_owned(),
            selected_item_ids,
            certificate_oid,
        }
    }
}

/// Output of a Monetary Unit Sample (`fa sample mus`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MusSamplePlan {
    pub population_digest: [u8; 32],
    pub seed: u64,
    pub interval: Amount,
    pub start_dollar_mantissa: i128,
    pub top_stratum_count: usize,
    pub systematic_sample_count: usize,
    pub selected: Vec<MusSelectedItem>,
    pub certificate: SampleCertificate,
}

/// The AICPA expansion factor for expected misstatement at a confidence
/// level (1 - risk of incorrect acceptance), in basis points.
fn expansion_factor_bps(confidence_level_bps: u32) -> Result<i128, LanternError> {
    match confidence_level_bps {
        9_000 => Ok(15_000),
        9_500 => Ok(16_000),
        9_900 => Ok(19_000),
        _ => Err(LanternError::Parameter {
            procedure: "sample.mus".into(),
            name: "confidence_level_bps".into(),
            message:
                "supported confidence_level_bps values are 9000 (90%), 9500 (95%), or 9900 (99%)"
                    .into(),
        }),
    }
}

/// The MUS sampling interval planned from its named inputs (plan §11.12):
/// `(tolerable - expected x expansion factor) / reliability factor`, where
/// the reliability factor is the zero-misstatement Poisson factor R(0) of
/// the Stringer evaluation at the same confidence. The interval is rounded
/// down to the unit, so the planned sample is never smaller than the
/// formula's. Tolerable and expected misstatement are parameters the
/// auditor states, never judgments this function makes.
pub fn mus_interval(
    tolerable: Amount,
    expected: Amount,
    confidence_level_bps: u32,
) -> Result<Amount, LanternError> {
    mus_interval_with_max_tainting(tolerable, expected, confidence_level_bps, 1)
}

/// Plan the MUS sampling interval for a declared maximum overstatement tainting
/// `max_tainting >= 1` (`fa-r8zg.54` item 3). Dividing the interval by
/// `max_tainting` scales the planned sample size by roughly `max_tainting` so a
/// clean sample can still pass under the higher basic precision `n * I * R(0)`.
pub fn mus_interval_with_max_tainting(
    tolerable: Amount,
    expected: Amount,
    confidence_level_bps: u32,
    max_tainting: u32,
) -> Result<Amount, LanternError> {
    let parameter = |name: &str, message: String| LanternError::Parameter {
        procedure: "sample.mus".into(),
        name: name.into(),
        message,
    };
    if max_tainting == 0 {
        return Err(parameter(
            "max_tainting",
            "max_tainting must be at least 1".into(),
        ));
    }
    if expected.unit != tolerable.unit {
        return Err(parameter(
            "expected",
            "expected misstatement must be in the tolerable misstatement's unit".into(),
        ));
    }
    if tolerable.mantissa <= 0 || expected.mantissa < 0 {
        return Err(parameter(
            "tolerable",
            "tolerable misstatement must be positive and expected misstatement non-negative".into(),
        ));
    }
    let expansion = expansion_factor_bps(confidence_level_bps)?;
    let reliability = i128::try_from(poisson_upper_factor_bps(confidence_level_bps, 0)?)
        .map_err(|_| LanternError::Overflow("mus reliability factor"))?;
    let scaled_reliability = reliability
        .checked_mul(i128::from(max_tainting))
        .ok_or(LanternError::Overflow("mus scaled reliability factor"))?;
    let room = tolerable
        .mantissa
        .checked_mul(10_000)
        .zip(expected.mantissa.checked_mul(expansion))
        .and_then(|(tolerable, expected)| tolerable.checked_sub(expected))
        .ok_or(LanternError::Overflow("mus planned interval"))?;
    let interval = room.div_euclid(scaled_reliability);
    if interval <= 0 {
        return Err(parameter(
            "expected",
            "expected misstatement times its expansion factor leaves no tolerable misstatement to plan a sample for".into(),
        ));
    }
    Ok(Amount::new(tolerable.unit, interval))
}

/// Execute a deterministic Monetary Unit Sample (`fa sample mus`) over `population`
/// with declared `seed` and `interval`.
pub fn sample_mus(
    population: &SamplePopulation,
    seed: u64,
    interval: Amount,
) -> Result<MusSamplePlan, LanternError> {
    if interval.unit != population.unit {
        return Err(LanternError::Parameter {
            procedure: "sample.mus".into(),
            name: "interval".into(),
            message: "sampling interval unit must match population unit".into(),
        });
    }
    if interval.mantissa <= 0 {
        return Err(LanternError::Parameter {
            procedure: "sample.mus".into(),
            name: "interval".into(),
            message: "sampling interval must be positive".into(),
        });
    }

    let mut prng = Pcg64Dxsm::new(seed);
    let step = interval.mantissa;
    // The draw lies below the positive interval, so it is a valid amount.
    let draw = i128::try_from(prng.next_bounded_u128(step.unsigned_abs()))
        .map_err(|_| LanternError::Overflow("mus start"))?;
    let start_dollar_mantissa = amount_sum(draw, 1, "mus start")?;

    let mut selected = Vec::new();
    let mut top_stratum_count = 0usize;
    let mut systematic_sample_count = 0usize;

    let mut cumulative: i128 = 0;
    let mut next_hit: Option<i128> = Some(start_dollar_mantissa);

    for (idx, item) in population.items.iter().enumerate() {
        if item.book_value.mantissa >= step {
            top_stratum_count += 1;
            selected.push(MusSelectedItem {
                population_index: idx,
                item_id: item.item_id.clone(),
                reference_vid: item.reference_vid,
                book_value: item.book_value,
                basis: MusSelectionBasis::TopStratumHighValue,
            });
            continue;
        }
        let next_cum = cumulative
            .checked_add(item.book_value.mantissa)
            .ok_or(LanternError::Overflow("MUS cumulative book value"))?;
        if let Some(hit) = next_hit
            && hit <= next_cum
        {
            systematic_sample_count += 1;
            selected.push(MusSelectedItem {
                population_index: idx,
                item_id: item.item_id.clone(),
                reference_vid: item.reference_vid,
                book_value: item.book_value,
                basis: MusSelectionBasis::SystematicHit {
                    hit_dollar_mantissa: hit,
                },
            });
            while let Some(h) = next_hit
                && h <= next_cum
            {
                next_hit = h.checked_add(step);
            }
        }
        cumulative = next_cum;
    }

    let selected_ids: Vec<String> = selected.iter().map(|s| s.item_id.clone()).collect();
    let certificate = SampleCertificate::compute(
        "mus",
        population.population_digest,
        seed,
        &format!(
            "interval={};start={start_dollar_mantissa}",
            interval.mantissa
        ),
        selected_ids,
    );

    Ok(MusSamplePlan {
        population_digest: population.population_digest,
        seed,
        interval,
        start_dollar_mantissa,
        top_stratum_count,
        systematic_sample_count,
        selected,
        certificate,
    })
}

/// An audited sample item observation for Stringer bound evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditedSampleItem {
    pub item_id: String,
    pub book_value: Amount,
    pub audited_value: Amount,
}

/// Exact rational and law-rounded Stringer bound evaluation result (`fa-kaf7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StringerEvaluation {
    pub confidence_level_bps: u32,
    pub sampling_interval: Amount,
    pub misstatement_count: usize,
    /// Ranked overstatement taintings `(item_id, tainting_rate)` in descending order.
    pub ranked_taintings: Vec<(String, Rate)>,
    /// Exact dollar overstatement in top-stratum (`book_value >= interval`) items.
    pub top_stratum_misstatement: Amount,
    /// Basic precision $I \cdot R(0; 1-\alpha)$ rounded conservatively upward.
    pub basic_precision: Amount,
    /// Projected misstatement (most likely error) rounded conservatively upward.
    pub most_likely_error: Amount,
    /// Incremental allowance for sampling risk rounded conservatively upward.
    pub incremental_allowance: Amount,
    /// Total Stringer upper misstatement limit (UML), exact rational and Ceiling-rounded `Amount`.
    pub upper_misstatement_limit_exact: Rate,
    pub upper_misstatement_limit: Amount,
}

/// The most misstatements the registered Poisson factor tables cover.
pub const MAX_TABLED_MISSTATEMENTS: usize = 40;

/// The registered one-sided Poisson upper confidence factor R(k) for `k`
/// misstatements, in basis points: the exact limit (P(X <= k; R) = 1 -
/// confidence) rounded up to 0.01, so every bound built on it is
/// conservative. `poisson_factors_are_the_upper_limits_rounded_up_to_a_hundredth`
/// proves each entry in exact integer arithmetic. Beyond the table the
/// bound is refused, never extrapolated.
fn poisson_upper_factor_bps(confidence_level_bps: u32, k: usize) -> Result<u128, LanternError> {
    const FACTORS_90: [u128; MAX_TABLED_MISSTATEMENTS + 1] = [
        23_100, 38_900, 53_300, 66_900, 80_000, 92_800, 105_400, 117_800, 130_000, 142_100,
        154_100, 166_000, 177_900, 189_600, 201_300, 213_000, 224_600, 236_100, 247_600, 259_100,
        270_500, 281_900, 293_300, 304_600, 315_900, 327_200, 338_400, 349_600, 360_800, 372_000,
        383_200, 394_300, 405_500, 416_600, 427_700, 438_800, 449_800, 460_900, 471_900, 482_900,
        494_000,
    ];
    const FACTORS_95: [u128; MAX_TABLED_MISSTATEMENTS + 1] = [
        30_000, 47_500, 63_000, 77_600, 91_600, 105_200, 118_500, 131_500, 144_400, 157_100,
        169_700, 182_100, 194_500, 206_700, 218_900, 231_000, 243_100, 255_000, 267_000, 278_800,
        290_700, 302_500, 314_200, 325_900, 337_600, 349_200, 360_800, 372_400, 383_900, 395_500,
        407_000, 418_400, 429_900, 441_300, 452_700, 464_100, 475_500, 486_800, 498_100, 509_400,
        520_700,
    ];
    const FACTORS_99: [u128; MAX_TABLED_MISSTATEMENTS + 1] = [
        46_100, 66_400, 84_100, 100_500, 116_100, 131_100, 145_800, 160_000, 174_100, 187_900,
        201_500, 214_900, 228_300, 241_400, 254_500, 267_500, 280_400, 293_100, 305_900, 318_500,
        331_100, 343_600, 356_100, 368_500, 380_800, 393_100, 405_400, 417_600, 429_800, 441_900,
        454_100, 466_100, 478_200, 490_200, 502_200, 514_100, 526_100, 538_000, 549_800, 561_700,
        573_500,
    ];
    let table: &[u128] = match confidence_level_bps {
        9_000 => &FACTORS_90,
        9_500 => &FACTORS_95,
        9_900 => &FACTORS_99,
        _ => {
            return Err(LanternError::Parameter {
                procedure: "sample.stringer".into(),
                name: "confidence_level_bps".into(),
                message: "supported confidence_level_bps values are 9000 (90%), 9500 (95%), or 9900 (99%)"
                    .into(),
            });
        }
    };
    // The former fixed 1.30-per-misstatement extension understated R(k) at
    // 99% from k = 11 (21.45 against 21.4899...), and so the bound; the
    // table carries exact entries instead.
    table
        .get(k)
        .copied()
        .ok_or_else(|| LanternError::Parameter {
            procedure: "sample.stringer".into(),
            name: "misstatements".into(),
            message: format!(
                "{k} misstatements exceed the registered Poisson factor table (0..={MAX_TABLED_MISSTATEMENTS}); the Stringer bound is never extrapolated"
            ),
        })
}

fn rate_err(_e: RateError) -> LanternError {
    LanternError::Overflow("stringer exact rational arithmetic")
}

fn ceil_rate_to_i128(
    rate: &Rate,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
) -> Result<i128, LanternError> {
    let (q, frac) = rate.floor_and_frac(budget).map_err(rate_err)?;
    let ceil_u = if frac.is_zero() {
        q
    } else {
        q.checked_add(1)
            .ok_or(LanternError::Overflow("stringer ceiling"))?
    };
    i128::try_from(ceil_u).map_err(|_| LanternError::Overflow("stringer i128 conversion"))
}

/// Evaluate the Stringer upper misstatement limit (UML) with default maximum
/// sampled tainting `1` (100% of book value; `fa-r8zg.54` item 3).
pub fn evaluate_stringer_bound(
    sampling_interval: Amount,
    confidence_level_bps: u32,
    audited_items: &[AuditedSampleItem],
) -> Result<StringerEvaluation, LanternError> {
    evaluate_stringer_bound_with_max_tainting(
        sampling_interval,
        confidence_level_bps,
        1,
        audited_items,
    )
}

/// Evaluate the Stringer upper misstatement limit (UML) in exact rationals
/// ([`Rate`]) under a declared maximum sampled tainting `max_tainting >= 1`
/// (`fa-r8zg.54` item 3).
///
/// - Sampled items (`book_value < sampling_interval`) whose overstatement
///   tainting exceeds `max_tainting` are refused: the assumption is disproved
///   and the fix is a new recorded draw with a larger maximum tainting bound.
/// - Top-stratum items (`book_value >= sampling_interval`) are examined in full
///   and need no tainting limit.
/// - Basic precision is multiplied by `max_tainting` (`n * I * R(0)`), while
///   observed errors keep their real tainting (`n` cancels between the scaled
///   interval and the scaled tainting).
pub fn evaluate_stringer_bound_with_max_tainting(
    sampling_interval: Amount,
    confidence_level_bps: u32,
    max_tainting: u32,
    audited_items: &[AuditedSampleItem],
) -> Result<StringerEvaluation, LanternError> {
    let unit = sampling_interval.unit;
    if max_tainting == 0 {
        return Err(LanternError::Parameter {
            procedure: "sample.stringer".into(),
            name: "max_tainting".into(),
            message: "max_tainting must be at least 1".into(),
        });
    }
    if sampling_interval.mantissa <= 0 {
        return Err(LanternError::Parameter {
            procedure: "sample.stringer".into(),
            name: "sampling_interval".into(),
            message: "sampling_interval must be positive".into(),
        });
    }
    let cx = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(1_000_000, 0), 65_536);

    let interval_u = sampling_interval.mantissa as u128;
    let interval_rate = Rate::new(&mut budget, interval_u, 1).map_err(rate_err)?;
    let max_taint_rate = Rate::new(&mut budget, u128::from(max_tainting), 1).map_err(rate_err)?;
    let r0_bps = poisson_upper_factor_bps(confidence_level_bps, 0)?;
    let r0_rate = Rate::new(&mut budget, r0_bps, 10_000).map_err(rate_err)?;
    let bp_unscaled = interval_rate
        .checked_mul(&mut budget, &r0_rate)
        .map_err(rate_err)?;
    let bp_exact = bp_unscaled
        .checked_mul(&mut budget, &max_taint_rate)
        .map_err(rate_err)?;

    let mut top_stratum_overstatement: i128 = 0;
    let mut top_stratum_misstatement_count: usize = 0;
    let mut raw_taintings: Vec<(String, u128, u128, Rate)> = Vec::new();

    for item in audited_items {
        if item.book_value.unit != unit || item.audited_value.unit != unit {
            return Err(LanternError::Parameter {
                procedure: "sample.stringer".into(),
                name: "unit".into(),
                message: "all audited sample items must match sampling_interval unit".into(),
            });
        }
        if item.book_value.mantissa <= 0 {
            return Err(LanternError::Parameter {
                procedure: "sample.stringer".into(),
                name: "book_value".into(),
                message: "audited sample item book_value must be positive".into(),
            });
        }
        let overstatement = item
            .book_value
            .mantissa
            .checked_sub(item.audited_value.mantissa)
            .ok_or(LanternError::Overflow("overstatement difference"))?;
        if overstatement <= 0 {
            continue;
        }
        if item.book_value.mantissa >= sampling_interval.mantissa {
            top_stratum_overstatement = top_stratum_overstatement
                .checked_add(overstatement)
                .ok_or(LanternError::Overflow("top stratum overstatement"))?;
            top_stratum_misstatement_count += 1;
        } else {
            let over_u = overstatement as u128;
            let bv_u = item.book_value.mantissa as u128;
            let max_allowed = U256::from_product(bv_u, u128::from(max_tainting));
            if U256::from_u128(over_u) > max_allowed {
                return Err(LanternError::Parameter {
                    procedure: "sample.stringer".into(),
                    name: "max_tainting".into(),
                    message: format!(
                        "sampled item `{}` has overstatement tainting {over_u}/{bv_u}, which exceeds the stated maximum {max_tainting}; record a new draw with a larger maximum tainting bound (`max_tainting`)",
                        item.item_id
                    ),
                });
            }
            let taint = Rate::new(&mut budget, over_u, bv_u).map_err(rate_err)?;
            raw_taintings.push((item.item_id.clone(), over_u, bv_u, taint));
        }
    }

    // Rank taintings in descending order t_1 >= t_2 >= ... >= t_m by exact
    // cross-multiplication; break ties by item_id.
    raw_taintings.sort_by(|a, b| ratio_cmp(b.1, b.2, a.1, a.2).then_with(|| a.0.cmp(&b.0)));

    let mut projected_lower_exact = Rate::zero(&mut budget).map_err(rate_err)?;
    let mut incremental_exact = Rate::zero(&mut budget).map_err(rate_err)?;

    for (idx, (_, _, _, taint)) in raw_taintings.iter().enumerate() {
        let k = idx + 1;
        let rk_bps = poisson_upper_factor_bps(confidence_level_bps, k)?;
        let rk_prev_bps = poisson_upper_factor_bps(confidence_level_bps, k - 1)?;
        // The registered factors increase with k.
        let delta_r_bps = rk_bps
            .checked_sub(rk_prev_bps)
            .ok_or(LanternError::Overflow("stringer factor increment"))?;

        let proj_k = interval_rate
            .checked_mul(&mut budget, taint)
            .map_err(rate_err)?;
        projected_lower_exact = projected_lower_exact
            .checked_add(&mut budget, &proj_k)
            .map_err(rate_err)?;

        // An increment of at most one factor unit adds no allowance: a
        // deliberate floor on a factor (128-bit saturating methods are
        // disallowed in this crate).
        #[allow(clippy::manual_saturating_arithmetic)]
        let inc_bps = delta_r_bps.checked_sub(10_000).unwrap_or(0);
        let inc_factor = Rate::new(&mut budget, inc_bps, 10_000).map_err(rate_err)?;
        let inc_k = proj_k
            .checked_mul(&mut budget, &inc_factor)
            .map_err(rate_err)?;
        incremental_exact = incremental_exact
            .checked_add(&mut budget, &inc_k)
            .map_err(rate_err)?;
    }

    let top_exact =
        Rate::new(&mut budget, top_stratum_overstatement as u128, 1).map_err(rate_err)?;
    let mle_exact = top_exact
        .checked_add(&mut budget, &projected_lower_exact)
        .map_err(rate_err)?;
    let bp_plus_mle = bp_exact
        .checked_add(&mut budget, &mle_exact)
        .map_err(rate_err)?;
    let uml_exact = bp_plus_mle
        .checked_add(&mut budget, &incremental_exact)
        .map_err(rate_err)?;

    let basic_precision = Amount::new(unit, ceil_rate_to_i128(&bp_exact, &mut budget)?);
    let most_likely_error = Amount::new(unit, ceil_rate_to_i128(&mle_exact, &mut budget)?);
    let incremental_allowance =
        Amount::new(unit, ceil_rate_to_i128(&incremental_exact, &mut budget)?);
    let upper_misstatement_limit = Amount::new(unit, ceil_rate_to_i128(&uml_exact, &mut budget)?);

    let ranked_taintings: Vec<(String, Rate)> = raw_taintings
        .into_iter()
        .map(|(id, _, _, r)| (id, r))
        .collect();

    Ok(StringerEvaluation {
        confidence_level_bps,
        sampling_interval,
        misstatement_count: ranked_taintings.len() + top_stratum_misstatement_count,
        ranked_taintings,
        top_stratum_misstatement: Amount::new(unit, top_stratum_overstatement),
        basic_precision,
        most_likely_error,
        incremental_allowance,
        upper_misstatement_limit_exact: uml_exact,
        upper_misstatement_limit,
    })
}

/// Collect understatements (`audited_value > book_value`) separately so they
/// are reported honestly without reducing the overstatement upper limit:
/// each understated item with the amount it is understated by, in sample
/// order. A difference outside `i128` is an error, never a dropped item.
pub fn collect_understatements(
    audited_items: &[AuditedSampleItem],
) -> Result<Vec<(String, Amount)>, LanternError> {
    let mut understatements = Vec::new();
    for item in audited_items {
        let diff = item
            .audited_value
            .mantissa
            .checked_sub(item.book_value.mantissa)
            .ok_or(LanternError::Overflow("sample understatement"))?;
        if diff > 0 {
            understatements.push((
                item.item_id.clone(),
                Amount::new(item.book_value.unit, diff),
            ));
        }
    }
    Ok(understatements)
}

// ---------------------------------------------------------------------------
// Sequential betting-martingale sampling (`fa-r8zg.54` item 4)
// ---------------------------------------------------------------------------

/// One dollar-proportional draw with replacement for sequential auditing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequentialDrawItem {
    pub draw_number: usize,
    pub population_index: usize,
    pub item_id: String,
    pub reference_vid: VId,
    pub book_value: Amount,
    pub hit_dollar_mantissa: i128,
    /// Earlier draw number if this item was already selected earlier (counts
    /// again without needing to be re-audited).
    pub repeat_of_draw: Option<usize>,
}

/// Draw `draw_count` dollar-proportional items with replacement using
/// `Pcg64Dxsm::new(effective_seed)` (`fa-r8zg.54` item 4).
pub fn sample_sequential_draws(
    population: &SamplePopulation,
    effective_seed: u64,
    draw_count: usize,
) -> Result<Vec<SequentialDrawItem>, LanternError> {
    if draw_count == 0 {
        return Err(LanternError::Parameter {
            procedure: "sample.sequential".into(),
            name: "draw_count".into(),
            message: "draw_count must be positive".into(),
        });
    }
    let total_u = u128::try_from(population.total_book_value.mantissa)
        .map_err(|_| LanternError::Overflow("sequential population total"))?;
    let mut cumulative: Vec<i128> = Vec::with_capacity(population.items.len());
    let mut acc: i128 = 0;
    for item in &population.items {
        acc = acc
            .checked_add(item.book_value.mantissa)
            .ok_or(LanternError::Overflow("sequential cumulative book value"))?;
        cumulative.push(acc);
    }

    let mut prng = Pcg64Dxsm::new(effective_seed);
    let mut first_seen: BTreeMap<usize, usize> = BTreeMap::new();
    let mut out = Vec::with_capacity(draw_count);
    for draw_number in 1..=draw_count {
        let pick = i128::try_from(prng.next_bounded_u128(total_u))
            .map_err(|_| LanternError::Overflow("sequential dollar hit"))?;
        let hit_dollar_mantissa = amount_sum(pick, 1, "sequential dollar hit")?;
        let idx = cumulative.partition_point(|&c| c < hit_dollar_mantissa);
        let item = &population.items[idx];
        let repeat_of_draw = first_seen.get(&idx).copied();
        first_seen.entry(idx).or_insert(draw_number);
        out.push(SequentialDrawItem {
            draw_number,
            population_index: idx,
            item_id: item.item_id.clone(),
            reference_vid: item.reference_vid,
            book_value: item.book_value,
            hit_dollar_mantissa,
            repeat_of_draw,
        });
    }
    Ok(out)
}

/// One observation supplied for a sequential draw (`fa-r8zg.54` item 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SequentialObservation {
    Audited {
        draw_number: usize,
        item_id: String,
        book_value: Amount,
        audited_value: Amount,
    },
    /// Item could not be audited (e.g. missing supporting records); conservatively
    /// counts as misstated by the stated `max_tainting`.
    Unauditable {
        draw_number: usize,
        item_id: String,
        book_value: Amount,
        reason: String,
    },
}

impl SequentialObservation {
    #[must_use]
    pub const fn draw_number(&self) -> usize {
        match self {
            Self::Audited { draw_number, .. } | Self::Unauditable { draw_number, .. } => {
                *draw_number
            }
        }
    }

    #[must_use]
    pub fn item_id(&self) -> &str {
        match self {
            Self::Audited { item_id, .. } | Self::Unauditable { item_id, .. } => item_id,
        }
    }

    #[must_use]
    pub const fn book_value(&self) -> Amount {
        match self {
            Self::Audited { book_value, .. } | Self::Unauditable { book_value, .. } => *book_value,
        }
    }
}

/// Per-item audit trail emitted by sequential evaluation (`fa-r8zg.54` Tests and logging).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequentialStepLog {
    pub draw_number: usize,
    pub item_id: String,
    /// Scaled tainting `t' = t / max_tainting` in `[0, 1]` as exact `(num, den)`.
    pub scaled_tainting_num: u128,
    pub scaled_tainting_den: u128,
    pub unauditable: bool,
    pub capitals: [u128; 10],
    pub average_capital: u128,
    pub current_upper_limit: Amount,
    pub rejected: bool,
}

/// Full result of evaluating a sequential betting-martingale sample (`fa-r8zg.54`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequentialEvaluation {
    pub confidence_level_bps: u32,
    pub rejection_threshold: u128,
    pub max_tainting: u32,
    pub tolerable_misstatement: Amount,
    pub draws_evaluated: usize,
    pub capitals: [u128; 10],
    pub average_capital: u128,
    pub rejected_at_draw: Option<usize>,
    pub upper_misstatement_limit: Amount,
    pub lowest_upper_limit_so_far: Amount,
    pub all_population_audited: bool,
    pub exact_misstatement_if_complete: Option<Amount>,
    pub has_unauditable_items: bool,
    pub understatements: Vec<(String, Amount)>,
    pub step_logs: Vec<SequentialStepLog>,
    pub decision_card: DecisionCard,
}

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let Some(r) = a.checked_rem(b) else {
            break;
        };
        a = b;
        b = r;
    }
    a
}

/// Exact floor of `n * SCALE / d` in 256-bit unsigned integer arithmetic,
/// capped at [`BETTING_CAPITAL_CAP`]. Uses quotient-remainder decomposition
/// `q * SCALE + (r * SCALE) / d` so large denominators never overflow `U256`.
fn floor_scaled_ratio_u256(n: U256, d: U256) -> Result<u128, LanternError> {
    if d.is_zero() {
        return Err(LanternError::Overflow("betting zero denominator"));
    }
    let (q, r) = n
        .checked_div_rem(d)
        .ok_or(LanternError::Overflow("betting division"))?;
    let cap_u256 = U256::from_u128(BETTING_CAPITAL_CAP);
    let scale_u256 = U256::from_u128(BETTING_CAPITAL_SCALE);
    let q_scaled = match q.checked_mul_u128(BETTING_CAPITAL_SCALE) {
        Some(v) => v,
        None => return Ok(BETTING_CAPITAL_CAP),
    };
    if q_scaled >= cap_u256 {
        return Ok(BETTING_CAPITAL_CAP);
    }
    let frac = if let Some(r_scaled) = r.checked_mul_u128(BETTING_CAPITAL_SCALE) {
        r_scaled
            .checked_div_rem(d)
            .ok_or(LanternError::Overflow("betting fractional division"))?
            .0
    } else {
        // Fallback when `r * 10^18` exceeds 256 bits (only possible if `d > 2^196`):
        // split `SCALE = 10^9 * 10^9` and floor conservatively.
        let half_scale: u128 = 1_000_000_000;
        let (q1, r1) = r
            .checked_mul_u128(half_scale)
            .ok_or(LanternError::Overflow("betting fallback step 1"))?
            .checked_div_rem(d)
            .ok_or(LanternError::Overflow("betting fallback div 1"))?;
        let part1 = q1
            .checked_mul_u128(half_scale)
            .ok_or(LanternError::Overflow("betting fallback scale"))?;
        let part2 = r1
            .checked_mul_u128(half_scale)
            .ok_or(LanternError::Overflow("betting fallback step 2"))?
            .checked_div_rem(d)
            .ok_or(LanternError::Overflow("betting fallback div 2"))?
            .0;
        part1
            .checked_add(part2)
            .ok_or(LanternError::Overflow("betting fallback sum"))?
    };
    let total = match q_scaled.checked_add(frac) {
        Some(v) if v < cap_u256 => v,
        _ => cap_u256,
    };
    let _ = scale_u256;
    Ok(total.to_u128().unwrap_or(BETTING_CAPITAL_CAP))
}

/// Advance the ten betting capitals by one observation with scaled tolerable
/// share `m = m_num / m_den` (`0 < m < 1`) and scaled tainting `t' = t_num / t_den`
/// (`0 <= t' <= 1`), rounding every factor and every capital DOWN with floor in
/// 256 bits and capping at [`BETTING_CAPITAL_CAP`] (`fa-r8zg.54` item 4).
pub fn betting_step_capitals(
    capitals: &[u128; 10],
    m_num: u128,
    m_den: u128,
    t_num: u128,
    t_den: u128,
) -> Result<[u128; 10], LanternError> {
    if m_den == 0 || m_num == 0 || m_num >= m_den {
        return Err(LanternError::Parameter {
            procedure: "sample.sequential".into(),
            name: "tolerable".into(),
            message: "scaled tolerable share must lie strictly in (0, 1)".into(),
        });
    }
    if t_den == 0 || t_num > t_den {
        return Err(LanternError::Parameter {
            procedure: "sample.sequential".into(),
            name: "tainting".into(),
            message: "scaled tainting must lie in [0, 1]".into(),
        });
    }
    let gm = gcd_u128(m_num, m_den);
    let mn = m_num
        .checked_div(gm)
        .ok_or(LanternError::Overflow("betting m_num gcd"))?;
    let md = m_den
        .checked_div(gm)
        .ok_or(LanternError::Overflow("betting m_den gcd"))?;
    let gt = gcd_u128(t_num, t_den);
    let tn = t_num
        .checked_div(gt)
        .ok_or(LanternError::Overflow("betting t_num gcd"))?;
    let td = t_den
        .checked_div(gt)
        .ok_or(LanternError::Overflow("betting t_den gcd"))?;

    let one_minus_m_num = md
        .checked_sub(mn)
        .ok_or(LanternError::Overflow("betting 1 - m"))?;
    let base_prod = U256::from_product(one_minus_m_num, td);
    let denom = base_prod
        .checked_mul_u128(BETTING_DENOMINATOR)
        .ok_or(LanternError::Overflow("betting factor denominator"))?;
    let m_times_td = U256::from_product(mn, td);
    let t_times_md = U256::from_product(tn, md);
    let scale_u256 = U256::from_u128(BETTING_CAPITAL_SCALE);

    let mut next = [0u128; 10];
    for (idx, (&b_num, &cap)) in BETTING_NUMERATORS.iter().zip(capitals.iter()).enumerate() {
        let pos_term = m_times_td
            .checked_mul_u128(b_num)
            .and_then(|v| denom.checked_add(v))
            .ok_or(LanternError::Overflow("betting factor positive term"))?;
        let neg_term = t_times_md
            .checked_mul_u128(b_num)
            .ok_or(LanternError::Overflow("betting factor negative term"))?;
        let numer = pos_term
            .checked_sub(neg_term)
            .ok_or(LanternError::Overflow("betting factor numerator"))?;
        let factor = floor_scaled_ratio_u256(numer, denom)?;
        // Both `cap <= 2^127 - 1` and `factor <= 2^127 - 1`, so `cap * factor < 2^254`.
        let prod = U256::from_product(cap.min(BETTING_CAPITAL_CAP), factor);
        let (q, _) = prod
            .checked_div_rem(scale_u256)
            .ok_or(LanternError::Overflow("betting capital floor"))?;
        next[idx] = q
            .to_u128()
            .unwrap_or(BETTING_CAPITAL_CAP)
            .min(BETTING_CAPITAL_CAP);
    }
    Ok(next)
}

/// Floor-rounded weighted average of the ten betting capitals (`fa-r8zg.54`).
#[must_use]
pub fn betting_weighted_average(capitals: &[u128; 10]) -> u128 {
    let mut sum = U256::ZERO;
    for (&w, &c) in BETTING_WEIGHTS.iter().zip(capitals.iter()) {
        sum = sum
            .checked_add(U256::from_product(w, c.min(BETTING_CAPITAL_CAP)))
            .unwrap_or(U256 {
                hi: u128::MAX,
                lo: u128::MAX,
            });
    }
    let (avg, _) = sum
        .checked_div_rem(U256::from_u128(BETTING_WEIGHT_DENOMINATOR))
        .unwrap_or((U256::from_u128(BETTING_CAPITAL_CAP), U256::ZERO));
    avg.to_u128()
        .unwrap_or(BETTING_CAPITAL_CAP)
        .min(BETTING_CAPITAL_CAP)
}

/// Rejection threshold `1 / risk` in units of [`BETTING_CAPITAL_SCALE`], rounded
/// conservatively upward if `10_000` is not divisible by `risk_bps`.
pub fn betting_rejection_threshold(confidence_level_bps: u32) -> Result<u128, LanternError> {
    if confidence_level_bps == 0 || confidence_level_bps >= 10_000 {
        return Err(LanternError::Parameter {
            procedure: "sample.sequential".into(),
            name: "confidence_level_bps".into(),
            message: "confidence_level_bps must lie strictly between 0 and 10000".into(),
        });
    }
    let risk_bps = u128::from(10_000u32 - confidence_level_bps);
    let num = U256::from_product(10_000, BETTING_CAPITAL_SCALE);
    let (q, r) = num
        .checked_div_rem(U256::from_u128(risk_bps))
        .ok_or(LanternError::Overflow("betting threshold"))?;
    let ceil_q = if r.is_zero() {
        q
    } else {
        q.checked_add(U256::from_u128(1))
            .ok_or(LanternError::Overflow("betting threshold ceil"))?
    };
    ceil_q
        .to_u128()
        .ok_or(LanternError::Overflow("betting threshold u128"))
}

/// Replayable [`DecisionCard`] pinning the ten fixed bets and weights of the
/// sequential betting martingale (`fa-r8zg.54` item 4, no learning).
#[must_use]
pub fn betting_decision_card(
    population_digest: [u8; 32],
    max_tainting: u32,
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
) -> DecisionCard {
    let candidates = vec![DecisionCandidate {
        action: "pinned_betting_mixture_10".into(),
        parameter: i128::from(max_tainting),
        analytic_score: 100,
    }];
    let mut features = Vec::with_capacity(20);
    for (i, (&b, &w)) in BETTING_NUMERATORS
        .iter()
        .zip(BETTING_WEIGHTS.iter())
        .enumerate()
    {
        features.push(DecisionFeature {
            name: format!("bet_{i}_pct"),
            value: b as i128,
            advisory: false,
        });
        features.push(DecisionFeature {
            name: format!("weight_{i}_of_20"),
            value: w as i128,
            advisory: false,
        });
    }
    evaluate_decision(
        policy_epoch,
        enforced_policy_epoch,
        DecisionKind::SamplingStratification,
        population_digest.to_vec(),
        candidates,
        features,
        BenefitInterval {
            lower_bps: 0,
            upper_bps: 0,
        },
    )
}

/// Binary search (halving) over whole minor units `1..=(n * P - 1)` for the
/// smallest tolerable misstatement `M` rejected by the betting martingale on
/// `scaled_taintings`; returns the rejected end (or `n * P` when nothing is rejected).
fn sequential_upper_limit_mantissa(
    scaled_taintings: &[(u128, u128)],
    max_population_misstatement: u128,
    threshold: u128,
) -> Result<u128, LanternError> {
    if max_population_misstatement <= 1 {
        return Ok(max_population_misstatement);
    }
    let test_rejects = |m_num: u128| -> Result<bool, LanternError> {
        let mut caps = [BETTING_CAPITAL_SCALE; 10];
        for &(tn, td) in scaled_taintings {
            caps = betting_step_capitals(&caps, m_num, max_population_misstatement, tn, td)?;
        }
        Ok(betting_weighted_average(&caps) >= threshold)
    };
    let max_m = max_population_misstatement
        .checked_sub(1)
        .ok_or(LanternError::Overflow("sequential upper limit bound"))?;
    if !test_rejects(max_m)? {
        return Ok(max_population_misstatement);
    }
    let mut lo: u128 = 1;
    let mut hi: u128 = max_m;
    while lo < hi {
        let mid = hi
            .checked_sub(lo)
            .and_then(|span| span.checked_div(2))
            .and_then(|half| lo.checked_add(half))
            .ok_or(LanternError::Overflow("sequential binary search midpoint"))?;
        if test_rejects(mid)? {
            hi = mid;
        } else {
            lo = mid
                .checked_add(1)
                .ok_or(LanternError::Overflow("sequential binary search advance"))?;
        }
    }
    Ok(hi)
}

/// Evaluate sequential audit observations `1..=k` under Ville's inequality
/// betting martingale (`fa-r8zg.54` item 4).
///
/// Independently redraws `1..=k` from `(population, effective_seed)` and
/// verifies every observation's `item_id` and `book_value` against the exact
/// seeded draw so substituted items or altered book values are always refused.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_sequential_sample(
    population: &SamplePopulation,
    effective_seed: u64,
    confidence_level_bps: u32,
    tolerable_misstatement: Amount,
    max_tainting: u32,
    observations: &[SequentialObservation],
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
) -> Result<SequentialEvaluation, LanternError> {
    let unit = population.unit;
    if max_tainting == 0 {
        return Err(LanternError::Parameter {
            procedure: "sample.sequential".into(),
            name: "max_tainting".into(),
            message: "max_tainting must be at least 1".into(),
        });
    }
    if tolerable_misstatement.unit != unit || tolerable_misstatement.mantissa <= 0 {
        return Err(LanternError::Parameter {
            procedure: "sample.sequential".into(),
            name: "tolerable".into(),
            message: "tolerable misstatement must be positive and match population unit".into(),
        });
    }
    let pop_total = u128::try_from(population.total_book_value.mantissa)
        .map_err(|_| LanternError::Overflow("sequential population total"))?;
    let max_pop_misstatement = pop_total
        .checked_mul(u128::from(max_tainting))
        .ok_or(LanternError::Overflow("sequential n * population"))?;
    let tol_u = u128::try_from(tolerable_misstatement.mantissa)
        .map_err(|_| LanternError::Overflow("sequential tolerable"))?;
    if tol_u >= max_pop_misstatement {
        return Err(LanternError::Parameter {
            procedure: "sample.sequential".into(),
            name: "tolerable".into(),
            message: format!(
                "tolerable misstatement {} must be strictly below max_tainting * population ({})",
                tolerable_misstatement.mantissa, max_pop_misstatement
            ),
        });
    }
    if observations.is_empty() {
        return Err(LanternError::Parameter {
            procedure: "sample.sequential".into(),
            name: "observations".into(),
            message: "at least one sequential draw observation is required".into(),
        });
    }

    // Enforce contiguous draws 1..=k with ZERO gaps or duplicates (`fa-r8zg.54` item 4).
    let mut by_draw: BTreeMap<usize, &SequentialObservation> = BTreeMap::new();
    for obs in observations {
        let d = obs.draw_number();
        if d == 0 {
            return Err(LanternError::Parameter {
                procedure: "sample.sequential".into(),
                name: "draw_number".into(),
                message: "draw numbers are 1-based; draw 0 is invalid".into(),
            });
        }
        if by_draw.insert(d, obs).is_some() {
            return Err(LanternError::Parameter {
                procedure: "sample.sequential".into(),
                name: "draw_number".into(),
                message: format!("duplicate observation for sequential draw #{d}"),
            });
        }
    }
    let max_draw = *by_draw.keys().next_back().unwrap_or(&0);
    for expected_draw in 1..=max_draw {
        if !by_draw.contains_key(&expected_draw) {
            return Err(LanternError::Parameter {
                procedure: "sample.sequential".into(),
                name: "draw_number".into(),
                message: format!(
                    "gap in sequential observations: draw #{expected_draw} is missing (must cover draws 1..={max_draw} without gaps)"
                ),
            });
        }
    }

    let expected_draws = sample_sequential_draws(population, effective_seed, max_draw)?;
    let threshold = betting_rejection_threshold(confidence_level_bps)?;
    let mut capitals = [BETTING_CAPITAL_SCALE; 10];
    let mut scaled_taintings: Vec<(u128, u128)> = Vec::with_capacity(max_draw);
    let mut understatements: Vec<(String, Amount)> = Vec::new();
    let mut step_logs: Vec<SequentialStepLog> = Vec::with_capacity(max_draw);
    let mut rejected_at_draw: Option<usize> = None;
    let mut lowest_limit_u = max_pop_misstatement;
    let mut has_unauditable_items = false;
    let mut audited_by_item: BTreeMap<&str, i128> = BTreeMap::new();

    for draw_number in 1..=max_draw {
        let obs = by_draw[&draw_number];
        let expected = &expected_draws[draw_number - 1];
        if obs.item_id() != expected.item_id {
            return Err(LanternError::Parameter {
                procedure: "sample.sequential".into(),
                name: "item_id".into(),
                message: format!(
                    "draw #{draw_number} supplied item `{}` but seeded draw selected `{}`",
                    obs.item_id(),
                    expected.item_id
                ),
            });
        }
        let bv = obs.book_value();
        if bv != expected.book_value {
            return Err(LanternError::Parameter {
                procedure: "sample.sequential".into(),
                name: "book_value".into(),
                message: format!(
                    "draw #{draw_number} (`{}`) supplied book_value {:?} but population holds {:?}",
                    obs.item_id(),
                    bv,
                    expected.book_value
                ),
            });
        }
        if bv.unit != unit || bv.mantissa <= 0 {
            return Err(LanternError::Parameter {
                procedure: "sample.sequential".into(),
                name: "book_value".into(),
                message: format!(
                    "draw #{draw_number} (`{}`) has invalid book_value",
                    obs.item_id()
                ),
            });
        }
        let bv_u = bv.mantissa as u128;
        let (t_num, t_den, unauditable) = match obs {
            SequentialObservation::Unauditable { .. } => {
                has_unauditable_items = true;
                (1u128, 1u128, true)
            }
            SequentialObservation::Audited {
                item_id,
                audited_value,
                ..
            } => {
                if audited_value.unit != unit {
                    return Err(LanternError::Parameter {
                        procedure: "sample.sequential".into(),
                        name: "unit".into(),
                        message: format!("draw #{draw_number} (`{item_id}`) unit mismatch"),
                    });
                }
                let diff = bv
                    .mantissa
                    .checked_sub(audited_value.mantissa)
                    .ok_or(LanternError::Overflow("sequential overstatement"))?;
                if diff < 0 {
                    // Understatement is listed separately and NEVER raises capital (`t = 0`).
                    understatements.push((
                        item_id.clone(),
                        Amount::new(unit, diff.checked_neg().unwrap_or(i128::MAX)),
                    ));
                    audited_by_item.entry(item_id.as_str()).or_insert(0);
                    (0u128, 1u128, false)
                } else if diff == 0 {
                    audited_by_item.entry(item_id.as_str()).or_insert(0);
                    (0u128, 1u128, false)
                } else {
                    let over_u = diff as u128;
                    let max_allowed = U256::from_product(bv_u, u128::from(max_tainting));
                    if U256::from_u128(over_u) > max_allowed {
                        return Err(LanternError::Parameter {
                            procedure: "sample.sequential".into(),
                            name: "max_tainting".into(),
                            message: format!(
                                "draw #{draw_number} (`{item_id}`) overstatement tainting {over_u}/{bv_u} exceeds stated max_tainting {max_tainting}"
                            ),
                        });
                    }
                    let scaled_den = bv_u
                        .checked_mul(u128::from(max_tainting))
                        .ok_or(LanternError::Overflow("sequential tainting denominator"))?;
                    audited_by_item.entry(item_id.as_str()).or_insert(diff);
                    (over_u, scaled_den, false)
                }
            }
        };

        scaled_taintings.push((t_num, t_den));
        capitals = betting_step_capitals(&capitals, tol_u, max_pop_misstatement, t_num, t_den)?;
        let avg = betting_weighted_average(&capitals);
        let rejected = avg >= threshold;
        if rejected && rejected_at_draw.is_none() {
            rejected_at_draw = Some(draw_number);
        }
        let step_limit_u =
            sequential_upper_limit_mantissa(&scaled_taintings, max_pop_misstatement, threshold)?;
        if step_limit_u < lowest_limit_u {
            lowest_limit_u = step_limit_u;
        }
        let step_limit_i = i128::try_from(step_limit_u)
            .map_err(|_| LanternError::Overflow("sequential upper limit i128"))?;
        step_logs.push(SequentialStepLog {
            draw_number,
            item_id: obs.item_id().to_string(),
            scaled_tainting_num: t_num,
            scaled_tainting_den: t_den,
            unauditable,
            capitals,
            average_capital: avg,
            current_upper_limit: Amount::new(unit, step_limit_i),
            rejected,
        });
    }

    let final_avg = betting_weighted_average(&capitals);
    let final_limit_u = step_logs.last().map_or(max_pop_misstatement, |l| {
        l.current_upper_limit.mantissa as u128
    });
    let all_population_audited = !has_unauditable_items
        && population
            .items
            .iter()
            .all(|item| audited_by_item.contains_key(item.item_id.as_str()));
    let exact_misstatement_if_complete = if all_population_audited {
        let mut exact_sum: i128 = 0;
        for item in &population.items {
            exact_sum = amount_sum(
                exact_sum,
                audited_by_item[item.item_id.as_str()],
                "complete population misstatement",
            )?;
        }
        Some(Amount::new(unit, exact_sum))
    } else {
        None
    };

    let decision_card = betting_decision_card(
        population.population_digest,
        max_tainting,
        policy_epoch,
        enforced_policy_epoch,
    );

    Ok(SequentialEvaluation {
        confidence_level_bps,
        rejection_threshold: threshold,
        max_tainting,
        tolerable_misstatement,
        draws_evaluated: max_draw,
        capitals,
        average_capital: final_avg,
        rejected_at_draw,
        upper_misstatement_limit: Amount::new(
            unit,
            i128::try_from(final_limit_u)
                .map_err(|_| LanternError::Overflow("final upper limit i128"))?,
        ),
        lowest_upper_limit_so_far: Amount::new(
            unit,
            i128::try_from(lowest_limit_u)
                .map_err(|_| LanternError::Overflow("lowest upper limit i128"))?,
        ),
        all_population_audited,
        exact_misstatement_if_complete,
        has_unauditable_items,
        understatements,
        step_logs,
        decision_card,
    })
}

/// Deterministic uniform sample without replacement (`fa sample uniform`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UniformSamplePlan {
    pub population_digest: [u8; 32],
    pub seed: u64,
    pub sample_size: usize,
    pub selected: Vec<PopulationItem>,
    pub certificate: SampleCertificate,
}

/// Draw a reproducible uniform sample of `sample_size` items without replacement
/// from `population` using `Pcg64Dxsm::new(seed)`.
pub fn sample_uniform(
    population: &SamplePopulation,
    seed: u64,
    sample_size: usize,
) -> Result<UniformSamplePlan, LanternError> {
    if sample_size == 0 || sample_size > population.items.len() {
        return Err(LanternError::Parameter {
            procedure: "sample.uniform".into(),
            name: "sample_size".into(),
            message: format!(
                "sample_size {sample_size} must lie in 1..={}",
                population.items.len()
            ),
        });
    }
    let mut indices: Vec<usize> = (0..population.items.len()).collect();
    let mut prng = Pcg64Dxsm::new(seed);
    let n = indices.len();
    for i in 0..sample_size {
        let offset = prng.next_bounded_u128((n - i) as u128) as usize;
        indices.swap(i, i + offset);
    }
    let mut chosen = indices[..sample_size].to_vec();
    chosen.sort_unstable();
    let selected: Vec<PopulationItem> = chosen
        .into_iter()
        .map(|idx| population.items[idx].clone())
        .collect();
    let selected_ids: Vec<String> = selected.iter().map(|s| s.item_id.clone()).collect();
    let certificate = SampleCertificate::compute(
        "uniform",
        population.population_digest,
        seed,
        &format!("sample_size={sample_size}"),
        selected_ids,
    );
    Ok(UniformSamplePlan {
        population_digest: population.population_digest,
        seed,
        sample_size,
        selected,
        certificate,
    })
}

/// Allocation for a single stratum under stratified sampling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StratumAllocation {
    pub stratum: String,
    pub population_count: usize,
    pub std_dev_mantissa: i128,
    pub allocated_sample_size: usize,
}

/// Stratified sample plan with the allocation its replayable [`DecisionCard`]
/// chose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StratifiedSamplePlan {
    pub population_digest: [u8; 32],
    pub seed: u64,
    pub total_sample_size: usize,
    /// `"neyman"`, or `"proportional"` when the card used its pinned
    /// fallback (no active sampling policy epoch).
    pub allocation: &'static str,
    pub strata: Vec<StratumAllocation>,
    pub selected: Vec<PopulationItem>,
    pub decision_card: DecisionCard,
    pub certificate: SampleCertificate,
}

/// Allocate a stratified sample over the population's declared strata and
/// draw it using `Pcg64Dxsm::new(seed)`, emitting a replayable
/// [`DecisionCard`]: Neyman allocation under an active policy epoch,
/// otherwise the pinned deterministic fallback, proportional allocation.
/// `basis` names how the strata were declared (for example book-value
/// bands); the certificate binds it with the allocation used.
pub fn sample_stratified_neyman(
    population: &SamplePopulation,
    seed: u64,
    total_sample_size: usize,
    basis: &str,
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
    _subject: VId,
) -> Result<StratifiedSamplePlan, LanternError> {
    let mut by_stratum: BTreeMap<String, Vec<&PopulationItem>> = BTreeMap::new();
    for item in &population.items {
        let key = item.stratum.clone().unwrap_or_else(|| "default".into());
        by_stratum.entry(key).or_default().push(item);
    }
    let h_count = by_stratum.len();
    if total_sample_size < h_count || total_sample_size > population.items.len() {
        return Err(LanternError::Parameter {
            procedure: "sample.stratified".into(),
            name: "total_sample_size".into(),
            message: format!(
                "total_sample_size {total_sample_size} must lie in {h_count}..={}",
                population.items.len()
            ),
        });
    }

    // The truncated mean and population standard deviation of each stratum's
    // book values, with the squared deviations summed exactly in 256 bits.
    let mut stratum_stats: Vec<(String, usize, i128)> = Vec::with_capacity(h_count);
    for (name, items) in &by_stratum {
        let nh = items.len();
        let count = u128::try_from(nh).map_err(|_| LanternError::Overflow("stratum size"))?;
        let sum = items.iter().try_fold(0i128, |sum, item| {
            amount_sum(sum, item.book_value.mantissa, "stratum book value sum")
        })?;
        let mean = i128::try_from(count)
            .ok()
            .and_then(|count| sum.checked_div(count))
            .ok_or(LanternError::Overflow("stratum mean"))?;
        let mut sq_sum = U256::ZERO;
        for item in items {
            let diff = item.book_value.mantissa.abs_diff(mean);
            sq_sum = sq_sum
                .checked_add(U256::from_product(diff, diff))
                .ok_or(LanternError::Overflow("stratum squared deviations"))?;
        }
        let (variance, _) = sq_sum
            .checked_div_rem(U256::from_u128(count))
            .ok_or(LanternError::Overflow("stratum variance"))?;
        let sigma = i128::try_from(variance.isqrt())
            .map_err(|_| LanternError::Overflow("stratum standard deviation"))?
            .max(1);
        stratum_stats.push((name.clone(), nh, sigma));
    }

    let allocate_by_weights = |weights: &[U256]| -> Result<Vec<usize>, LanternError> {
        let overflow = || LanternError::Overflow("stratum allocation");
        let mut alloc = vec![1usize; h_count];
        let remaining = total_sample_size - h_count;
        let weight_sum = weights
            .iter()
            .try_fold(U256::ZERO, |sum, &w| sum.checked_add(w))
            .ok_or_else(overflow)?;
        if remaining > 0 && !weight_sum.is_zero() {
            let mut quotas: Vec<(usize, U256)> = Vec::with_capacity(h_count);
            for (i, &w) in weights.iter().enumerate() {
                let cap = stratum_stats[i].1 - alloc[i];
                let exact_num = u128::try_from(remaining)
                    .ok()
                    .and_then(|remaining| w.checked_mul_u128(remaining))
                    .ok_or_else(overflow)?;
                let (quotient, rem) = exact_num.checked_div_rem(weight_sum).ok_or_else(overflow)?;
                let add = quotient
                    .to_u128()
                    .and_then(|q| usize::try_from(q).ok())
                    .ok_or_else(overflow)?
                    .min(cap);
                alloc[i] += add;
                quotas.push((i, rem));
            }
            let used: usize = alloc.iter().sum();
            let mut left = total_sample_size.saturating_sub(used);
            quotas.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            for &(i, _) in &quotas {
                if left == 0 {
                    break;
                }
                if alloc[i] < stratum_stats[i].1 {
                    alloc[i] += 1;
                    left -= 1;
                }
            }
            for (i, stat) in stratum_stats.iter().enumerate() {
                while left > 0 && alloc[i] < stat.1 {
                    alloc[i] += 1;
                    left -= 1;
                }
            }
        }
        Ok(alloc)
    };

    let mut neyman_weights = Vec::with_capacity(h_count);
    let mut prop_weights = Vec::with_capacity(h_count);
    for (_, nh, sigma) in &stratum_stats {
        let nh = u128::try_from(*nh).map_err(|_| LanternError::Overflow("stratum size"))?;
        neyman_weights.push(U256::from_product(nh, sigma.unsigned_abs()));
        prop_weights.push(U256::from_u128(nh));
    }

    let neyman_alloc = allocate_by_weights(&neyman_weights)?;
    let prop_alloc = allocate_by_weights(&prop_weights)?;

    // The pinned fallback (`DecisionKind::SamplingStratification`) is
    // proportional allocation; Neyman needs an active sampling policy epoch.
    let h_param = i128::try_from(h_count).map_err(|_| LanternError::Overflow("stratum count"))?;
    let candidates = vec![
        DecisionCandidate {
            action: "proportional_allocation".into(),
            parameter: 0,
            analytic_score: 50,
        },
        DecisionCandidate {
            action: "neyman_allocation".into(),
            parameter: h_param,
            analytic_score: 150,
        },
    ];
    let features: Vec<DecisionFeature> = stratum_stats
        .iter()
        .map(|(name, _, sigma)| DecisionFeature {
            name: format!("sigma_{name}"),
            value: *sigma,
            advisory: false,
        })
        .collect();

    let decision_card = evaluate_decision(
        policy_epoch,
        enforced_policy_epoch,
        DecisionKind::SamplingStratification,
        population.population_digest.to_vec(),
        candidates,
        features,
        BenefitInterval {
            lower_bps: 150,
            upper_bps: 650,
        },
    );

    let chosen_alloc = if decision_card.used_fallback() {
        &prop_alloc
    } else {
        &neyman_alloc
    };

    let mut prng = Pcg64Dxsm::new(seed);
    let mut strata_out = Vec::with_capacity(h_count);
    let mut selected = Vec::new();

    for ((name, nh, sigma), &nh_sample) in stratum_stats.into_iter().zip(chosen_alloc.iter()) {
        let items = &by_stratum[&name];
        let mut idx_pool: Vec<usize> = (0..nh).collect();
        for i in 0..nh_sample {
            let offset = prng.next_bounded_u128((nh - i) as u128) as usize;
            idx_pool.swap(i, i + offset);
        }
        let mut picked = idx_pool[..nh_sample].to_vec();
        picked.sort_unstable();
        for idx in picked {
            selected.push(items[idx].clone());
        }
        strata_out.push(StratumAllocation {
            stratum: name,
            population_count: nh,
            std_dev_mantissa: sigma,
            allocated_sample_size: nh_sample,
        });
    }

    // The certificate binds everything the draw depended on: the declared
    // basis, the allocation actually used, the policy epoch it was decided
    // under, and every stratum's population and allocated size.
    let allocation = if decision_card.used_fallback() {
        "proportional"
    } else {
        "neyman"
    };
    let mut summary = format!(
        "total_sample_size={total_sample_size};basis={basis};allocation={allocation};policy_epoch={}",
        policy_epoch.map_or_else(
            || "none".to_string(),
            |epoch| epoch.iter().map(|b| format!("{b:02x}")).collect::<String>()
        )
    );
    for s in &strata_out {
        summary.push_str(&format!(
            ";stratum={}:{}:{}",
            s.stratum, s.population_count, s.allocated_sample_size
        ));
    }
    let selected_ids: Vec<String> = selected.iter().map(|s| s.item_id.clone()).collect();
    let certificate = SampleCertificate::compute(
        "stratified",
        population.population_digest,
        seed,
        &summary,
        selected_ids,
    );

    Ok(StratifiedSamplePlan {
        population_digest: population.population_digest,
        seed,
        total_sample_size,
        allocation,
        strata: strata_out,
        selected,
        decision_card,
        certificate,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_money::rate::BigInt;
    use fa_reference::lantern::{naive_sample_mus, naive_stringer_bound_mantissa};

    fn fixture_population() -> SamplePopulation {
        let usd = UnitId(1);
        let items = vec![
            PopulationItem {
                item_id: "AR-001".into(),
                reference_vid: VId(1),
                stratum: Some("small".into()),
                book_value: Amount::new(usd, 12_000),
            },
            PopulationItem {
                item_id: "AR-002".into(),
                reference_vid: VId(2),
                stratum: Some("small".into()),
                book_value: Amount::new(usd, 18_000),
            },
            PopulationItem {
                item_id: "AR-003".into(),
                reference_vid: VId(3),
                stratum: Some("small".into()),
                book_value: Amount::new(usd, 25_000),
            },
            PopulationItem {
                item_id: "AR-004".into(),
                reference_vid: VId(4),
                stratum: Some("large".into()),
                book_value: Amount::new(usd, 45_000),
            },
            PopulationItem {
                item_id: "AR-005".into(),
                reference_vid: VId(5),
                stratum: Some("large".into()),
                book_value: Amount::new(usd, 60_000),
            },
            PopulationItem {
                item_id: "AR-006".into(),
                reference_vid: VId(6),
                stratum: Some("large".into()),
                book_value: Amount::new(usd, 30_000),
            },
        ];
        SamplePopulation::new("ar-open", usd, items).unwrap()
    }

    #[test]
    fn mus_sample_is_bit_reproducible_and_matches_reference_oracle() {
        let pop = fixture_population();
        let usd = UnitId(1);
        let interval = Amount::new(usd, 50_000);
        let s1 = sample_mus(&pop, 20_260_115, interval).unwrap();
        let s2 = sample_mus(&pop, 20_260_115, interval).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(
            s1.certificate.certificate_oid,
            s2.certificate.certificate_oid
        );
        assert_eq!(s1.top_stratum_count, 1);

        let raw_items: Vec<(String, i128)> = pop
            .items
            .iter()
            .map(|i| (i.item_id.clone(), i.book_value.mantissa))
            .collect();
        let oracle_ids = naive_sample_mus(&raw_items, s1.start_dollar_mantissa, 50_000);
        let actual_ids: Vec<String> = s1.selected.iter().map(|i| i.item_id.clone()).collect();
        assert_eq!(actual_ids, oracle_ids);
    }

    #[test]
    fn stringer_bound_matches_textbook_example_and_reference_oracle() {
        let usd = UnitId(1);
        let interval = Amount::new(usd, 1_000_000);
        let audited = vec![
            AuditedSampleItem {
                item_id: "INV-2".into(),
                book_value: Amount::new(usd, 200_000),
                audited_value: Amount::new(usd, 180_000),
            },
            AuditedSampleItem {
                item_id: "INV-1".into(),
                book_value: Amount::new(usd, 500_000),
                audited_value: Amount::new(usd, 400_000),
            },
        ];
        let eval = evaluate_stringer_bound(interval, 9_500, &audited).unwrap();
        assert_eq!(eval.basic_precision.mantissa, 3_000_000);
        assert_eq!(eval.most_likely_error.mantissa, 300_000);
        assert_eq!(eval.incremental_allowance.mantissa, 205_000);
        assert_eq!(eval.upper_misstatement_limit.mantissa, 3_505_000);

        let oracle_uml = naive_stringer_bound_mantissa(
            1_000_000,
            9_500,
            &[(200_000, 180_000), (500_000, 400_000)],
        );
        assert_eq!(eval.upper_misstatement_limit.mantissa, oracle_uml);
    }

    #[test]
    fn uniform_and_stratified_neyman_samples_are_reproducible_and_emit_decision_cards() {
        let pop = fixture_population();
        let u1 = sample_uniform(&pop, 42, 3).unwrap();
        let u2 = sample_uniform(&pop, 42, 3).unwrap();
        assert_eq!(u1, u2);
        assert_eq!(u1.selected.len(), 3);

        let epoch = [0x55; 32];
        let strat =
            sample_stratified_neyman(&pop, 42, 4, "fixture", Some(epoch), epoch, VId(99)).unwrap();
        assert_eq!(strat.selected.len(), 4);
        assert_eq!(
            strat.decision_card.verify_replay(epoch).unwrap(),
            strat.decision_card.digest().unwrap()
        );
        assert_eq!(strat.allocation, "neyman");

        // No active policy epoch: the card uses its pinned fallback, and the
        // certificate binds that proportional allocation, the basis and
        // every stratum's counts.
        let fallback =
            sample_stratified_neyman(&pop, 42, 4, "fixture", None, epoch, VId(99)).unwrap();
        assert!(fallback.decision_card.used_fallback());
        assert_eq!(fallback.allocation, "proportional");
        let summary = &fallback.certificate.parameters_summary;
        assert!(
            summary.starts_with(
                "total_sample_size=4;basis=fixture;allocation=proportional;policy_epoch=none;stratum="
            ),
            "{summary}"
        );
        let counts: usize = fallback
            .strata
            .iter()
            .map(|s| s.allocated_sample_size)
            .sum();
        assert_eq!(counts, 4);
        assert_ne!(
            fallback.certificate.certificate_oid,
            strat.certificate.certificate_oid
        );
    }

    #[test]
    fn numpy_seed_sequence_and_pcg64dxsm_vectors_are_bit_exact() {
        assert_eq!(
            SeedSequence::from_seed(0).generate_state(8),
            [
                0xb0f4_78be,
                0xdb2c_d7e7,
                0x2c71_ba49,
                0xabf4_641a,
                0x9d7b_8d41,
                0x20c6_ed6d,
                0x223c_39d4,
                0x2c40_99de,
            ]
        );
        assert_eq!(
            SeedSequence::from_seed(42).generate_state(8),
            [
                0xcd54_0ab7,
                0x9f1e_2e6d,
                0x79fb_94b6,
                0xd578_73dc,
                0x64d4_20b7,
                0x7d28_2a1b,
                0x4692_d5ff,
                0x3365_7971,
            ]
        );
        let mut generator = Pcg64Dxsm::from_seed(42);
        let actual: Vec<u64> = (0..8).map(|_| generator.next_u64()).collect();
        assert_eq!(
            actual,
            [
                0xab1c_5033_8e63_481d,
                0x01bd_f91d_548d_1872,
                0xa872_905d_0418_d0a1,
                0x5f0a_8427_0b80_eabc,
                0x34e8_2505_4db5_f685,
                0x319f_f93c_b20c_b433,
                0xc24f_b90e_b5d6_26af,
                0xf1c7_6bf8_e2e9_99a6,
            ]
        );

        let mut jumped = Pcg64Dxsm::from_seed(42);
        jumped.advance(8);
        assert_eq!(jumped.raw_state(), generator.raw_state());
        assert_eq!(jumped.next_u64(), generator.next_u64());

        let (state, increment) = generator.split_state();
        let mut restored = Pcg64Dxsm::from_split_state(state, increment);
        assert_eq!(generator.next_u64(), restored.next_u64());
        assert_eq!(generator.raw_state(), restored.raw_state());

        let left = SeedSequence::with_spawn_key(7, &[1, 2, 3]).generate_state(16);
        let repeated = SeedSequence::with_spawn_key(7, &[1, 2, 3]).generate_state(16);
        let reordered = SeedSequence::with_spawn_key(7, &[3, 2, 1]).generate_state(16);
        assert_eq!(left, repeated);
        assert_ne!(left, reordered);
        assert_eq!(
            SeedSequence::from_entropy_words(&[], &[]),
            SeedSequence::from_seed(0)
        );
    }

    #[test]
    fn sample_reproducibility_vectors_match_numpy_pcg64dxsm_snippet() {
        let pop = fixture_population();
        let usd = UnitId(1);
        // Pinned against `np.random.PCG64DXSM(20260115)` with 128-bit Lemire rejection:
        let mus = sample_mus(&pop, 20_260_115, Amount::new(usd, 50_000)).unwrap();
        assert_eq!(mus.start_dollar_mantissa, 25_653);
        let mus_indices: Vec<usize> = mus.selected.iter().map(|s| s.population_index).collect();
        assert_eq!(mus_indices, vec![1, 3, 4, 5]);
        assert_eq!(
            mus.certificate.selected_item_ids,
            vec!["AR-002", "AR-004", "AR-005", "AR-006"]
        );

        // Pinned against `np.random.PCG64DXSM(42)` partial Fisher-Yates (indices [0, 4, 5]):
        let uni = sample_uniform(&pop, 42, 3).unwrap();
        assert_eq!(
            uni.certificate.selected_item_ids,
            vec!["AR-001", "AR-005", "AR-006"]
        );

        // Pinned against `np.random.PCG64DXSM(42)` driving the snippet's
        // bounded draw through one partial Fisher-Yates per stratum, in
        // stratum-name order, at the allocation the strata record. Both
        // allocations give large 2 of 3 (sigma 12_247) and small 2 of 3
        // (sigma 5_312) here: the Neyman shares' largest remainder goes to
        // small.
        let epoch = [0x55; 32];
        for policy in [Some(epoch), None] {
            let strat =
                sample_stratified_neyman(&pop, 42, 4, "fixture", policy, epoch, VId(99)).unwrap();
            let strata: Vec<(&str, usize, i128, usize)> = strat
                .strata
                .iter()
                .map(|s| {
                    (
                        s.stratum.as_str(),
                        s.population_count,
                        s.std_dev_mantissa,
                        s.allocated_sample_size,
                    )
                })
                .collect();
            assert_eq!(
                strata,
                vec![("large", 3, 12_247, 2), ("small", 3, 5_312, 2)]
            );
            assert_eq!(
                strat.certificate.selected_item_ids,
                vec!["AR-004", "AR-005", "AR-002", "AR-003"]
            );
        }

        // Where the two allocations disagree, each is pinned the same way:
        // a widely spread stratum and a nearly constant one, seed 7, size 5.
        let item = |id: &str, vid: u128, stratum: &str, mantissa: i128| PopulationItem {
            item_id: id.into(),
            reference_vid: VId(vid),
            stratum: Some(stratum.into()),
            book_value: Amount::new(usd, mantissa),
        };
        let divergent = SamplePopulation::new(
            "divergent",
            usd,
            vec![
                item("D-01", 1, "hi", 10_000),
                item("D-02", 2, "hi", 100_000),
                item("D-03", 3, "hi", 190_000),
                item("D-04", 4, "lo", 50_000),
                item("D-05", 5, "lo", 50_001),
                item("D-06", 6, "lo", 50_002),
                item("D-07", 7, "lo", 50_003),
                item("D-08", 8, "lo", 50_004),
            ],
        )
        .unwrap();
        for (policy, allocated, selected) in [
            (
                Some(epoch),
                [3, 2],
                ["D-01", "D-02", "D-03", "D-06", "D-08"],
            ),
            (None, [2, 3], ["D-01", "D-03", "D-05", "D-06", "D-08"]),
        ] {
            let strat =
                sample_stratified_neyman(&divergent, 7, 5, "fixture", policy, epoch, VId(99))
                    .unwrap();
            let sigmas: Vec<i128> = strat.strata.iter().map(|s| s.std_dev_mantissa).collect();
            assert_eq!(sigmas, vec![73_484, 1]);
            let sizes: Vec<usize> = strat
                .strata
                .iter()
                .map(|s| s.allocated_sample_size)
                .collect();
            assert_eq!(sizes, allocated);
            assert_eq!(strat.certificate.selected_item_ids, selected);
        }
    }

    fn big(value: u128) -> BigInt {
        BigInt::from_bytes_le(&value.to_le_bytes())
    }

    /// `(D * S_k(x), D * E_N(x))` for `x = a / 10^4`, where `S_k(x) =
    /// sum_{j<=k} x^j / j!`, `E_N(x) = sum_{j<=N} x^j / j!` and `D =
    /// 10^(4N) * N!`, so every term `D * x^j / j! = a^j * 10^(4(N-j)) *
    /// N!/j!` is an integer.
    #[allow(clippy::arithmetic_side_effects)] // arbitrary-precision BigInt
    fn scaled_poisson_sums(a: u128, k: usize, n: usize) -> (BigInt, BigInt) {
        let mut falling = vec![big(1); n + 1];
        for j in (1..=n).rev() {
            falling[j - 1] = &falling[j] * &big(j as u128);
        }
        let mut tens = vec![big(1); n + 1];
        for i in 1..=n {
            tens[i] = &tens[i - 1] * &big(10_000);
        }
        let (mut partial, mut total, mut power) = (big(0), big(0), big(1));
        for j in 0..=n {
            let term = &(&power * &tens[n - j]) * &falling[j];
            if j <= k {
                partial += &term;
            }
            total += &term;
            power = &power * &big(a);
        }
        (partial, total)
    }

    /// Every registered Poisson factor is its exact one-sided upper limit
    /// rounded up to 0.01, proved in integers. P(X <= k; x) = S_k(x) e^-x,
    /// and E_N(x) <= e^x <= E_N(x) + T_N(x) with the tail bound T_N(x) =
    /// x^(N+1) / (N+1)! * (N+2) / (N+2-x) for N + 2 > x. With 1 - c = 1/d:
    /// - d * S_k(R) <= E_N(R) proves P(X <= k; R) <= 1 - c: R is at or above
    ///   the limit, so the bound is conservative;
    /// - d * S_k(R - 0.01) > E_N + T_N there proves P > 1 - c: R - 0.01 is
    ///   below the limit, so R is exactly the limit rounded up to 0.01.
    #[test]
    fn poisson_factors_are_the_upper_limits_rounded_up_to_a_hundredth() {
        for (confidence, d) in [(9_000u32, 10u128), (9_500, 20), (9_900, 100)] {
            for k in 0..=MAX_TABLED_MISSTATEMENTS {
                let r = poisson_upper_factor_bps(confidence, k).unwrap();
                let n = usize::try_from(4 * r / 10_000).unwrap() + 40;
                let (partial, total) = scaled_poisson_sums(r, k, n);
                assert!(
                    &partial * &big(d) <= total,
                    "{confidence} k={k}: R={r} is below the exact limit"
                );
                let mu = r - 100;
                let (partial, total) = scaled_poisson_sums(mu, k, n);
                let n = n as u128;
                // D * T_N(mu) = mu^(N+1) * (N+2) / ((N+1) * (10^4 (N+2) - mu)).
                let tail_num = big(mu).pow(u32::try_from(n + 1).unwrap()) * big(n + 2);
                let tail_den = big(n + 1) * big(10_000 * (n + 2) - mu);
                assert!(
                    &(&partial * &big(d)) * &tail_den > &total * &tail_den + &tail_num,
                    "{confidence} k={k}: R - 0.01 = {mu} is not below the exact limit"
                );
            }
            assert!(
                matches!(
                    poisson_upper_factor_bps(confidence, MAX_TABLED_MISSTATEMENTS + 1),
                    Err(LanternError::Parameter { ref name, .. }) if name == "misstatements"
                ),
                "beyond the table the factor is refused, never extrapolated"
            );
        }
    }

    /// The planned interval is (TM - EM x EF) / R(0), rounded down: the
    /// AICPA guide's 50,000.00 tolerable, 5,000.00 expected at 95% plans
    /// (50,000 - 8,000) / 3.00 = 14,000.00; at 90%, 42,500 / 2.31 rounds
    /// down to 18,398.26; at 99%, 40,500 / 4.61 to 8,785.24.
    #[test]
    fn mus_interval_is_planned_from_tolerable_and_expected_misstatement() {
        let usd = UnitId(1);
        let tm = Amount::new(usd, 5_000_000);
        let em = Amount::new(usd, 500_000);
        for (confidence, interval) in [(9_500, 1_400_000), (9_000, 1_839_826), (9_900, 878_524)] {
            assert_eq!(
                mus_interval(tm, em, confidence).unwrap(),
                Amount::new(usd, interval),
                "{confidence}"
            );
        }
        // Expecting no misstatement plans the reliability factor alone.
        assert_eq!(
            mus_interval(tm, Amount::new(usd, 0), 9_500).unwrap(),
            Amount::new(usd, 1_666_666)
        );
        let refused = |result: Result<Amount, LanternError>, field: &str| {
            assert!(
                matches!(&result, Err(LanternError::Parameter { name, .. }) if name == field),
                "{field}: {result:?}"
            );
        };
        // EM x EF reaching TM leaves nothing to plan for.
        refused(
            mus_interval(tm, Amount::new(usd, 3_125_000), 9_500),
            "expected",
        );
        refused(
            mus_interval(tm, Amount::new(UnitId(2), 0), 9_500),
            "expected",
        );
        refused(
            mus_interval(Amount::new(usd, 0), Amount::new(usd, 0), 9_500),
            "tolerable",
        );
        refused(mus_interval(tm, Amount::new(usd, -1), 9_500), "tolerable");
        refused(mus_interval(tm, em, 8_000), "confidence_level_bps");
    }

    /// A sample with more misstatements than the factor table covers is
    /// refused; one at the table's end is evaluated.
    #[test]
    fn stringer_bound_is_refused_beyond_the_factor_table() {
        let usd = UnitId(1);
        let tainted = |count: usize| -> Vec<AuditedSampleItem> {
            (0..count)
                .map(|i| AuditedSampleItem {
                    item_id: format!("AR-{i:03}"),
                    book_value: Amount::new(usd, 10_000),
                    audited_value: Amount::new(usd, 9_000),
                })
                .collect()
        };
        let interval = Amount::new(usd, 100_000);
        for confidence in [9_000, 9_500, 9_900] {
            let at_end = evaluate_stringer_bound(interval, confidence, &tainted(40)).unwrap();
            assert_eq!(at_end.misstatement_count, 40);
            assert!(matches!(
                evaluate_stringer_bound(interval, confidence, &tainted(41)),
                Err(LanternError::Parameter { ref name, .. }) if name == "misstatements"
            ));
        }
    }

    /// Understated items are listed with what they are understated by, in
    /// sample order; overstated and exact items are not. Listing them leaves
    /// the Stringer limit where the overstatements alone put it, and a
    /// difference outside `i128` is refused, not dropped.
    #[test]
    fn understatements_are_listed_with_their_amount_and_leave_the_limit_alone() {
        let usd = UnitId(1);
        let item = |id: &str, book: i128, audited: i128| AuditedSampleItem {
            item_id: id.into(),
            book_value: Amount::new(usd, book),
            audited_value: Amount::new(usd, audited),
        };
        let interval = Amount::new(usd, 100_000);
        let overstated = vec![item("AR-1", 10_000, 9_000), item("AR-3", 30_000, 30_000)];
        let mixed = vec![
            item("AR-1", 10_000, 9_000),
            item("AR-2", 20_000, 25_000),
            item("AR-3", 30_000, 30_000),
            item("AR-4", 40_000, 40_001),
        ];
        assert_eq!(
            collect_understatements(&mixed).unwrap(),
            vec![
                ("AR-2".to_string(), Amount::new(usd, 5_000)),
                ("AR-4".to_string(), Amount::new(usd, 1)),
            ]
        );
        assert_eq!(collect_understatements(&overstated).unwrap(), Vec::new());
        assert_eq!(
            evaluate_stringer_bound(interval, 9_500, &mixed).unwrap(),
            evaluate_stringer_bound(interval, 9_500, &overstated).unwrap()
        );
        assert!(matches!(
            collect_understatements(&[item("AR-9", -1, i128::MAX)]),
            Err(LanternError::Overflow(_))
        ));
    }

    #[test]
    fn stringer_counts_multiple_top_stratum_misstatements_and_mus_handles_near_max_totals() {
        let usd = UnitId(1);
        let interval = Amount::new(usd, 100_000);
        let audited = vec![
            AuditedSampleItem {
                item_id: "TOP-1".into(),
                book_value: Amount::new(usd, 150_000),
                audited_value: Amount::new(usd, 140_000),
            },
            AuditedSampleItem {
                item_id: "TOP-2".into(),
                book_value: Amount::new(usd, 200_000),
                audited_value: Amount::new(usd, 175_000),
            },
            AuditedSampleItem {
                item_id: "LOW-1".into(),
                book_value: Amount::new(usd, 50_000),
                audited_value: Amount::new(usd, 45_000),
            },
        ];
        let eval = evaluate_stringer_bound(interval, 9_500, &audited).unwrap();
        assert_eq!(eval.top_stratum_misstatement.mantissa, 35_000);
        assert_eq!(eval.misstatement_count, 3);

        // Two non-top-stratum items summing to i128::MAX with interval = i128::MAX - 10
        // land their single systematic hit close to i128::MAX; advancing next_hit must
        // not trigger a false overflow when no further representable hit can occur.
        let step = Amount::new(usd, i128::MAX.checked_sub(10).unwrap());
        let half = i128::MAX.checked_div(2).unwrap();
        let pop = SamplePopulation::new(
            "near-max",
            usd,
            vec![
                PopulationItem {
                    item_id: "A".into(),
                    reference_vid: VId(1),
                    stratum: None,
                    book_value: Amount::new(usd, half),
                },
                PopulationItem {
                    item_id: "B".into(),
                    reference_vid: VId(2),
                    stratum: None,
                    book_value: Amount::new(usd, i128::MAX.checked_sub(half).unwrap()),
                },
            ],
        )
        .unwrap();
        let plan = sample_mus(&pop, 7, step).unwrap();
        assert_eq!(plan.top_stratum_count, 0);
        assert_eq!(plan.systematic_sample_count, 1);
        assert_eq!(plan.selected.len(), 1);
    }

    // -----------------------------------------------------------------------
    // `fa-r8zg.54` acceptance tests
    // -----------------------------------------------------------------------

    #[test]
    fn a_tainting_above_the_stated_maximum_is_refused_and_the_maximum_scales_the_limit() {
        let usd = UnitId(1);
        // 1. Reproduces the 2026-12-22 reality check: book=991.00, audited=-2000.00 -> tainting 302% (> 100%)
        //    MUST be refused under default max_tainting=1!
        let over_302 = vec![AuditedSampleItem {
            item_id: "INV-302".into(),
            book_value: Amount::new(usd, 99_100),
            audited_value: Amount::new(usd, -200_000),
        }];
        let err = evaluate_stringer_bound(Amount::new(usd, 350_000), 9_500, &over_302)
            .expect_err("302% tainting on sampled item must be refused at default max_tainting=1");
        assert!(
            matches!(&err, LanternError::Parameter { name, .. } if name == "max_tainting"),
            "unexpected error: {err:?}"
        );

        // 2. Top-stratum item (book_value >= interval) is examined in full and needs NO tainting limit!
        let top_302 = vec![AuditedSampleItem {
            item_id: "TOP-302".into(),
            book_value: Amount::new(usd, 400_000),
            audited_value: Amount::new(usd, -800_000),
        }];
        let top_eval = evaluate_stringer_bound(Amount::new(usd, 350_000), 9_500, &top_302)
            .expect("top-stratum item >= interval needs no tainting cap");
        assert_eq!(top_eval.top_stratum_misstatement.mantissa, 1_200_000);

        // 3. Exact worked example from `fa-r8zg.54` item 3:
        //    interval = 3,500, max_tainting n = 3, one error with tainting = 2 (book=1,000, audited=-1,000), 95%:
        //    3 * 3,500 * 3.00 + 3,500 * 1.75 * 2 = 31,500 + 12,250 = 43,750!
        let worked = vec![AuditedSampleItem {
            item_id: "INV-2X".into(),
            book_value: Amount::new(usd, 1_000),
            audited_value: Amount::new(usd, -1_000),
        }];
        let eval_n3 =
            evaluate_stringer_bound_with_max_tainting(Amount::new(usd, 3_500), 9_500, 3, &worked)
                .expect("tainting=2 must succeed under max_tainting=3");
        assert_eq!(eval_n3.basic_precision.mantissa, 31_500);
        assert_eq!(eval_n3.most_likely_error.mantissa, 7_000);
        assert_eq!(eval_n3.incremental_allowance.mantissa, 5_250);
        assert_eq!(eval_n3.upper_misstatement_limit.mantissa, 43_750);

        // Same tainting=2 is still refused under max_tainting=1 and accepted at max_tainting=2.
        assert!(
            evaluate_stringer_bound_with_max_tainting(Amount::new(usd, 3_500), 9_500, 1, &worked)
                .is_err()
        );
        let eval_n2 =
            evaluate_stringer_bound_with_max_tainting(Amount::new(usd, 3_500), 9_500, 2, &worked)
                .unwrap();
        assert_eq!(eval_n2.basic_precision.mantissa, 21_000);
        assert_eq!(eval_n2.upper_misstatement_limit.mantissa, 33_250);

        // 4. Planning interval scales down by `max_tainting` so clean samples can still pass!
        let tm = Amount::new(usd, 5_000_000);
        let em = Amount::new(usd, 500_000);
        let i1 = mus_interval_with_max_tainting(tm, em, 9_500, 1).unwrap();
        let i3 = mus_interval_with_max_tainting(tm, em, 9_500, 3).unwrap();
        assert_eq!(i1.mantissa, 1_400_000);
        assert_eq!(i3.mantissa, 466_666);
        let clean_n3 = evaluate_stringer_bound_with_max_tainting(i3, 9_500, 3, &[]).unwrap();
        assert!(clean_n3.upper_misstatement_limit.mantissa <= tm.mantissa);
    }

    #[test]
    fn the_chance_of_ever_stopping_wrongly_is_at_most_the_risk_by_exact_enumeration() {
        // Exact DP enumeration over all paths up to 12 draws with zero simulation and zero tolerance
        // (`fa-r8zg.54` Tests and logging). Uses exact rational probabilities `(num, den)` with `BigInt`.
        #[allow(clippy::arithmetic_side_effects)]
        fn exact_stop_probability(
            m_num: u128,
            m_den: u128,
            taint_num: u128,
            taint_den: u128,
            confidence_bps: u32,
            max_draws: usize,
            use_max_capital: bool,
        ) -> (BigInt, BigInt) {
            // p_err = (m_num / m_den) / (taint_num / taint_den) = (m_num * taint_den) / (m_den * taint_num)
            let p_num = m_num * taint_den;
            let p_den = m_den * taint_num;
            let q_num = p_den - p_num;
            let threshold = betting_rejection_threshold(confidence_bps).unwrap();

            // Represent active probability mass at draw `d` scaled by `p_den^d` as exact integers!
            let mut active: BTreeMap<[u128; 10], BigInt> = BTreeMap::new();
            active.insert([BETTING_CAPITAL_SCALE; 10], big(1));
            let mut stopped_scaled = big(0);
            let p_den_big = big(p_den);
            let p_num_big = big(p_num);
            let q_num_big = big(q_num);

            for _ in 0..max_draws {
                stopped_scaled = &stopped_scaled * &p_den_big;
                let mut next: BTreeMap<[u128; 10], BigInt> = BTreeMap::new();
                for (caps, weight) in active {
                    for (tn, td, branch_w) in [
                        (0u128, 1u128, &q_num_big),
                        (taint_num, taint_den, &p_num_big),
                    ] {
                        if branch_w == &big(0) {
                            continue;
                        }
                        let nc = betting_step_capitals(&caps, m_num, m_den, tn, td).unwrap();
                        let score = if use_max_capital {
                            nc.into_iter().max().unwrap_or(0)
                        } else {
                            betting_weighted_average(&nc)
                        };
                        let w = &weight * branch_w;
                        if score >= threshold {
                            stopped_scaled += &w;
                        } else {
                            next.entry(nc).and_modify(|e| *e += &w).or_insert(w);
                        }
                    }
                }
                active = next;
            }
            let total_den = p_den_big.pow(u32::try_from(max_draws).unwrap());
            (stopped_scaled, total_den)
        }

        // Exact check across every required combination: shares 3/10, 2/5, 1/2;
        // taintings 1/2 and 1 (with 0 as the clean outcome); risks 5% (9500) and 10% (9000).
        for (m_num, m_den) in [(3u128, 10u128), (2, 5), (1, 2)] {
            for (t_num, t_den) in [(1u128, 2u128), (1, 1)] {
                for (conf, risk_den) in [(9_500u32, 20u128), (9_000u32, 10u128)] {
                    let (num, den) =
                        exact_stop_probability(m_num, m_den, t_num, t_den, conf, 12, false);
                    // Ville's inequality: P(ever stop wrongly) <= 1 / risk_den (exact cross-multiplication!).
                    assert!(
                        &num * &big(risk_den) <= den,
                        "Ville bound violated for m={m_num}/{m_den} taint={t_num}/{t_den} conf={conf}"
                    );
                    if t_num == 1 && t_den == 1 {
                        assert!(
                            num > big(0),
                            "whole-error probability must be > 0 for m={m_num}/{m_den} conf={conf}"
                        );
                    }
                }
            }
        }

        // Pin exact 5% whole-error probabilities from `fa-r8zg.54`: 2.82%, 2.80%, 1.86%!
        for ((m_num, m_den), expected_bp_low, expected_bp_high) in [
            ((3u128, 10u128), 282u128, 283u128), // 2.8248%
            ((2u128, 5u128), 279u128, 280u128),  // 2.7994%
            ((1u128, 2u128), 185u128, 186u128),  // 1.8555%
        ] {
            let (num, den) = exact_stop_probability(m_num, m_den, 1, 1, 9_500, 12, false);
            let scaled_10k = &num * &big(10_000);
            assert!(
                scaled_10k >= &den * &big(expected_bp_low)
                    && scaled_10k < &den * &big(expected_bp_high),
                "m={m_num}/{m_den} out of exact expected band [{expected_bp_low}, {expected_bp_high}) bps"
            );
        }

        // Counter-test (`fa-r8zg.54`): using max of the ten capitals instead of their weighted average
        // gives 5.5363% (> 5% risk!) at m=2/5, risk=5%, whole errors — MUST VIOLATE Ville's bound!
        let (max_num, max_den) = exact_stop_probability(2, 5, 1, 1, 9_500, 12, true);
        assert!(
            &max_num * &big(20) > max_den,
            "max-of-ten counter-test MUST exceed 5% risk"
        );
        let max_bps = &max_num * &big(10_000);
        assert!(
            max_bps >= &max_den * &big(553) && max_bps < &max_den * &big(554),
            "max-of-ten counter-test expected ~5.5363% (553..554 bps)"
        );
    }

    #[test]
    fn betting_capital_matches_the_independent_script_and_rounds_down() {
        // Pinned to the last 10^-18 unit against independent Python script `verify_betting.py`
        // for m = 1/5 and fixed tainting sequence [0, 0, 1/4, 0, 1/2, 0, 1, 0].
        let sequence: &[(u128, u128, u128, [u128; 10])] = &[
            (
                0,
                1,
                1_183_000_000_000_000_000,
                [
                    1_025_000_000_000_000_000,
                    1_050_000_000_000_000_000,
                    1_075_000_000_000_000_000,
                    1_100_000_000_000_000_000,
                    1_125_000_000_000_000_000,
                    1_150_000_000_000_000_000,
                    1_175_000_000_000_000_000,
                    1_200_000_000_000_000_000,
                    1_225_000_000_000_000_000,
                    1_247_500_000_000_000_000,
                ],
            ),
            (
                0,
                1,
                1_404_408_125_000_000_000,
                [
                    1_050_625_000_000_000_000,
                    1_102_500_000_000_000_000,
                    1_155_625_000_000_000_000,
                    1_210_000_000_000_000_000,
                    1_265_625_000_000_000_000,
                    1_322_500_000_000_000_000,
                    1_380_625_000_000_000_000,
                    1_440_000_000_000_000_000,
                    1_500_625_000_000_000_000,
                    1_556_256_250_000_000_000,
                ],
            ),
            (
                1,
                4,
                1_337_327_344_921_875_000,
                [
                    1_044_058_593_750_000_000,
                    1_088_718_750_000_000_000,
                    1_133_957_031_250_000_000,
                    1_179_750_000_000_000_000,
                    1_226_074_218_750_000_000,
                    1_272_906_250_000_000_000,
                    1_320_222_656_250_000_000,
                    1_368_000_000_000_000_000,
                    1_416_214_843_750_000_000,
                    1_459_962_894_531_250_000,
                ],
            ),
            (
                0,
                1,
                1_591_310_874_020_507_812,
                [
                    1_070_160_058_593_750_000,
                    1_143_154_687_500_000_000,
                    1_219_003_808_593_750_000,
                    1_297_725_000_000_000_000,
                    1_379_333_496_093_750_000,
                    1_463_842_187_500_000_000,
                    1_551_261_621_093_750_000,
                    1_641_600_000_000_000_000,
                    1_734_863_183_593_750_000,
                    1_821_303_710_927_734_375,
                ],
            ),
            (
                1,
                2,
                1_129_108_600_523_060_302,
                [
                    1_030_029_056_396_484_375,
                    1_057_418_085_937_500_000,
                    1_081_865_880_126_953_125,
                    1_103_066_250_000_000_000,
                    1_120_708_465_576_171_875,
                    1_134_477_695_312_500_000,
                    1_144_055_445_556_640_625,
                    1_149_120_000_000_000_000,
                    1_149_346_859_130_859_375,
                    1_145_144_708_245_812_988,
                ],
            ),
            (
                0,
                1,
                1_337_875_994_528_952_053,
                [
                    1_055_779_782_806_396_484,
                    1_110_288_990_234_375_000,
                    1_163_005_821_136_474_609,
                    1_213_372_875_000_000_000,
                    1_260_797_023_773_193_359,
                    1_304_649_349_609_375_000,
                    1_344_265_148_529_052_734,
                    1_378_944_000_000_000_000,
                    1_407_949_902_435_302_734,
                    1_428_568_023_536_651_702,
                ],
            ),
            (
                1,
                1,
                326_992_488_987_144_378,
                [
                    950_201_804_525_756_835,
                    888_231_192_187_500_000,
                    814_104_074_795_532_226,
                    728_023_725_000_000_000,
                    630_398_511_886_596_679,
                    521_859_739_843_750_000,
                    403_279_544_558_715_820,
                    275_788_800_000_000_000,
                    140_794_990_243_530_273,
                    14_285_680_235_366_517,
                ],
            ),
            (
                0,
                1,
                364_917_421_225_085_277,
                [
                    973_956_849_638_900_755,
                    932_642_751_796_875_000,
                    875_161_880_405_197_142,
                    800_826_097_500_000_000,
                    709_198_325_872_421_263,
                    600_138_700_820_312_500,
                    473_853_464_856_491_088,
                    330_946_560_000_000_000,
                    172_473_863_048_324_584,
                    17_821_386_093_619_729,
                ],
            ),
        ];

        let mut caps = [BETTING_CAPITAL_SCALE; 10];
        for (step, &(tn, td, want_avg, want_caps)) in sequence.iter().enumerate() {
            caps = betting_step_capitals(&caps, 1, 5, tn, td).unwrap();
            assert_eq!(caps, want_caps, "step {} capitals mismatch", step + 1);
            assert_eq!(
                betting_weighted_average(&caps),
                want_avg,
                "step {} weighted average mismatch",
                step + 1
            );
        }

        // Floor rounding check: for repeating decimal `m = 1/3`, `1 + 0.1 * (1/3)/(2/3) = 1.05`,
        // while `1 + 0.3 * (1/3 - 1/7)/(2/3) = 1 + 0.3 * (4/21) * (3/2) = 1 + 6/70 = 76/70 = 38/35`,
        // exact value = 1.085714285714285714285..., floor at 10^-18 MUST be 1_085_714_285_714_285_714!
        let floor_caps = betting_step_capitals(&[BETTING_CAPITAL_SCALE; 10], 1, 3, 1, 7).unwrap();
        assert_eq!(floor_caps[2], 1_085_714_285_714_285_714);

        // Cap saturation check: 120 clean items at m = 999/1000 saturate cleanly at 2^127 - 1 without wrapping!
        let mut big_caps = [BETTING_CAPITAL_SCALE; 10];
        for _ in 0..120 {
            big_caps = betting_step_capitals(&big_caps, 999, 1_000, 0, 1).unwrap();
        }
        assert_eq!(big_caps[9], BETTING_CAPITAL_CAP);
        assert!(betting_weighted_average(&big_caps) <= BETTING_CAPITAL_CAP);
    }

    #[test]
    fn a_skipped_item_or_an_understatement_never_helps_the_auditor() {
        let pop = fixture_population();
        let usd = UnitId(1);
        let epoch = [0x44; 32];
        let tolerable = Amount::new(usd, 19_000); // 10% of 190_000

        // 1. Seed commitment verifies right secret and refuses wrong secret.
        let secret = [0xA5; 32];
        let commit = compute_seed_commitment(2026, &secret);
        verify_seed_commitment(&commit, 2026, &secret).unwrap();
        let mut wrong_secret = secret;
        wrong_secret[0] ^= 1;
        assert!(verify_seed_commitment(&commit, 2026, &wrong_secret).is_err());
        let eff_seed = derive_effective_seed(2026, &secret, &[0x11; 32]);
        let draws = sample_sequential_draws(&pop, eff_seed, 3).unwrap();
        assert_eq!(draws.len(), 3);

        // 2. A gap in sequential observations (missing draw #2) is refused by name!
        let gapped = vec![
            SequentialObservation::Audited {
                draw_number: 1,
                item_id: draws[0].item_id.clone(),
                book_value: draws[0].book_value,
                audited_value: draws[0].book_value,
            },
            SequentialObservation::Audited {
                draw_number: 3,
                item_id: draws[2].item_id.clone(),
                book_value: draws[2].book_value,
                audited_value: draws[2].book_value,
            },
        ];
        let gap_err = evaluate_sequential_sample(
            &pop,
            eff_seed,
            9_500,
            tolerable,
            1,
            &gapped,
            Some(epoch),
            epoch,
        )
        .expect_err("missing draw #2 must be refused");
        assert!(
            gap_err.to_string().contains("#2"),
            "gap error must name missing draw #2: {gap_err}"
        );

        // 3. An understatement (30x book value!) NEVER raises capital — produces the exact same
        //    capitals as a clean (0-tainting) item and lists the understatement separately!
        let clean_obs = vec![SequentialObservation::Audited {
            draw_number: 1,
            item_id: draws[0].item_id.clone(),
            book_value: draws[0].book_value,
            audited_value: draws[0].book_value,
        }];
        let huge_under_obs = vec![SequentialObservation::Audited {
            draw_number: 1,
            item_id: draws[0].item_id.clone(),
            book_value: draws[0].book_value,
            audited_value: Amount::new(usd, draws[0].book_value.mantissa * 31),
        }];
        let eval_clean = evaluate_sequential_sample(
            &pop,
            eff_seed,
            9_500,
            tolerable,
            1,
            &clean_obs,
            Some(epoch),
            epoch,
        )
        .unwrap();
        let eval_under = evaluate_sequential_sample(
            &pop,
            eff_seed,
            9_500,
            tolerable,
            1,
            &huge_under_obs,
            Some(epoch),
            epoch,
        )
        .unwrap();
        assert_eq!(eval_under.capitals, eval_clean.capitals);
        assert_eq!(eval_under.average_capital, eval_clean.average_capital);
        assert_eq!(eval_under.understatements.len(), 1);
        assert_eq!(
            eval_under.understatements[0].1.mantissa,
            draws[0].book_value.mantissa * 30
        );

        // 4. An unauditable item counts as wrong by `max_tainting` (reduces capital strictly below clean)
        //    and NEVER yields an exact population misstatement total!
        let unauditable_obs = vec![SequentialObservation::Unauditable {
            draw_number: 1,
            item_id: draws[0].item_id.clone(),
            book_value: draws[0].book_value,
            reason: "supporting invoice missing".into(),
        }];
        let eval_missing = evaluate_sequential_sample(
            &pop,
            eff_seed,
            9_500,
            tolerable,
            1,
            &unauditable_obs,
            Some(epoch),
            epoch,
        )
        .unwrap();
        assert!(eval_missing.has_unauditable_items);
        assert_eq!(eval_missing.exact_misstatement_if_complete, None);
        assert!(eval_missing.average_capital < eval_clean.average_capital);
        assert!(eval_missing.average_capital < BETTING_CAPITAL_SCALE);

        // 5. Tolerable >= max_tainting * population is refused!
        let bad_tol = evaluate_sequential_sample(
            &pop,
            eff_seed,
            9_500,
            pop.total_book_value,
            1,
            &clean_obs,
            Some(epoch),
            epoch,
        );
        assert!(bad_tol.is_err());

        // 6. Planted negative (#55643 item 6): substituting a cherry-picked 1-cent item or altered
        //    book value instead of the seeded draw is refused!
        let wrong_item_obs = vec![SequentialObservation::Audited {
            draw_number: 1,
            item_id: "fabricated-1-cent-item".into(),
            book_value: Amount::new(usd, 1),
            audited_value: Amount::new(usd, 1),
        }];
        let wrong_item_err = evaluate_sequential_sample(
            &pop,
            eff_seed,
            9_500,
            tolerable,
            1,
            &wrong_item_obs,
            Some(epoch),
            epoch,
        )
        .expect_err("substituted item_id must be refused");
        assert!(
            wrong_item_err.to_string().contains("seeded draw"),
            "{wrong_item_err}"
        );

        let wrong_bv_obs = vec![SequentialObservation::Audited {
            draw_number: 1,
            item_id: draws[0].item_id.clone(),
            book_value: Amount::new(usd, 1),
            audited_value: Amount::new(usd, 1),
        }];
        let wrong_bv_err = evaluate_sequential_sample(
            &pop,
            eff_seed,
            9_500,
            tolerable,
            1,
            &wrong_bv_obs,
            Some(epoch),
            epoch,
        )
        .expect_err("altered book_value must be refused");
        assert!(
            wrong_bv_err.to_string().contains("book_value"),
            "{wrong_bv_err}"
        );

        // 7. Planted negative (#55643 item 6): even if every population item is hit across draws,
        //    having ANY unauditable observation MUST keep `exact_misstatement_if_complete == None`!
        let many_draws = sample_sequential_draws(&pop, eff_seed, 40).unwrap();
        let all_with_one_unauditable: Vec<SequentialObservation> = many_draws
            .iter()
            .enumerate()
            .map(|(i, d)| {
                if i == 0 {
                    SequentialObservation::Unauditable {
                        draw_number: d.draw_number,
                        item_id: d.item_id.clone(),
                        book_value: d.book_value,
                        reason: "invoice destroyed".into(),
                    }
                } else {
                    SequentialObservation::Audited {
                        draw_number: d.draw_number,
                        item_id: d.item_id.clone(),
                        book_value: d.book_value,
                        audited_value: d.book_value,
                    }
                }
            })
            .collect();
        let eval_partial_unauditable = evaluate_sequential_sample(
            &pop,
            eff_seed,
            9_500,
            tolerable,
            1,
            &all_with_one_unauditable,
            Some(epoch),
            epoch,
        )
        .unwrap();
        assert!(eval_partial_unauditable.has_unauditable_items);
        assert!(!eval_partial_unauditable.all_population_audited);
        assert_eq!(
            eval_partial_unauditable.exact_misstatement_if_complete,
            None
        );
    }
}
