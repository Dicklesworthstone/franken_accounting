//! Source-bound finite straight-line depreciation and amortization.
//!
//! A schedule's acquisition reference identifies its original cost, and, for
//! an asset taken over from other books, the leg beside it that holds the
//! depreciation those books had recognized. Neither the schedule nor a charge
//! basis accepts a caller-supplied cost, cumulative amount or current carrying
//! balance. Native admission derives those terms from the immutable
//! acquisition, schedule and prior charge history.

use fa_money::wide::U256;
use fa_money::{Amount, RoundingLaw, UnitId};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::{DecodeError, EncodeError, EntryRef, Oid, PeriodRef, Reader, Writer};

pub const ASSET_SCHEDULE: u16 = 22;
pub const SCHEMA_CHANGE_ASSET_SCHEDULE: u16 = ASSET_SCHEDULE;
pub const ASSET_SCHEDULE_FORMAT: &[u8] = b"fa:asset-schedule:v1";
/// The version 1 terms followed by the ordinal of the leg that holds earlier
/// depreciation. A schedule without such a leg is always written as version 1,
/// so every set of terms has exactly one encoding.
pub const ASSET_SCHEDULE_TAKEN_OVER_FORMAT: &[u8] = b"fa:asset-schedule:v2";
pub const ASSET_CHARGE_FORMAT: &[u8] = b"fa:asset-charge:v1";
pub const ASSET_DISPOSAL_FORMAT: &[u8] = b"fa:asset-disposal:v1";
pub const ASSET_IMPAIRMENT_FORMAT: &[u8] = b"fa:asset-impairment:v1";
pub const MAX_ASSET_SCHEDULE_NAME: usize = 128;
pub const MAX_ASSET_LIFE_PERIODS: u32 = 1200;
pub const MAX_ASSET_SCHEDULE_BYTES: usize = 512;
pub const MAX_ASSET_CHARGE_BYTES: usize = 256;
pub const MAX_ASSET_DISPOSAL_BYTES: usize = 512;
pub const MAX_ASSET_IMPAIRMENT_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetCostKind {
    Depreciation,
    Amortization,
}

impl AssetCostKind {
    pub const ALL: [Self; 2] = [Self::Depreciation, Self::Amortization];

    pub const fn id(self) -> u8 {
        match self {
            Self::Depreciation => 1,
            Self::Amortization => 2,
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.id() == id)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Depreciation => "Depreciation",
            Self::Amortization => "Amortization",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.name().eq_ignore_ascii_case(name))
    }
}

/// An immutable registration, with one original acquisition debit as its
/// source. The kernel restricts schedules to complete normal fiscal periods, native
/// base-currency acquisitions and supported account/dimension shapes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetScheduleSpec {
    pub name: String,
    pub kind: AssetCostKind,
    pub acquisition: EntryRef,
    pub acquisition_ordinal: u16,
    /// The leg of the acquisition entry that credits `accumulated_account`
    /// with what other books had recognized before `first_period`.
    pub accumulated_ordinal: Option<u16>,
    pub first_period: PeriodRef,
    /// The periods from `first_period` on. For an asset taken over they are
    /// the life that is left.
    pub useful_life_periods: u32,
    pub salvage: Amount,
    pub expense_account: VId,
    pub accumulated_account: VId,
    pub rounding_law: RoundingLaw,
}

/// Selectors sufficient to reproduce one cumulative charge. The source
/// schedule, selected period, prior effects and exact posting legs are
/// checked again by native admission before the entry can publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetChargeBasis {
    pub schedule: EntryRef,
    pub through_period: PeriodRef,
    pub known_at: CommitSeq,
}

fn read_entry(r: &mut Reader<'_>) -> Result<EntryRef, DecodeError> {
    Ok(EntryRef {
        vid: VId(r.u128("asset.entry.vid")?),
        entry_digest: r.fixed("asset.entry.digest")?,
    })
}

fn valid_period(period: &PeriodRef) -> bool {
    !period.calendar.is_empty() && !period.code.is_empty() && period.within_bounds()
}

impl AssetScheduleSpec {
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.bytes(match self.accumulated_ordinal {
            None => ASSET_SCHEDULE_FORMAT,
            Some(_) => ASSET_SCHEDULE_TAKEN_OVER_FORMAT,
        })
        .str(&self.name)
        .u8(self.kind.id())
        .u128(self.acquisition.vid.0)
        .fixed(&self.acquisition.entry_digest)
        .u16(self.acquisition_ordinal);
        self.first_period.encode(&mut w);
        w.u32(self.useful_life_periods)
            .u32(self.salvage.unit.0)
            .i128(self.salvage.mantissa)
            .u128(self.expense_account.0)
            .u128(self.accumulated_account.0)
            .u16(self.rounding_law.id())
            .u16(1);
        if let Some(ordinal) = self.accumulated_ordinal {
            w.u16(ordinal);
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let format = r.bytes(64, "asset_schedule.format")?;
        let taken_over = format == ASSET_SCHEDULE_TAKEN_OVER_FORMAT;
        if bytes.len() > MAX_ASSET_SCHEDULE_BYTES
            || !(taken_over || format == ASSET_SCHEDULE_FORMAT)
        {
            return Err(r.invalid("asset_schedule.format"));
        }
        let name = r
            .str(MAX_ASSET_SCHEDULE_NAME, "asset_schedule.name")?
            .to_string();
        let kind = AssetCostKind::from_id(r.u8("asset_schedule.kind")?)
            .ok_or_else(|| r.invalid("asset_schedule.kind"))?;
        let acquisition = read_entry(&mut r)?;
        let acquisition_ordinal = r.u16("asset_schedule.acquisition_ordinal")?;
        let first_period = PeriodRef::decode(&mut r)?;
        let useful_life_periods = r.u32("asset_schedule.useful_life_periods")?;
        let salvage = Amount::new(
            UnitId(r.u32("asset_schedule.salvage.unit")?),
            r.i128("asset_schedule.salvage.mantissa")?,
        );
        let expense_account = VId(r.u128("asset_schedule.expense_account")?);
        let accumulated_account = VId(r.u128("asset_schedule.accumulated_account")?);
        let rounding_law = RoundingLaw::from_id(r.u16("asset_schedule.rounding_law")?)
            .ok_or_else(|| r.invalid("asset_schedule.rounding_law"))?;
        if r.u16("asset_schedule.rounding_version")? != 1 {
            return Err(r.invalid("asset_schedule.rounding_version"));
        }
        let accumulated_ordinal = if taken_over {
            Some(r.u16("asset_schedule.accumulated_ordinal")?)
        } else {
            None
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || usize::from(acquisition_ordinal) >= crate::limits::MAX_LEGS_PER_ENTRY
            || accumulated_ordinal.is_some_and(|ordinal| {
                usize::from(ordinal) >= crate::limits::MAX_LEGS_PER_ENTRY
                    || ordinal == acquisition_ordinal
            })
            || !valid_period(&first_period)
            || !(1..=MAX_ASSET_LIFE_PERIODS).contains(&useful_life_periods)
            || salvage.mantissa < 0
            || expense_account == accumulated_account
        {
            return Err(r.invalid("asset_schedule.inputs"));
        }
        r.finish()?;
        Ok(Self {
            name,
            kind,
            acquisition,
            acquisition_ordinal,
            accumulated_ordinal,
            first_period,
            useful_life_periods,
            salvage,
            expense_account,
            accumulated_account,
            rounding_law,
        })
    }
}

impl AssetChargeBasis {
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.bytes(ASSET_CHARGE_FORMAT)
            .u128(self.schedule.vid.0)
            .fixed(&self.schedule.entry_digest);
        self.through_period.encode(&mut w);
        w.u64(self.known_at.0);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if bytes.len() > MAX_ASSET_CHARGE_BYTES
            || r.bytes(64, "asset_charge.format")? != ASSET_CHARGE_FORMAT
        {
            return Err(r.invalid("asset_charge.format"));
        }
        let schedule = read_entry(&mut r)?;
        let through_period = PeriodRef::decode(&mut r)?;
        let known_at = CommitSeq(r.u64("asset_charge.known_at")?);
        if !valid_period(&through_period) || known_at.0 == 0 {
            return Err(r.invalid("asset_charge.coordinate"));
        }
        r.finish()?;
        Ok(Self {
            schedule,
            through_period,
            known_at,
        })
    }
}

/// Required convention for depreciation in the disposal period (bead `fa-r8zg.40`).
///
/// Straight-line schedules count whole fiscal periods only, so a disposal must
/// declare explicitly how much of the disposal period's charge applies. There
/// is intentionally no `Default` implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalPeriodConvention {
    /// Post no depreciation for the disposal period.
    None,
    /// Post half of the disposal period's depreciation under the schedule's rounding law.
    Half,
    /// Post the full disposal period's depreciation.
    Full,
}

impl FinalPeriodConvention {
    pub const ALL: [Self; 3] = [Self::None, Self::Half, Self::Full];

    pub const fn id(self) -> u8 {
        match self {
            Self::None => 1,
            Self::Half => 2,
            Self::Full => 3,
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.id() == id)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Half => "half",
            Self::Full => "full",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|v| v.name().eq_ignore_ascii_case(name))
    }
}

/// Reporting framework governing asset impairment reversals (bead `fa-r8zg.40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportingFramework {
    /// ASC 360: impairment losses are permanent and cannot be reversed.
    UsGaap,
    /// IAS 36: impairment losses may be reversed up to the carrying amount that
    /// would have existed, net of depreciation, had no impairment been recognized.
    Ifrs,
}

impl ReportingFramework {
    pub const ALL: [Self; 2] = [Self::UsGaap, Self::Ifrs];

    pub const fn id(self) -> u8 {
        match self {
            Self::UsGaap => 1,
            Self::Ifrs => 2,
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.id() == id)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::UsGaap => "us-gaap",
            Self::Ifrs => "ifrs",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|v| v.name().eq_ignore_ascii_case(name))
    }

    pub const fn allows_impairment_reversal(self) -> bool {
        matches!(self, Self::Ifrs)
    }
}

/// Disposition kind for a scheduled fixed asset (bead `fa-r8zg.40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetDisposalKind {
    /// Sale for proceeds (or zero proceeds if sold for nothing).
    Sale,
    /// Abandonment / scrap: proceeds must be zero.
    Scrap,
    /// Exchange / trade-in naming the replacement asset account.
    TradeIn,
}

impl AssetDisposalKind {
    pub const ALL: [Self; 3] = [Self::Sale, Self::Scrap, Self::TradeIn];

    pub const fn id(self) -> u8 {
        match self {
            Self::Sale => 1,
            Self::Scrap => 2,
            Self::TradeIn => 3,
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.id() == id)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Sale => "sale",
            Self::Scrap => "scrap",
            Self::TradeIn => "trade-in",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|v| v.name().eq_ignore_ascii_case(name))
    }
}

/// Exact positive fraction `numerator / denominator` in `(0, 1]` representing
/// the retired share of a fixed asset (bead `fa-r8zg.40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetFraction {
    pub numerator: u64,
    pub denominator: u64,
}

impl AssetFraction {
    pub const FULL: Self = Self {
        numerator: 1,
        denominator: 1,
    };

    pub const fn new(numerator: u64, denominator: u64) -> Option<Self> {
        if numerator == 0 || denominator == 0 || numerator > denominator {
            return None;
        }
        Some(Self {
            numerator,
            denominator,
        })
    }

    pub const fn is_valid(self) -> bool {
        self.numerator > 0 && self.denominator > 0 && self.numerator <= self.denominator
    }

    pub const fn is_full(self) -> bool {
        self.is_valid() && self.numerator == self.denominator
    }

    /// Parse exact `"n/d"` (positive `u64`, `0 < n <= d`). Rejects whitespace,
    /// leading signs, decimal strings, and out-of-range ratios.
    pub fn parse(raw: &str) -> Option<Self> {
        let (num_str, den_str) = raw.split_once('/')?;
        if num_str.is_empty()
            || den_str.is_empty()
            || !num_str.bytes().all(|b| b.is_ascii_digit())
            || !den_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let numerator: u64 = num_str.parse().ok()?;
        let denominator: u64 = den_str.parse().ok()?;
        Self::new(numerator, denominator)
    }

    /// Return the equivalent fraction reduced by `gcd(numerator, denominator)`.
    pub fn reduced(self) -> Option<Self> {
        if !self.is_valid() {
            return None;
        }
        let g = gcd_u64(self.numerator, self.denominator);
        Some(Self {
            numerator: self.numerator / g,
            denominator: self.denominator / g,
        })
    }

    /// Complement `(denominator - numerator) / denominator`, or `None` when full.
    pub const fn remaining(self) -> Option<Self> {
        if !self.is_valid() || self.numerator == self.denominator {
            return None;
        }
        Some(Self {
            numerator: self.denominator - self.numerator,
            denominator: self.denominator,
        })
    }
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Exact split of one nonnegative monetary amount into disposed and remaining
/// shares such that `disposed + remaining == original`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetAmountSplit {
    pub disposed: Amount,
    pub remaining: Amount,
    /// Exact integer remainder of `original * numerator / denominator` before rounding.
    pub exact_remainder: u128,
    /// Denominator against which `exact_remainder` is measured.
    pub denominator: u128,
}

/// Split a nonnegative `total` by `fraction` under `rounding_law` using exact
/// `U256` intermediates. Conservation (`disposed + remaining == total`) holds
/// unconditionally for every valid fraction and rounding law.
pub fn split_nonnegative_amount(
    total: Amount,
    fraction: AssetFraction,
    rounding_law: RoundingLaw,
) -> Option<AssetAmountSplit> {
    if !fraction.is_valid() || total.mantissa < 0 {
        return None;
    }
    let total_mag = u128::try_from(total.mantissa).ok()?;
    let reduced = fraction.reduced()?;
    let denom = u128::from(reduced.denominator);
    if reduced.is_full() {
        return Some(AssetAmountSplit {
            disposed: total,
            remaining: Amount::new(total.unit, 0),
            exact_remainder: 0,
            denominator: 1,
        });
    }
    let product = U256::from_product(total_mag, u128::from(reduced.numerator));
    let (quotient, remainder) = product.checked_div_rem(U256::from_u128(denom))?;
    if quotient.hi != 0 || remainder.hi != 0 {
        return None;
    }
    let disposed_mag = rounding_law.apply_magnitude(quotient.lo, remainder.lo, denom, false)?;
    if disposed_mag > total_mag {
        return None;
    }
    let remaining_mag = total_mag.checked_sub(disposed_mag)?;
    let disposed = Amount::new(total.unit, i128::try_from(disposed_mag).ok()?);
    let remaining = Amount::new(total.unit, i128::try_from(remaining_mag).ok()?);
    Some(AssetAmountSplit {
        disposed,
        remaining,
        exact_remainder: remainder.lo,
        denominator: denom,
    })
}

/// Exact partial-retirement split of a fixed asset's cost, accumulated
/// depreciation, and salvage value under one registered rounding law.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetBalanceSplit {
    pub cost: AssetAmountSplit,
    pub accumulated: AssetAmountSplit,
    pub salvage: AssetAmountSplit,
}

/// Split `(cost, accumulated, salvage)` by `fraction` under `rounding_law`.
/// Requires a single unit and `0 <= accumulated <= cost`, `0 <= salvage <= cost`.
/// Monotonicity of every registered rounding law ensures both the disposed and
/// remaining halves preserve `accumulated <= cost` and `salvage <= cost`.
pub fn split_asset_balances(
    cost: Amount,
    accumulated: Amount,
    salvage: Amount,
    fraction: AssetFraction,
    rounding_law: RoundingLaw,
) -> Option<AssetBalanceSplit> {
    if cost.unit != accumulated.unit || cost.unit != salvage.unit {
        return None;
    }
    if cost.mantissa < 0
        || accumulated.mantissa < 0
        || salvage.mantissa < 0
        || accumulated.mantissa > cost.mantissa
        || salvage.mantissa > cost.mantissa
    {
        return None;
    }
    let cost_split = split_nonnegative_amount(cost, fraction, rounding_law)?;
    let accumulated_split = split_nonnegative_amount(accumulated, fraction, rounding_law)?;
    let salvage_split = split_nonnegative_amount(salvage, fraction, rounding_law)?;
    if accumulated_split.disposed.mantissa > cost_split.disposed.mantissa
        || accumulated_split.remaining.mantissa > cost_split.remaining.mantissa
        || salvage_split.disposed.mantissa > cost_split.disposed.mantissa
        || salvage_split.remaining.mantissa > cost_split.remaining.mantissa
    {
        return None;
    }
    Some(AssetBalanceSplit {
        cost: cost_split,
        accumulated: accumulated_split,
        salvage: salvage_split,
    })
}

/// Exact disposal-period depreciation charge under the declared convention.
pub fn final_period_charge(
    full_period_charge: Amount,
    convention: FinalPeriodConvention,
    rounding_law: RoundingLaw,
) -> Option<Amount> {
    if full_period_charge.mantissa < 0 {
        return None;
    }
    match convention {
        FinalPeriodConvention::None => Some(Amount::new(full_period_charge.unit, 0)),
        FinalPeriodConvention::Full => Some(full_period_charge),
        FinalPeriodConvention::Half => Some(
            split_nonnegative_amount(
                full_period_charge,
                AssetFraction {
                    numerator: 1,
                    denominator: 2,
                },
                rounding_law,
            )?
            .disposed,
        ),
    }
}

/// Derived exact amounts for a fixed-asset disposal posting.
///
/// Double-entry identity (in the asset's unit):
/// `disposed_accumulated (Dr) + proceeds (Dr) + loss (Dr) == disposed_cost (Cr) + gain (Cr)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetDisposalAmounts {
    pub disposed_cost: Amount,
    pub disposed_accumulated: Amount,
    pub carrying_amount: Amount,
    pub proceeds: Amount,
    /// `proceeds - carrying_amount`: positive = gain (Credit), negative = loss (Debit), zero = breakeven.
    pub gain_or_loss: Amount,
}

impl AssetDisposalAmounts {
    /// Positive gain (Credit on gain/loss account), or zero when loss/breakeven.
    pub const fn gain_credit(self) -> Amount {
        let m = if self.gain_or_loss.mantissa > 0 {
            self.gain_or_loss.mantissa
        } else {
            0
        };
        Amount::new(self.gain_or_loss.unit, m)
    }

    /// Positive loss (Debit on gain/loss account), or zero when gain/breakeven.
    pub const fn loss_debit(self) -> Amount {
        let m = if self.gain_or_loss.mantissa < 0 {
            self.gain_or_loss.mantissa.wrapping_neg()
        } else {
            0
        };
        Amount::new(self.gain_or_loss.unit, m)
    }

    /// Exact balanced-entry check:
    /// `Dr(accum) + Dr(proceeds) + Dr(loss) == Cr(cost) + Cr(gain)`.
    pub fn balances_exactly(self) -> bool {
        let Some(dr) = self
            .disposed_accumulated
            .mantissa
            .checked_add(self.proceeds.mantissa)
            .and_then(|v| v.checked_add(self.loss_debit().mantissa))
        else {
            return false;
        };
        let Some(cr) = self
            .disposed_cost
            .mantissa
            .checked_add(self.gain_credit().mantissa)
        else {
            return false;
        };
        dr == cr
    }
}

/// Derive carrying amount and exact gain or loss for a disposal.
pub fn compute_disposal_amounts(
    disposed_cost: Amount,
    disposed_accumulated: Amount,
    proceeds: Amount,
) -> Option<AssetDisposalAmounts> {
    if disposed_cost.unit != disposed_accumulated.unit || disposed_cost.unit != proceeds.unit {
        return None;
    }
    if disposed_cost.mantissa <= 0
        || disposed_accumulated.mantissa < 0
        || disposed_accumulated.mantissa > disposed_cost.mantissa
        || proceeds.mantissa < 0
    {
        return None;
    }
    let carrying_mantissa = disposed_cost
        .mantissa
        .checked_sub(disposed_accumulated.mantissa)?;
    let gain_or_loss_mantissa = proceeds.mantissa.checked_sub(carrying_mantissa)?;
    let result = AssetDisposalAmounts {
        disposed_cost,
        disposed_accumulated,
        carrying_amount: Amount::new(disposed_cost.unit, carrying_mantissa),
        proceeds,
        gain_or_loss: Amount::new(disposed_cost.unit, gain_or_loss_mantissa),
    };
    if !result.balances_exactly() {
        return None;
    }
    Some(result)
}

/// Derive an impairment write-down: `max(0, carrying_amount - recoverable_amount)`.
pub fn compute_impairment_loss(
    carrying_amount: Amount,
    recoverable_amount: Amount,
) -> Option<Amount> {
    if carrying_amount.unit != recoverable_amount.unit
        || carrying_amount.mantissa < 0
        || recoverable_amount.mantissa < 0
    {
        return None;
    }
    let loss = carrying_amount
        .mantissa
        .checked_sub(recoverable_amount.mantissa)?
        .max(0);
    Some(Amount::new(carrying_amount.unit, loss))
}

/// Derive an impairment reversal under `framework`.
///
/// Under US GAAP (`ReportingFramework::UsGaap`), impairment reversals are
/// always refused. Under IFRS (`ReportingFramework::Ifrs`), the restored
/// carrying amount is capped at `min(recoverable_amount, unimpaired_carrying_cap)`
/// (IAS 36.117).
pub fn compute_impairment_reversal(
    framework: ReportingFramework,
    current_carrying: Amount,
    unimpaired_carrying_cap: Amount,
    recoverable_amount: Amount,
) -> Result<Amount, &'static str> {
    if !framework.allows_impairment_reversal() {
        return Err("impairment reversals are prohibited under US GAAP");
    }
    if current_carrying.unit != unimpaired_carrying_cap.unit
        || current_carrying.unit != recoverable_amount.unit
    {
        return Err("impairment reversal amounts must share one unit");
    }
    if current_carrying.mantissa < 0
        || unimpaired_carrying_cap.mantissa < 0
        || recoverable_amount.mantissa < 0
    {
        return Err("impairment reversal amounts must be nonnegative");
    }
    let ceiling = recoverable_amount
        .mantissa
        .min(unimpaired_carrying_cap.mantissa);
    let reversal = ceiling
        .checked_sub(current_carrying.mantissa)
        .ok_or("impairment reversal arithmetic overflow")?
        .max(0);
    Ok(Amount::new(current_carrying.unit, reversal))
}

/// Immutable specification stored on a fixed-asset disposal entry (bead `fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetDisposalSpec {
    pub schedule: EntryRef,
    pub kind: AssetDisposalKind,
    pub disposal_date: DateDay,
    pub final_period: FinalPeriodConvention,
    pub fraction: AssetFraction,
    pub proceeds: Amount,
    pub proceeds_account: Option<VId>,
    pub gain_loss_account: VId,
    pub rounding_law: RoundingLaw,
    pub replacement_asset_account: Option<VId>,
    pub known_at: CommitSeq,
}

impl AssetDisposalSpec {
    fn validate(&self) -> bool {
        if !self.fraction.is_valid() || self.proceeds.mantissa < 0 || self.known_at.0 == 0 {
            return false;
        }
        match self.kind {
            AssetDisposalKind::Scrap => {
                if self.proceeds.mantissa != 0
                    || self.proceeds_account.is_some()
                    || self.replacement_asset_account.is_some()
                {
                    return false;
                }
            }
            AssetDisposalKind::Sale => {
                if self.replacement_asset_account.is_some() {
                    return false;
                }
                if self.proceeds.mantissa > 0 && self.proceeds_account.is_none() {
                    return false;
                }
            }
            AssetDisposalKind::TradeIn => {
                if self.replacement_asset_account.is_none() {
                    return false;
                }
                if self.proceeds.mantissa > 0 && self.proceeds_account.is_none() {
                    return false;
                }
            }
        }
        if self.proceeds_account == Some(self.gain_loss_account) {
            return false;
        }
        if self.replacement_asset_account == Some(self.gain_loss_account) {
            return false;
        }
        true
    }

    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.bytes(ASSET_DISPOSAL_FORMAT)
            .u128(self.schedule.vid.0)
            .fixed(&self.schedule.entry_digest)
            .u8(self.kind.id())
            .i32(self.disposal_date.0)
            .u8(self.final_period.id())
            .u64(self.fraction.numerator)
            .u64(self.fraction.denominator)
            .u32(self.proceeds.unit.0)
            .i128(self.proceeds.mantissa)
            .opt(self.proceeds_account.as_ref(), |w, acc| {
                w.u128(acc.0);
            })
            .u128(self.gain_loss_account.0)
            .u16(self.rounding_law.id())
            .u16(1)
            .opt(self.replacement_asset_account.as_ref(), |w, acc| {
                w.u128(acc.0);
            })
            .u64(self.known_at.0);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if bytes.len() > MAX_ASSET_DISPOSAL_BYTES
            || r.bytes(64, "asset_disposal.format")? != ASSET_DISPOSAL_FORMAT
        {
            return Err(r.invalid("asset_disposal.format"));
        }
        let schedule = read_entry(&mut r)?;
        let kind = AssetDisposalKind::from_id(r.u8("asset_disposal.kind")?)
            .ok_or_else(|| r.invalid("asset_disposal.kind"))?;
        let disposal_date = DateDay(r.i32("asset_disposal.date")?);
        let final_period = FinalPeriodConvention::from_id(r.u8("asset_disposal.final_period")?)
            .ok_or_else(|| r.invalid("asset_disposal.final_period"))?;
        let numerator = r.u64("asset_disposal.fraction.numerator")?;
        let denominator = r.u64("asset_disposal.fraction.denominator")?;
        let fraction = AssetFraction::new(numerator, denominator)
            .ok_or_else(|| r.invalid("asset_disposal.fraction"))?;
        let proceeds = Amount::new(
            UnitId(r.u32("asset_disposal.proceeds.unit")?),
            r.i128("asset_disposal.proceeds.mantissa")?,
        );
        let proceeds_account = r.opt("asset_disposal.proceeds_account", |r| {
            Ok(VId(r.u128("asset_disposal.proceeds_account.vid")?))
        })?;
        let gain_loss_account = VId(r.u128("asset_disposal.gain_loss_account")?);
        let rounding_law = RoundingLaw::from_id(r.u16("asset_disposal.rounding_law")?)
            .ok_or_else(|| r.invalid("asset_disposal.rounding_law"))?;
        if r.u16("asset_disposal.rounding_version")? != 1 {
            return Err(r.invalid("asset_disposal.rounding_version"));
        }
        let replacement_asset_account = r.opt("asset_disposal.replacement_asset_account", |r| {
            Ok(VId(r.u128("asset_disposal.replacement_asset_account.vid")?))
        })?;
        let known_at = CommitSeq(r.u64("asset_disposal.known_at")?);
        let spec = Self {
            schedule,
            kind,
            disposal_date,
            final_period,
            fraction,
            proceeds,
            proceeds_account,
            gain_loss_account,
            rounding_law,
            replacement_asset_account,
            known_at,
        };
        if !spec.validate() {
            return Err(r.invalid("asset_disposal.inputs"));
        }
        r.finish()?;
        Ok(spec)
    }
}

/// Immutable specification stored on a fixed-asset impairment or IFRS
/// impairment-reversal entry (bead `fa-r8zg.40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetImpairmentSpec {
    pub schedule: EntryRef,
    pub impairment_date: DateDay,
    pub framework: ReportingFramework,
    pub recoverable_amount: Amount,
    pub impairment_loss_account: VId,
    pub is_reversal: bool,
    pub memo_document: Oid,
    pub known_at: CommitSeq,
}

impl AssetImpairmentSpec {
    fn validate(&self) -> bool {
        if self.recoverable_amount.mantissa < 0 || self.known_at.0 == 0 {
            return false;
        }
        if self.is_reversal && !self.framework.allows_impairment_reversal() {
            return false;
        }
        true
    }

    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.bytes(ASSET_IMPAIRMENT_FORMAT)
            .u128(self.schedule.vid.0)
            .fixed(&self.schedule.entry_digest)
            .i32(self.impairment_date.0)
            .u8(self.framework.id())
            .u32(self.recoverable_amount.unit.0)
            .i128(self.recoverable_amount.mantissa)
            .u128(self.impairment_loss_account.0)
            .bool(self.is_reversal)
            .fixed(&self.memo_document.0)
            .u64(self.known_at.0);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if bytes.len() > MAX_ASSET_IMPAIRMENT_BYTES
            || r.bytes(64, "asset_impairment.format")? != ASSET_IMPAIRMENT_FORMAT
        {
            return Err(r.invalid("asset_impairment.format"));
        }
        let schedule = read_entry(&mut r)?;
        let impairment_date = DateDay(r.i32("asset_impairment.date")?);
        let framework = ReportingFramework::from_id(r.u8("asset_impairment.framework")?)
            .ok_or_else(|| r.invalid("asset_impairment.framework"))?;
        let recoverable_amount = Amount::new(
            UnitId(r.u32("asset_impairment.recoverable.unit")?),
            r.i128("asset_impairment.recoverable.mantissa")?,
        );
        let impairment_loss_account = VId(r.u128("asset_impairment.loss_account")?);
        let is_reversal = r.bool("asset_impairment.is_reversal")?;
        let memo_document = Oid(r.fixed("asset_impairment.memo_document")?);
        let known_at = CommitSeq(r.u64("asset_impairment.known_at")?);
        let spec = Self {
            schedule,
            impairment_date,
            framework,
            recoverable_amount,
            impairment_loss_account,
            is_reversal,
            memo_document,
            known_at,
        };
        if !spec.validate() {
            return Err(r.invalid("asset_impairment.inputs"));
        }
        r.finish()?;
        Ok(spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule() -> AssetScheduleSpec {
        AssetScheduleSpec {
            name: "machine-2026.1".into(),
            kind: AssetCostKind::Depreciation,
            acquisition: EntryRef {
                vid: VId(17),
                entry_digest: [7; 32],
            },
            acquisition_ordinal: 0,
            accumulated_ordinal: None,
            first_period: PeriodRef {
                calendar: "monthly".into(),
                code: "FY2026-P01".into(),
            },
            useful_life_periods: 36,
            salvage: Amount::new(UnitId(1), 500),
            expense_account: VId(18),
            accumulated_account: VId(19),
            rounding_law: RoundingLaw::HalfEven,
        }
    }

    fn basis() -> AssetChargeBasis {
        AssetChargeBasis {
            schedule: EntryRef {
                vid: VId(21),
                entry_digest: [8; 32],
            },
            through_period: PeriodRef {
                calendar: "monthly".into(),
                code: "FY2026-P03".into(),
            },
            known_at: CommitSeq(29),
        }
    }

    #[test]
    fn schedules_round_trip_every_kind_and_rounding_law() {
        for kind in AssetCostKind::ALL {
            assert_eq!(AssetCostKind::from_name(kind.name()), Some(kind));
            assert_eq!(
                AssetCostKind::from_name(&kind.name().to_ascii_lowercase()),
                Some(kind)
            );
            for rounding_law in RoundingLaw::ALL {
                let value = AssetScheduleSpec {
                    kind,
                    rounding_law,
                    ..schedule()
                };
                assert_eq!(
                    AssetScheduleSpec::decode(&value.encode().unwrap()).unwrap(),
                    value
                );
            }
        }
        assert_eq!(AssetCostKind::from_name("Impairment"), None);
        assert_eq!(AssetCostKind::from_id(0), None);
        assert_eq!(AssetCostKind::from_id(3), None);
    }

    #[test]
    fn schedule_and_charge_reject_truncation_trailing_bytes_and_unknown_versions() {
        let schedule_bytes = schedule().encode().unwrap();
        let charge_bytes = basis().encode().unwrap();
        assert_eq!(AssetChargeBasis::decode(&charge_bytes).unwrap(), basis());
        for end in 0..schedule_bytes.len() {
            assert!(AssetScheduleSpec::decode(&schedule_bytes[..end]).is_err());
        }
        for end in 0..charge_bytes.len() {
            assert!(AssetChargeBasis::decode(&charge_bytes[..end]).is_err());
        }
        let mut trailing = schedule_bytes.clone();
        trailing.push(0);
        assert!(AssetScheduleSpec::decode(&trailing).is_err());
        trailing = charge_bytes.clone();
        trailing.push(0);
        assert!(AssetChargeBasis::decode(&trailing).is_err());
        let mut future = schedule_bytes;
        future[4 + ASSET_SCHEDULE_FORMAT.len() - 1] = b'3';
        assert!(AssetScheduleSpec::decode(&future).is_err());
        future = charge_bytes;
        future[4 + ASSET_CHARGE_FORMAT.len() - 1] = b'2';
        assert!(AssetChargeBasis::decode(&future).is_err());
        future = schedule().encode().unwrap();
        *future.last_mut().unwrap() = 1;
        assert!(AssetScheduleSpec::decode(&future).is_err());
    }

    #[test]
    fn a_schedule_with_earlier_depreciation_has_its_own_format() {
        // Without such a leg nothing changes: version 1, byte for byte.
        let plain = schedule().encode().unwrap();
        assert_eq!(&plain[4..24], ASSET_SCHEDULE_FORMAT);
        let taken_over = AssetScheduleSpec {
            accumulated_ordinal: Some(1),
            ..schedule()
        };
        let bytes = taken_over.encode().unwrap();
        assert_eq!(AssetScheduleSpec::decode(&bytes).unwrap(), taken_over);
        // Version 2 is version 1 with another name and the ordinal behind it.
        assert_eq!(&bytes[4..24], ASSET_SCHEDULE_TAKEN_OVER_FORMAT);
        assert_eq!(bytes[24..bytes.len() - 2], plain[24..]);
        assert_eq!(bytes[bytes.len() - 2..], [1, 0]);
        for end in 0..bytes.len() {
            assert!(AssetScheduleSpec::decode(&bytes[..end]).is_err());
        }
        let mut other = bytes.clone();
        other.push(0);
        assert!(AssetScheduleSpec::decode(&other).is_err());
        // Neither version can be read as the other.
        other = bytes.clone();
        other[23] = b'1';
        assert!(AssetScheduleSpec::decode(&other).is_err());
        other = plain;
        other[23] = b'2';
        assert!(AssetScheduleSpec::decode(&other).is_err());
        // The cost cannot be its own depreciation, and an entry has its limit.
        for ordinal in [0, u16::MAX] {
            let value = AssetScheduleSpec {
                accumulated_ordinal: Some(ordinal),
                ..schedule()
            };
            assert!(AssetScheduleSpec::decode(&value.encode().unwrap()).is_err());
        }
    }

    #[test]
    fn schedule_refuses_invalid_source_coordinates_life_names_and_routes() {
        for name in [
            "".into(),
            "has space".into(),
            "has\nnewline".into(),
            "x".repeat(129),
        ] {
            let value = AssetScheduleSpec { name, ..schedule() };
            assert!(AssetScheduleSpec::decode(&value.encode().unwrap()).is_err());
        }
        for useful_life_periods in [0, MAX_ASSET_LIFE_PERIODS + 1, u32::MAX] {
            let value = AssetScheduleSpec {
                useful_life_periods,
                ..schedule()
            };
            assert!(AssetScheduleSpec::decode(&value.encode().unwrap()).is_err());
        }
        let mut value = schedule();
        value.salvage.mantissa = -1;
        assert!(AssetScheduleSpec::decode(&value.encode().unwrap()).is_err());
        value = schedule();
        value.acquisition_ordinal = u16::MAX;
        assert!(AssetScheduleSpec::decode(&value.encode().unwrap()).is_err());
        value = schedule();
        value.accumulated_account = value.expense_account;
        assert!(AssetScheduleSpec::decode(&value.encode().unwrap()).is_err());
        value = schedule();
        value.first_period.calendar.clear();
        assert!(AssetScheduleSpec::decode(&value.encode().unwrap()).is_err());
        value = schedule();
        value.first_period.code = "x".repeat(crate::limits::MAX_PERIOD_REF_BYTES + 1);
        assert!(AssetScheduleSpec::decode(&value.encode().unwrap()).is_err());
    }

    #[test]
    fn charge_binds_both_identities_and_the_historical_coordinate() {
        let original = basis();
        let bytes = original.encode().unwrap();
        let mut variants = vec![original.clone(); 5];
        variants[0].schedule.vid = VId(22);
        variants[1].schedule.entry_digest[0] = 9;
        variants[2].through_period.calendar = "another".into();
        variants[3].through_period.code = "FY2026-P04".into();
        variants[4].known_at = CommitSeq(30);
        for value in variants {
            assert_ne!(value.encode().unwrap(), bytes);
            assert_eq!(
                AssetChargeBasis::decode(&value.encode().unwrap()).unwrap(),
                value
            );
        }
        let mut bad = original;
        bad.known_at = CommitSeq(0);
        assert!(AssetChargeBasis::decode(&bad.encode().unwrap()).is_err());
        bad = basis();
        bad.through_period.code.clear();
        assert!(AssetChargeBasis::decode(&bad.encode().unwrap()).is_err());
    }

    fn usd(cents: i128) -> Amount {
        Amount::new(UnitId(1), cents)
    }

    fn disposal_spec() -> AssetDisposalSpec {
        AssetDisposalSpec {
            schedule: EntryRef {
                vid: VId(21),
                entry_digest: [8; 32],
            },
            kind: AssetDisposalKind::Sale,
            disposal_date: DateDay::from_ymd(2026, 9, 15).unwrap(),
            final_period: FinalPeriodConvention::Half,
            fraction: AssetFraction::FULL,
            proceeds: usd(150_000),
            proceeds_account: Some(VId(10)),
            gain_loss_account: VId(99),
            rounding_law: RoundingLaw::HalfEven,
            replacement_asset_account: None,
            known_at: CommitSeq(40),
        }
    }

    fn impairment_spec() -> AssetImpairmentSpec {
        AssetImpairmentSpec {
            schedule: EntryRef {
                vid: VId(21),
                entry_digest: [8; 32],
            },
            impairment_date: DateDay::from_ymd(2026, 10, 31).unwrap(),
            framework: ReportingFramework::UsGaap,
            recoverable_amount: usd(80_000),
            impairment_loss_account: VId(88),
            is_reversal: false,
            memo_document: Oid([0x5a; 32]),
            known_at: CommitSeq(45),
        }
    }

    #[test]
    fn fraction_parse_reduction_and_bounds() {
        assert_eq!(AssetFraction::parse("1/3"), AssetFraction::new(1, 3));
        assert_eq!(AssetFraction::parse("3/3"), AssetFraction::new(3, 3));
        assert!(AssetFraction::parse("3/3").unwrap().is_full());
        assert_eq!(
            AssetFraction::new(6, 9).unwrap().reduced(),
            AssetFraction::new(2, 3)
        );
        assert_eq!(
            AssetFraction::new(2, 5).unwrap().remaining(),
            AssetFraction::new(3, 5)
        );
        assert_eq!(AssetFraction::FULL.remaining(), None);
        for bad in [
            "", "0/3", "4/3", "1/0", "0.5", "-1/2", "1 / 2", "1/2/3", "1",
        ] {
            assert_eq!(AssetFraction::parse(bad), None, "bad={bad}");
        }
    }

    #[test]
    fn final_period_conventions_are_exact_under_every_rounding_law() {
        for law in RoundingLaw::ALL {
            assert_eq!(
                final_period_charge(usd(101), FinalPeriodConvention::None, law),
                Some(usd(0))
            );
            assert_eq!(
                final_period_charge(usd(101), FinalPeriodConvention::Full, law),
                Some(usd(101))
            );
        }
        assert_eq!(
            final_period_charge(usd(101), FinalPeriodConvention::Half, RoundingLaw::HalfEven),
            Some(usd(50))
        );
        assert_eq!(
            final_period_charge(usd(103), FinalPeriodConvention::Half, RoundingLaw::HalfEven),
            Some(usd(52))
        );
        assert_eq!(
            final_period_charge(usd(101), FinalPeriodConvention::Half, RoundingLaw::HalfUp),
            Some(usd(51))
        );
        assert_eq!(
            final_period_charge(usd(101), FinalPeriodConvention::Half, RoundingLaw::Floor),
            Some(usd(50))
        );
        assert_eq!(
            final_period_charge(usd(101), FinalPeriodConvention::Half, RoundingLaw::Ceiling),
            Some(usd(51))
        );
        assert_eq!(
            final_period_charge(usd(-1), FinalPeriodConvention::Half, RoundingLaw::HalfEven),
            None
        );
    }

    #[test]
    fn partial_asset_splits_conserve_every_balance_and_preserve_order_across_all_laws() {
        for law in RoundingLaw::ALL {
            for denom in 1u64..=7 {
                for num in 1u64..=denom {
                    let frac = AssetFraction::new(num, denom).unwrap();
                    for cost in [0i128, 1, 2, 3, 10, 100, 10_001] {
                        for accum in [0i128, cost / 3, cost / 2, cost] {
                            for salvage in [0i128, cost / 4, cost] {
                                let split = split_asset_balances(
                                    usd(cost),
                                    usd(accum),
                                    usd(salvage),
                                    frac,
                                    law,
                                )
                                .expect("valid split");
                                assert_eq!(
                                    split.cost.disposed.mantissa + split.cost.remaining.mantissa,
                                    cost
                                );
                                assert_eq!(
                                    split.accumulated.disposed.mantissa
                                        + split.accumulated.remaining.mantissa,
                                    accum
                                );
                                assert_eq!(
                                    split.salvage.disposed.mantissa
                                        + split.salvage.remaining.mantissa,
                                    salvage
                                );
                                assert!(
                                    split.accumulated.disposed.mantissa
                                        <= split.cost.disposed.mantissa
                                );
                                assert!(
                                    split.accumulated.remaining.mantissa
                                        <= split.cost.remaining.mantissa
                                );
                                assert!(
                                    split.salvage.disposed.mantissa <= split.cost.disposed.mantissa
                                );
                                assert!(
                                    split.salvage.remaining.mantissa
                                        <= split.cost.remaining.mantissa
                                );
                            }
                        }
                    }
                }
            }
        }
        // Full-width i128::MAX splits cleanly with U256 intermediates.
        let wide = split_nonnegative_amount(
            usd(i128::MAX),
            AssetFraction::new(2, 7).unwrap(),
            RoundingLaw::HalfEven,
        )
        .unwrap();
        assert_eq!(wide.disposed.mantissa + wide.remaining.mantissa, i128::MAX);
        assert_eq!(wide.denominator, 7);
    }

    #[test]
    fn disposal_gain_loss_balances_exactly_for_sale_scrap_and_fully_depreciated_assets() {
        // Gain: cost 1000, accum 700 -> carrying 300; proceeds 450 -> gain +150.
        let gain = compute_disposal_amounts(usd(1_000), usd(700), usd(450)).unwrap();
        assert_eq!(gain.carrying_amount, usd(300));
        assert_eq!(gain.gain_or_loss, usd(150));
        assert_eq!(gain.gain_credit(), usd(150));
        assert_eq!(gain.loss_debit(), usd(0));
        assert!(gain.balances_exactly());

        // Loss / scrap (zero proceeds): cost 1000, accum 700 -> carrying 300; proceeds 0 -> loss -300.
        let scrap = compute_disposal_amounts(usd(1_000), usd(700), usd(0)).unwrap();
        assert_eq!(scrap.carrying_amount, usd(300));
        assert_eq!(scrap.gain_or_loss, usd(-300));
        assert_eq!(scrap.gain_credit(), usd(0));
        assert_eq!(scrap.loss_debit(), usd(300));
        assert!(scrap.balances_exactly());

        // Fully depreciated asset scrapped: cost 1000, accum 1000 -> carrying 0; proceeds 0 -> 0.
        let full_dep = compute_disposal_amounts(usd(1_000), usd(1_000), usd(0)).unwrap();
        assert_eq!(full_dep.carrying_amount, usd(0));
        assert_eq!(full_dep.gain_or_loss, usd(0));
        assert!(full_dep.balances_exactly());

        // Grid property check: Dr(accum) + Dr(proceeds) + Dr(loss) == Cr(cost) + Cr(gain).
        for cost in [1i128, 17, 1_000, 999_999] {
            for accum in [0, 1.min(cost), cost / 2, cost] {
                for proceeds in [0, cost / 4, cost - accum, cost, cost * 2] {
                    let d = compute_disposal_amounts(usd(cost), usd(accum), usd(proceeds)).unwrap();
                    assert!(d.balances_exactly());
                    assert_eq!(d.carrying_amount.mantissa, cost - accum);
                    assert_eq!(d.gain_or_loss.mantissa, proceeds - (cost - accum));
                }
            }
        }
        assert!(compute_disposal_amounts(usd(0), usd(0), usd(0)).is_none());
        assert!(compute_disposal_amounts(usd(100), usd(101), usd(0)).is_none());
        assert!(compute_disposal_amounts(usd(100), usd(50), usd(-1)).is_none());
    }

    #[test]
    fn impairment_write_down_and_ifrs_only_reversal_cap() {
        assert_eq!(
            compute_impairment_loss(usd(1_000), usd(650)),
            Some(usd(350))
        );
        assert_eq!(
            compute_impairment_loss(usd(1_000), usd(1_200)),
            Some(usd(0))
        );

        // US GAAP refuses impairment reversals unconditionally.
        assert!(
            compute_impairment_reversal(ReportingFramework::UsGaap, usd(650), usd(900), usd(950),)
                .is_err()
        );

        // IFRS caps reversal at the unimpaired carrying amount (900 < 950).
        assert_eq!(
            compute_impairment_reversal(ReportingFramework::Ifrs, usd(650), usd(900), usd(950),),
            Ok(usd(250))
        );
        // IFRS restores only up to recoverable amount when below unimpaired cap (820 < 900).
        assert_eq!(
            compute_impairment_reversal(ReportingFramework::Ifrs, usd(650), usd(900), usd(820),),
            Ok(usd(170))
        );
        // No reversal when recoverable amount does not exceed current carrying.
        assert_eq!(
            compute_impairment_reversal(ReportingFramework::Ifrs, usd(650), usd(900), usd(600),),
            Ok(usd(0))
        );
    }

    #[test]
    fn disposal_and_impairment_codecs_round_trip_and_reject_invalid_shapes() {
        for conv in FinalPeriodConvention::ALL {
            assert_eq!(FinalPeriodConvention::from_name(conv.name()), Some(conv));
            let spec = AssetDisposalSpec {
                final_period: conv,
                ..disposal_spec()
            };
            let bytes = spec.encode().unwrap();
            assert_eq!(AssetDisposalSpec::decode(&bytes).unwrap(), spec);
            for end in 0..bytes.len() {
                assert!(AssetDisposalSpec::decode(&bytes[..end]).is_err());
            }
            let mut trailing = bytes;
            trailing.push(0);
            assert!(AssetDisposalSpec::decode(&trailing).is_err());
        }

        // Scrap requires zero proceeds and no proceeds/replacement account.
        let scrap = AssetDisposalSpec {
            kind: AssetDisposalKind::Scrap,
            proceeds: usd(0),
            proceeds_account: None,
            ..disposal_spec()
        };
        assert_eq!(
            AssetDisposalSpec::decode(&scrap.encode().unwrap()).unwrap(),
            scrap
        );
        let bad_scrap = AssetDisposalSpec {
            proceeds: usd(1),
            proceeds_account: Some(VId(10)),
            ..scrap
        };
        assert!(AssetDisposalSpec::decode(&bad_scrap.encode().unwrap()).is_err());

        // Trade-in requires a replacement asset account.
        let trade = AssetDisposalSpec {
            kind: AssetDisposalKind::TradeIn,
            replacement_asset_account: Some(VId(77)),
            ..disposal_spec()
        };
        assert_eq!(
            AssetDisposalSpec::decode(&trade.encode().unwrap()).unwrap(),
            trade
        );
        let bad_trade = AssetDisposalSpec {
            replacement_asset_account: None,
            ..trade
        };
        assert!(AssetDisposalSpec::decode(&bad_trade.encode().unwrap()).is_err());

        // Impairment codec round-trips for US GAAP and IFRS, and rejects US GAAP reversal.
        let imp = impairment_spec();
        let imp_bytes = imp.encode().unwrap();
        assert_eq!(AssetImpairmentSpec::decode(&imp_bytes).unwrap(), imp);
        for end in 0..imp_bytes.len() {
            assert!(AssetImpairmentSpec::decode(&imp_bytes[..end]).is_err());
        }
        let us_gaap_reversal = AssetImpairmentSpec {
            is_reversal: true,
            framework: ReportingFramework::UsGaap,
            ..imp.clone()
        };
        assert!(AssetImpairmentSpec::decode(&us_gaap_reversal.encode().unwrap()).is_err());
        let ifrs_reversal = AssetImpairmentSpec {
            is_reversal: true,
            framework: ReportingFramework::Ifrs,
            ..imp
        };
        assert_eq!(
            AssetImpairmentSpec::decode(&ifrs_reversal.encode().unwrap()).unwrap(),
            ifrs_reversal
        );
    }
}
