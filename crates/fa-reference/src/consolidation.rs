//! Independent reference oracle for consolidation, non-controlling interest
//! (NCI), acquisition goodwill, mid-year ownership changes, current-rate FX
//! translation / CTA, and intercompany pair elimination (plan §12.3–§12.4,
//! ASC 810, ASC 805, ASC 830-30 / IAS 21; bead `fa-r8zg.28`).
//!
//! Boundary: `std`, `fa-time`, `crate::Int` unbounded limb arithmetic, and
//! (in vector law-ID pinning checks only) `fa-registry`. Zero imports from
//! `fa-money`, `fa-model`, `fa-concordat`, `fa-statements`, or `fa`.
//!
//! Shared-input limit: `crate::Oracle::new` reads embedded production registry
//! tables. All arithmetic in this module is implemented directly from first
//! principles on `crate::Int` limbs, and the hand-worked vectors explicitly
//! pin the expected registry law IDs (`rounding_laws.toml` and `fx_laws.toml`)
//! so a mutated registry row fails the vectors.

use std::collections::{BTreeMap, BTreeSet};

use fa_time::DateDay;

use crate::Int;

const BPS_DENOMINATOR: u128 = 10_000;

/// Pinned rounding law IDs matching `registries/rounding_laws.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum RoundingLawId {
    HalfUp = 1,
    HalfDown = 2,
    HalfEven = 3,
    HalfAwayFromZero = 4,
    HalfTowardZero = 5,
    Ceiling = 6,
    Floor = 7,
    TowardZero = 8,
    AwayFromZero = 9,
}

impl RoundingLawId {
    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    #[must_use]
    pub const fn registry_name(self) -> &'static str {
        match self {
            Self::HalfUp => "HalfUp",
            Self::HalfDown => "HalfDown",
            Self::HalfEven => "HalfEven",
            Self::HalfAwayFromZero => "HalfAwayFromZero",
            Self::HalfTowardZero => "HalfTowardZero",
            Self::Ceiling => "Ceiling",
            Self::Floor => "Floor",
            Self::TowardZero => "TowardZero",
            Self::AwayFromZero => "AwayFromZero",
        }
    }
}

/// Account classification matching `registries/account_types.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AccountKind {
    Asset = 1,
    Liability = 2,
    Equity = 3,
    Revenue = 4,
    Expense = 5,
}

impl AccountKind {
    #[must_use]
    pub const fn is_earnings(self) -> bool {
        matches!(self, Self::Revenue | Self::Expense)
    }

    #[must_use]
    pub const fn is_equity_or_earnings(self) -> bool {
        matches!(self, Self::Equity | Self::Revenue | Self::Expense)
    }
}

/// Chart account metadata for the reference consolidation oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleAccount {
    pub id: u128,
    pub code: String,
    pub kind: AccountKind,
}

/// One member account balance (`debits >= 0`, `credits >= 0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleBalance {
    pub account_id: u128,
    pub debits: i128,
    pub credits: i128,
}

/// One member entity's standalone balances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleMember {
    pub entity_id: u128,
    pub balances: Vec<OracleBalance>,
}

/// Reciprocal intercompany pair category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OraclePairKind {
    ReceivablePayable,
    RevenueExpense,
}

/// Declared reciprocal intercompany pair (including FX-valued pairs with an
/// explicit `difference_leg = Some((account_id, signed_delta))` where
/// `entity_a_net + entity_b_net == signed_delta`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleIntercompanyPair {
    pub pair_code: String,
    pub kind: OraclePairKind,
    pub entity_a: u128,
    pub account_a: u128,
    /// Debit-positive signed contribution (`debits - credits`).
    pub entity_a_net: i128,
    pub entity_b: u128,
    pub account_b: u128,
    /// Debit-positive signed contribution (`debits - credits`).
    pub entity_b_net: i128,
    /// Optional explicit FX / in-transit difference account and signed net
    /// (`debits - credits`) required to close the pair.
    pub difference_leg: Option<(u128, i128)>,
}

/// Identifiable acquisition-date purchase price allocation component
/// (`side`: `0` = Debit, `1` = Credit, `mantissa > 0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleAcquisitionComponent {
    pub entity_id: u128,
    pub account_id: u128,
    pub side: u8,
    pub mantissa: i128,
}

/// Acquisition-date goodwill and fair-value allocation as given on an
/// ownership link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleAcquisitionSpec {
    pub consideration: i128,
    pub historical_equity: i128,
    pub goodwill_account_id: Option<u128>,
    pub goodwill: i128,
    pub components: Vec<OracleAcquisitionComponent>,
}

/// Valid-time ownership link active on `effective_from..=effective_through`
/// (open-ended when `effective_through` is `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleOwnershipLink {
    pub parent_entity: u128,
    pub subsidiary_entity: u128,
    /// Basis points in `1..=10_000`.
    pub ownership_bps: u16,
    pub effective_from: DateDay,
    pub effective_through: Option<DateDay>,
    pub investment_account_id: u128,
    pub subsidiary_equity_account_ids: Vec<u128>,
    pub nci_equity_account_id: Option<u128>,
    pub nci_income_account_id: Option<u128>,
    pub rounding_law: RoundingLawId,
    pub acquisition: Option<OracleAcquisitionSpec>,
}

impl OracleOwnershipLink {
    #[must_use]
    pub fn active_on(&self, day: DateDay) -> bool {
        self.effective_from <= day && self.effective_through.is_none_or(|end| day <= end)
    }
}

/// Exact rational exchange rate (`rate_num / rate_den`, reporting units per
/// functional unit) with explicit unit scales and pinned rounding law.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OracleRate {
    pub from_scale: u8,
    pub to_scale: u8,
    pub rate_num: u128,
    pub rate_den: u128,
    pub rounding_law: RoundingLawId,
}

/// One historical equity or dividend layer of a foreign subsidiary, in its
/// functional currency (`net = debits - credits`, debit-positive).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleEquityLayer {
    pub account_id: u128,
    pub net_functional: i128,
    pub rate: OracleRate,
    pub is_dividend: bool,
}

/// Prior translated carrying balances for a foreign subsidiary (at inception,
/// all three amounts are zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct OracleTranslationOpening {
    pub retained_earnings_functional_credit: i128,
    pub retained_earnings_reporting_credit: i128,
    pub cumulative_cta_credit: i128,
}

/// Current-rate FX translation specification for one foreign subsidiary
/// (ASC 830-30 / IAS 21, plan §12.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleForeignTranslation {
    pub entity_id: u128,
    pub retained_earnings_account_id: u128,
    pub cta_account_id: u128,
    pub opening: OracleTranslationOpening,
    pub equity_layers: Vec<OracleEquityLayer>,
    pub closing_rate: OracleRate,
    pub average_rate: OracleRate,
}

/// Output of translating one foreign subsidiary under the current-rate method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleTranslationResult {
    pub entity_id: u128,
    pub translated_stock: Vec<OracleBalance>,
    pub translated_income: Vec<OracleBalance>,
    pub translated_net_income_reporting: i128,
    pub opening_net_assets_retranslation: i128,
    pub period_net_income_spread: i128,
    pub equity_and_dividend_spread: i128,
    pub delta_cta_credit: i128,
    pub ending_cumulative_cta_credit: i128,
}

/// Dated income sub-period used when ownership changes mid-year.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleIncomeSegment {
    pub effective_from: DateDay,
    pub effective_through: DateDay,
    pub members: Vec<OracleMember>,
    pub income_pairs: Vec<OracleIntercompanyPair>,
}

/// Complete input to [`consolidate_group`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleConsolidationInput {
    pub as_of: DateDay,
    pub accounts: Vec<OracleAccount>,
    pub stock_members: Vec<OracleMember>,
    /// Single-period income members (used when `income_segments` is empty).
    pub income_members: Vec<OracleMember>,
    /// Optional dated sub-periods for mid-year ownership changes. When
    /// non-empty, each segment resolves active ownership at
    /// `segment.effective_through` and sums consolidated revenue, expense, and
    /// NCI income across segments.
    pub income_segments: Vec<OracleIncomeSegment>,
    pub ownership: Vec<OracleOwnershipLink>,
    pub stock_pairs: Vec<OracleIntercompanyPair>,
    pub income_pairs: Vec<OracleIntercompanyPair>,
    pub intercompany_accounts: Vec<u128>,
    pub foreign_translations: Vec<OracleForeignTranslation>,
}

/// Output of [`consolidate_group`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleConsolidationOutput {
    pub total_assets: i128,
    pub total_liabilities: i128,
    pub total_equity: i128,
    pub balance_sheet_residual: i128,
    pub parent_total_equity: i128,
    pub subsidiaries_total_equity: i128,
    pub equity_eliminations: i128,
    pub non_controlling_interest_equity: i128,
    pub controlling_interest_equity: i128,
    pub total_revenue: i128,
    pub total_expense: i128,
    /// Net income attributable to controlling interest (`total_revenue - total_expense`,
    /// matching FrankenAccounting's Income Statement `net_income` line after the
    /// NCI income allocation leg).
    pub controlling_net_income: i128,
    /// Net income (or loss, when negative) attributable to NCI.
    pub nci_net_income: i128,
    /// Combined consolidated net income before NCI attribution
    /// (`controlling_net_income + nci_net_income`).
    pub consolidated_net_income_before_nci: i128,
    /// Consolidated stock account nets (`debits - credits`) by account ID.
    pub consolidated_stock_nets: BTreeMap<u128, i128>,
    /// Consolidated income account nets (`debits - credits`) by account ID.
    pub consolidated_income_nets: BTreeMap<u128, i128>,
    pub translations: Vec<OracleTranslationResult>,
}

fn int_to_i128(v: &Int, what: &str) -> Result<i128, String> {
    v.to_i128()
        .ok_or_else(|| format!("{what}: overflowed i128"))
}

fn pow10_int(exp: u8) -> Int {
    let mut out = Int::from_u128(1);
    let ten = Int::from_u128(10);
    for _ in 0..exp {
        out = out.mul(&ten);
    }
    out
}

/// Independent signed rational rounding on `Int` limbs: rounds `numer / denom`
/// (`denom > 0`) according to `law`.
pub fn round_rational_int(numer: &Int, denom: &Int, law: RoundingLawId) -> Result<Int, String> {
    if denom.is_zero() || denom.is_negative() {
        return Err("rounding denominator must be strictly positive".into());
    }
    let negative = numer.is_negative();
    let abs_num = numer.abs();
    let (q, rem) = abs_num
        .div_rem(denom)
        .ok_or_else(|| "zero rounding denominator".to_string())?;
    let rounded_mag = if rem.is_zero() {
        q
    } else {
        let twice_rem = rem.add(&rem);
        let cmp_half = twice_rem.cmp(denom);
        let increment = match law {
            RoundingLawId::TowardZero => false,
            RoundingLawId::AwayFromZero => true,
            RoundingLawId::Ceiling => !negative,
            RoundingLawId::Floor => negative,
            RoundingLawId::HalfAwayFromZero => cmp_half != core::cmp::Ordering::Less,
            RoundingLawId::HalfTowardZero => cmp_half == core::cmp::Ordering::Greater,
            RoundingLawId::HalfUp => {
                if cmp_half == core::cmp::Ordering::Equal {
                    !negative
                } else {
                    cmp_half == core::cmp::Ordering::Greater
                }
            }
            RoundingLawId::HalfDown => {
                if cmp_half == core::cmp::Ordering::Equal {
                    negative
                } else {
                    cmp_half == core::cmp::Ordering::Greater
                }
            }
            RoundingLawId::HalfEven => {
                if cmp_half == core::cmp::Ordering::Equal {
                    let (_, rem2) = q.div_rem(&Int::from_u128(2)).unwrap();
                    !rem2.is_zero()
                } else {
                    cmp_half == core::cmp::Ordering::Greater
                }
            }
        };
        if increment {
            q.add(&Int::from_u128(1))
        } else {
            q
        }
    };
    Ok(if negative {
        rounded_mag.negated()
    } else {
        rounded_mag
    })
}

/// Independent basis-point share (`amount * ownership_bps / 10_000`) computed
/// purely with unbounded `Int` limbs.
pub fn round_bps_share(
    amount: i128,
    ownership_bps: u16,
    law: RoundingLawId,
) -> Result<i128, String> {
    if ownership_bps == 0 || u128::from(ownership_bps) > BPS_DENOMINATOR {
        return Err(format!("ownership_bps {ownership_bps} outside 1..=10000"));
    }
    let numer = Int::from_i128(amount).mul(&Int::from_u128(u128::from(ownership_bps)));
    let denom = Int::from_u128(BPS_DENOMINATOR);
    let rounded = round_rational_int(&numer, &denom, law)?;
    int_to_i128(&rounded, "round_bps_share")
}

/// Independent signed FX rate conversion using unbounded `Int` limbs.
pub fn convert_signed_rate(amount: i128, rate: OracleRate) -> Result<i128, String> {
    if rate.rate_num == 0 || rate.rate_den == 0 {
        return Err("FX rate numerator and denominator must be strictly positive".into());
    }
    let (scale_num, scale_den) = if rate.to_scale >= rate.from_scale {
        (
            pow10_int(rate.to_scale - rate.from_scale),
            Int::from_u128(1),
        )
    } else {
        (
            Int::from_u128(1),
            pow10_int(rate.from_scale - rate.to_scale),
        )
    };
    let numer = Int::from_i128(amount)
        .mul(&Int::from_u128(rate.rate_num))
        .mul(&scale_num);
    let denom = Int::from_u128(rate.rate_den).mul(&scale_den);
    let rounded = round_rational_int(&numer, &denom, rate.rounding_law)?;
    int_to_i128(&rounded, "convert_signed_rate")
}

fn net_to_balance(account_id: u128, net: i128) -> Result<OracleBalance, String> {
    if net >= 0 {
        Ok(OracleBalance {
            account_id,
            debits: net,
            credits: 0,
        })
    } else {
        let mag = net
            .checked_neg()
            .ok_or_else(|| "balance magnitude overflow".to_string())?;
        Ok(OracleBalance {
            account_id,
            debits: 0,
            credits: mag,
        })
    }
}

/// Translate one foreign subsidiary's functional-currency stock and income
/// balances into the reporting currency under the current-rate method
/// (ASC 830-30 / IAS 21, plan §12.4) using pure `Int` limb arithmetic.
pub fn translate_current_rate(
    spec: &OracleForeignTranslation,
    accounts: &BTreeMap<u128, &OracleAccount>,
    stock: &[OracleBalance],
    income: &[OracleBalance],
) -> Result<OracleTranslationResult, String> {
    let mut stock_nets: BTreeMap<u128, Int> = BTreeMap::new();
    for b in stock {
        if b.debits < 0 || b.credits < 0 {
            return Err("negative debit or credit in foreign stock".into());
        }
        let net = Int::from_i128(b.debits).sub(&Int::from_i128(b.credits));
        let slot = stock_nets.entry(b.account_id).or_insert_with(Int::zero);
        *slot = slot.add(&net);
    }
    let mut income_nets: BTreeMap<u128, Int> = BTreeMap::new();
    for b in income {
        if b.debits < 0 || b.credits < 0 {
            return Err("negative debit or credit in foreign income".into());
        }
        let net = Int::from_i128(b.debits).sub(&Int::from_i128(b.credits));
        let slot = income_nets.entry(b.account_id).or_insert_with(Int::zero);
        *slot = slot.add(&net);
    }

    // Prove historical equity layers cover non-retained-earnings equity accounts.
    let mut layer_sums_func: BTreeMap<u128, Int> = BTreeMap::new();
    let mut layer_sums_rep: BTreeMap<u128, Int> = BTreeMap::new();
    let mut equity_and_div_spread = Int::zero();
    for layer in &spec.equity_layers {
        let acct = accounts.get(&layer.account_id).ok_or_else(|| {
            format!(
                "translation equity layer references unknown account {}",
                layer.account_id
            )
        })?;
        if acct.kind != AccountKind::Equity {
            return Err(format!(
                "translation equity layer account `{}` is not Equity",
                acct.code
            ));
        }
        let func = Int::from_i128(layer.net_functional);
        let hist_rep = Int::from_i128(convert_signed_rate(layer.net_functional, layer.rate)?);
        let close_rep = Int::from_i128(convert_signed_rate(
            layer.net_functional,
            spec.closing_rate,
        )?);
        // Credit-normal equity contribution = -net.
        // Spread = credit_at_closing - credit_at_historical = (-close_rep) - (-hist_rep) = hist_rep - close_rep.
        equity_and_div_spread = equity_and_div_spread.add(&hist_rep.sub(&close_rep));

        let f_slot = layer_sums_func
            .entry(layer.account_id)
            .or_insert_with(Int::zero);
        *f_slot = f_slot.add(&func);
        let r_slot = layer_sums_rep
            .entry(layer.account_id)
            .or_insert_with(Int::zero);
        *r_slot = r_slot.add(&hist_rep);
    }

    let mut translated_stock_nets: BTreeMap<u128, Int> = BTreeMap::new();
    let mut translated_assets = Int::zero();
    let mut translated_liabilities = Int::zero();
    let mut non_cta_equity = Int::zero();
    let mut functional_net_assets_opening =
        Int::from_i128(spec.opening.retained_earnings_functional_credit);
    let mut opening_re_carrying = Int::from_i128(spec.opening.retained_earnings_reporting_credit);

    for (&acct_id, func_net) in &stock_nets {
        let acct = accounts
            .get(&acct_id)
            .ok_or_else(|| format!("foreign stock references unknown account {acct_id}"))?;
        let func_i128 = int_to_i128(func_net, "foreign stock net")?;
        match acct.kind {
            AccountKind::Asset => {
                let rep = Int::from_i128(convert_signed_rate(func_i128, spec.closing_rate)?);
                translated_assets = translated_assets.add(&rep);
                translated_stock_nets.insert(acct_id, rep);
            }
            AccountKind::Liability => {
                let rep = Int::from_i128(convert_signed_rate(func_i128, spec.closing_rate)?);
                translated_liabilities = translated_liabilities.add(&rep.negated());
                translated_stock_nets.insert(acct_id, rep);
            }
            AccountKind::Equity => {
                if acct_id == spec.retained_earnings_account_id {
                    // Opening retained earnings carried at historical reporting balance.
                    let expected_func =
                        Int::from_i128(spec.opening.retained_earnings_functional_credit).negated();
                    if func_net != &expected_func {
                        return Err(
                            "foreign retained earnings functional balance disagrees with opening"
                                .into(),
                        );
                    }
                    let rep_net = opening_re_carrying.negated();
                    non_cta_equity = non_cta_equity.add(&opening_re_carrying);
                    translated_stock_nets.insert(acct_id, rep_net);
                } else {
                    let expected = layer_sums_func
                        .get(&acct_id)
                        .cloned()
                        .unwrap_or_else(Int::zero);
                    if &expected != func_net {
                        return Err(format!(
                            "foreign equity account `{}` functional net disagrees with supplied historical layers",
                            acct.code
                        ));
                    }
                    let rep = layer_sums_rep
                        .get(&acct_id)
                        .cloned()
                        .unwrap_or_else(Int::zero);
                    non_cta_equity = non_cta_equity.add(&rep.negated());
                    translated_stock_nets.insert(acct_id, rep);
                }
            }
            AccountKind::Revenue | AccountKind::Expense => {
                let rep = Int::from_i128(convert_signed_rate(func_i128, spec.average_rate)?);
                non_cta_equity = non_cta_equity.add(&rep.negated());
                translated_stock_nets.insert(acct_id, rep);
            }
        }
    }

    // Ensure opening retained earnings is reflected even if the stock row was absent when nonzero.
    if spec.opening.retained_earnings_reporting_credit != 0
        && !stock_nets.contains_key(&spec.retained_earnings_account_id)
    {
        non_cta_equity = non_cta_equity.add(&opening_re_carrying);
        translated_stock_nets.insert(
            spec.retained_earnings_account_id,
            opening_re_carrying.negated(),
        );
    }

    // Translate period income accounts at average rate and compute net income spread.
    let mut translated_income_nets: BTreeMap<u128, Int> = BTreeMap::new();
    let mut translated_ni_rep = Int::zero();
    let mut ni_at_closing = Int::zero();
    for (&acct_id, func_net) in &income_nets {
        let acct = accounts
            .get(&acct_id)
            .ok_or_else(|| format!("foreign income references unknown account {acct_id}"))?;
        if !acct.kind.is_earnings() {
            return Err(format!(
                "foreign income balance on non-earnings account `{}`",
                acct.code
            ));
        }
        let func_i128 = int_to_i128(func_net, "foreign income net")?;
        let rep_avg = Int::from_i128(convert_signed_rate(func_i128, spec.average_rate)?);
        let rep_close = Int::from_i128(convert_signed_rate(func_i128, spec.closing_rate)?);
        translated_ni_rep = translated_ni_rep.add(&rep_avg.negated());
        ni_at_closing = ni_at_closing.add(&rep_close.negated());
        translated_income_nets.insert(acct_id, rep_avg);
    }
    let period_ni_spread = ni_at_closing.sub(&translated_ni_rep);

    // Opening net assets retranslation (when opening retained earnings or prior CTA exist).
    let opening_re_at_closing = Int::from_i128(convert_signed_rate(
        int_to_i128(&functional_net_assets_opening, "opening re func")?,
        spec.closing_rate,
    )?);
    let prior_cta = Int::from_i128(spec.opening.cumulative_cta_credit);
    let opening_retranslation = opening_re_at_closing
        .sub(&opening_re_carrying)
        .sub(&prior_cta);
    let _ = (&mut functional_net_assets_opening, &mut opening_re_carrying);

    // Balance-sheet identity for ending CTA:
    // translated_assets - translated_liabilities == non_cta_equity + ending_cta_credit
    let translated_net_assets = translated_assets.sub(&translated_liabilities);
    let ending_cta = translated_net_assets.sub(&non_cta_equity);
    let delta_cta = ending_cta.sub(&prior_cta);

    // Emit synthetic CTA equity line (credit-positive -> debit-positive net = -ending_cta).
    if !ending_cta.is_zero() {
        let cta_slot = translated_stock_nets
            .entry(spec.cta_account_id)
            .or_insert_with(Int::zero);
        *cta_slot = cta_slot.add(&ending_cta.negated());
    }

    let mut translated_stock = Vec::new();
    for (acct_id, net) in translated_stock_nets {
        let v = int_to_i128(&net, "translated stock net")?;
        if v != 0 {
            translated_stock.push(net_to_balance(acct_id, v)?);
        }
    }
    let mut translated_income = Vec::new();
    for (acct_id, net) in translated_income_nets {
        let v = int_to_i128(&net, "translated income net")?;
        if v != 0 {
            translated_income.push(net_to_balance(acct_id, v)?);
        }
    }

    Ok(OracleTranslationResult {
        entity_id: spec.entity_id,
        translated_stock,
        translated_income,
        translated_net_income_reporting: int_to_i128(&translated_ni_rep, "translated NI")?,
        opening_net_assets_retranslation: int_to_i128(
            &opening_retranslation,
            "opening retranslation",
        )?,
        period_net_income_spread: int_to_i128(&period_ni_spread, "period NI spread")?,
        equity_and_dividend_spread: int_to_i128(&equity_and_div_spread, "equity/div spread")?,
        delta_cta_credit: int_to_i128(&delta_cta, "delta CTA")?,
        ending_cumulative_cta_credit: int_to_i128(&ending_cta, "ending CTA")?,
    })
}

fn fold_member_nets(
    members: &[OracleMember],
    accounts: &BTreeMap<u128, &OracleAccount>,
) -> Result<BTreeMap<(u128, u128), Int>, String> {
    let mut nets: BTreeMap<(u128, u128), Int> = BTreeMap::new();
    for member in members {
        for b in &member.balances {
            if !accounts.contains_key(&b.account_id) {
                return Err(format!(
                    "balance references unknown account {}",
                    b.account_id
                ));
            }
            if b.debits < 0 || b.credits < 0 {
                return Err("balance has negative debit or credit".into());
            }
            let delta = Int::from_i128(b.debits).sub(&Int::from_i128(b.credits));
            let slot = nets
                .entry((member.entity_id, b.account_id))
                .or_insert_with(Int::zero);
            *slot = slot.add(&delta);
        }
    }
    Ok(nets)
}

fn validate_and_order_ownership<'a>(
    links: &[&'a OracleOwnershipLink],
    known_entities: &BTreeSet<u128>,
) -> Result<Vec<&'a OracleOwnershipLink>, String> {
    let mut by_sub: BTreeMap<u128, &'a OracleOwnershipLink> = BTreeMap::new();
    for &link in links {
        if link.parent_entity == link.subsidiary_entity {
            return Err("an entity cannot own itself".into());
        }
        if !known_entities.contains(&link.parent_entity)
            || !known_entities.contains(&link.subsidiary_entity)
        {
            return Err("ownership link names unknown entity".into());
        }
        if by_sub.insert(link.subsidiary_entity, link).is_some() {
            return Err(format!(
                "duplicate active ownership link for subsidiary {}",
                link.subsidiary_entity
            ));
        }
        if link.ownership_bps == 0 || u128::from(link.ownership_bps) > BPS_DENOMINATOR {
            return Err(format!(
                "ownership_bps {} outside 1..=10000",
                link.ownership_bps
            ));
        }
    }
    let mut depths: BTreeMap<u128, usize> = BTreeMap::new();
    for &sub in by_sub.keys() {
        let mut seen = BTreeSet::new();
        let mut cursor = sub;
        while let Some(link) = by_sub.get(&cursor) {
            if !seen.insert(cursor) {
                return Err(format!("ownership cycle through entity {cursor}"));
            }
            cursor = link.parent_entity;
        }
        depths.insert(sub, seen.len());
    }
    let mut order = links.to_vec();
    order.sort_by(|a, b| {
        depths[&b.subsidiary_entity]
            .cmp(&depths[&a.subsidiary_entity])
            .then(a.parent_entity.cmp(&b.parent_entity))
            .then(a.subsidiary_entity.cmp(&b.subsidiary_entity))
    });
    Ok(order)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum NciBucket {
    Earnings,
    Reserve(u128),
}

struct NciResult {
    earnings: BTreeMap<u128, Int>,
    reserves: BTreeMap<(u128, u128), Int>,
}

fn attribute_nci_bottom_up(
    nets: &BTreeMap<(u128, u128), Int>,
    accounts: &BTreeMap<u128, &OracleAccount>,
    order: &[&OracleOwnershipLink],
    include_reserves: bool,
) -> Result<NciResult, String> {
    let owners: BTreeMap<u128, &OracleOwnershipLink> =
        order.iter().map(|l| (l.subsidiary_entity, *l)).collect();
    let mut basis: BTreeMap<u128, BTreeMap<NciBucket, Int>> = BTreeMap::new();
    for (&(entity, acct_id), net) in nets {
        let Some(link) = owners.get(&entity) else {
            continue;
        };
        let acct = accounts[&acct_id];
        let bucket = if acct.kind.is_earnings() {
            NciBucket::Earnings
        } else if include_reserves
            && acct.kind == AccountKind::Equity
            && !link.subsidiary_equity_account_ids.contains(&acct_id)
            && link.nci_equity_account_id != Some(acct_id)
        {
            NciBucket::Reserve(acct_id)
        } else {
            continue;
        };
        let slot = basis
            .entry(entity)
            .or_default()
            .entry(bucket)
            .or_insert_with(Int::zero);
        // Credit-normal equity/earnings basis = -net.
        *slot = slot.add(&net.negated());
    }

    let mut out = NciResult {
        earnings: BTreeMap::new(),
        reserves: BTreeMap::new(),
    };
    for link in order {
        for (bucket, amount) in basis.remove(&link.subsidiary_entity).unwrap_or_default() {
            let amt_i128 = int_to_i128(&amount, "nci attribution basis")?;
            let controlling = Int::from_i128(round_bps_share(
                amt_i128,
                link.ownership_bps,
                link.rounding_law,
            )?);
            let minority = amount.sub(&controlling);
            if !minority.is_zero() {
                match bucket {
                    NciBucket::Earnings => {
                        out.earnings.insert(link.subsidiary_entity, minority);
                    }
                    NciBucket::Reserve(acct_id) => {
                        out.reserves
                            .insert((link.subsidiary_entity, acct_id), minority);
                    }
                }
            }
            if !controlling.is_zero() && owners.contains_key(&link.parent_entity) {
                let parent_slot = basis
                    .entry(link.parent_entity)
                    .or_default()
                    .entry(bucket)
                    .or_insert_with(Int::zero);
                *parent_slot = parent_slot.add(&controlling);
            }
        }
    }
    Ok(out)
}

fn apply_pair_eliminations(
    pairs: &[OracleIntercompanyPair],
    consolidated: &mut BTreeMap<u128, Int>,
    accounts: &BTreeMap<u128, &OracleAccount>,
) -> Result<Int, String> {
    let mut ic_equity_impact = Int::zero();
    for pair in pairs {
        let net_a = Int::from_i128(pair.entity_a_net);
        let net_b = Int::from_i128(pair.entity_b_net);
        let expected_diff = match pair.difference_leg {
            Some((_, delta)) => Int::from_i128(delta),
            None => Int::zero(),
        };
        if net_a.add(&net_b) != expected_diff {
            return Err(format!(
                "intercompany pair `{}` does not close: {} + {} != {:?}",
                pair.pair_code, pair.entity_a_net, pair.entity_b_net, pair.difference_leg
            ));
        }
        // Reverse entity A and entity B legs, and post the difference leg (+delta).
        let add_leg = |map: &mut BTreeMap<u128, Int>, acct: u128, delta: &Int, eq_imp: &mut Int| {
            let slot = map.entry(acct).or_insert_with(Int::zero);
            *slot = slot.add(delta);
            if accounts[&acct].kind.is_equity_or_earnings() {
                *eq_imp = eq_imp.add(&delta.negated());
            }
        };
        add_leg(
            consolidated,
            pair.account_a,
            &net_a.negated(),
            &mut ic_equity_impact,
        );
        add_leg(
            consolidated,
            pair.account_b,
            &net_b.negated(),
            &mut ic_equity_impact,
        );
        if let Some((diff_acct, delta)) = pair.difference_leg {
            if !accounts.contains_key(&diff_acct) {
                return Err(format!(
                    "pair `{}` difference account {diff_acct} unknown",
                    pair.pair_code
                ));
            }
            add_leg(
                consolidated,
                diff_acct,
                &Int::from_i128(delta),
                &mut ic_equity_impact,
            );
        }
    }
    Ok(ic_equity_impact)
}

/// Independent naive consolidation oracle (plan §12.3–§12.4) over pure
/// unbounded `Int` limb arithmetic.
pub fn consolidate_group(
    input: &OracleConsolidationInput,
) -> Result<OracleConsolidationOutput, String> {
    if input.stock_members.is_empty() {
        return Err("consolidation requires at least one member".into());
    }
    let accounts: BTreeMap<u128, &OracleAccount> =
        input.accounts.iter().map(|a| (a.id, a)).collect();
    if accounts.len() != input.accounts.len() {
        return Err("duplicate account id in consolidation oracle input".into());
    }

    // 1. Optional current-rate FX translation for foreign subsidiaries.
    let mut stock_members = input.stock_members.clone();
    let mut income_members = input.income_members.clone();
    let mut translations = Vec::new();
    for tr in &input.foreign_translations {
        let stock_idx = stock_members
            .iter()
            .position(|m| m.entity_id == tr.entity_id)
            .ok_or_else(|| {
                format!(
                    "foreign translation names unknown stock entity {}",
                    tr.entity_id
                )
            })?;
        let inc_idx = income_members
            .iter()
            .position(|m| m.entity_id == tr.entity_id)
            .ok_or_else(|| {
                format!(
                    "foreign translation names unknown income entity {}",
                    tr.entity_id
                )
            })?;
        let res = translate_current_rate(
            tr,
            &accounts,
            &stock_members[stock_idx].balances,
            &income_members[inc_idx].balances,
        )?;
        stock_members[stock_idx].balances = res.translated_stock.clone();
        income_members[inc_idx].balances = res.translated_income.clone();
        translations.push(res);
    }

    let known_entities: BTreeSet<u128> = stock_members.iter().map(|m| m.entity_id).collect();
    let member_nets = fold_member_nets(&stock_members, &accounts)?;

    // Active ownership at period end (`input.as_of`).
    let mut active_stock_links: Vec<&OracleOwnershipLink> = input
        .ownership
        .iter()
        .filter(|l| l.active_on(input.as_of))
        .collect();
    active_stock_links.sort_by_key(|l| (l.parent_entity, l.subsidiary_entity));
    let stock_order = validate_and_order_ownership(&active_stock_links, &known_entities)?;

    // Start consolidated stock totals from sum of member nets.
    let mut cons_stock: BTreeMap<u128, Int> = BTreeMap::new();
    for (&(_, acct_id), net) in &member_nets {
        let slot = cons_stock.entry(acct_id).or_insert_with(Int::zero);
        *slot = slot.add(net);
    }

    // 2. Eliminate declared stock intercompany pairs (including FX pairs with difference legs).
    let ic_equity_impact = apply_pair_eliminations(&input.stock_pairs, &mut cons_stock, &accounts)?;

    // Group shared-chart intercompany accounts must sum to zero across members.
    for &acct_id in &input.intercompany_accounts {
        let sum = cons_stock.get(&acct_id).cloned().unwrap_or_else(Int::zero);
        if !sum.is_zero() {
            return Err(format!(
                "shared intercompany account {acct_id} did not sum to zero"
            ));
        }
    }

    // 3. Adjust NCI reserve basis for any pre-acquisition subsidiary equity components.
    let mut nci_basis_nets = member_nets.clone();
    for link in &active_stock_links {
        if link.ownership_bps < 10_000
            && let Some(acq) = &link.acquisition
        {
            for comp in &acq.components {
                if comp.entity_id == link.subsidiary_entity
                    && accounts
                        .get(&comp.account_id)
                        .is_some_and(|a| a.kind == AccountKind::Equity)
                {
                    let delta = if comp.side == 0 {
                        Int::from_i128(comp.mantissa)
                    } else {
                        Int::from_i128(comp.mantissa).negated()
                    };
                    let slot = nci_basis_nets
                        .entry((comp.entity_id, comp.account_id))
                        .or_insert_with(Int::zero);
                    *slot = slot.add(&delta);
                }
            }
        }
    }

    // 4. Bottom-up NCI attribution on stock reserves and unclosed earnings.
    let stock_nci = attribute_nci_bottom_up(&nci_basis_nets, &accounts, &stock_order, true)?;

    let mut total_nci_equity = Int::zero();
    let mut eliminated_sub_equity = Int::zero();
    let mut nci_allocated_impact = Int::zero();
    let mut expected_investments: BTreeMap<(u128, u128), Int> = BTreeMap::new();

    for link in &active_stock_links {
        // Subsidiary contributed capital.
        let mut sub_capital_credit = Int::zero();
        for &eq_acct in &link.subsidiary_equity_account_ids {
            let net = member_nets
                .get(&(link.subsidiary_entity, eq_acct))
                .cloned()
                .unwrap_or_else(Int::zero);
            sub_capital_credit = sub_capital_credit.add(&net.negated());
            // Reverse subsidiary capital on consolidated BS.
            let slot = cons_stock.entry(eq_acct).or_insert_with(Int::zero);
            *slot = slot.add(&net.negated());
        }

        // Reserves and unclosed earnings NCI allocations.
        if link.ownership_bps < 10_000 {
            let mut reserve_nci_sum = Int::zero();
            for (&(ent, res_acct), share) in &stock_nci.reserves {
                if ent != link.subsidiary_entity {
                    continue;
                }
                // Debit reserve (or credit if deficit), credit NCI.
                let slot = cons_stock.entry(res_acct).or_insert_with(Int::zero);
                *slot = slot.add(share);
                reserve_nci_sum = reserve_nci_sum.add(share);
            }
            if !reserve_nci_sum.is_zero() {
                let nci_acct = link.nci_equity_account_id.ok_or_else(|| {
                    "NCI reserve share requires nci_equity_account_id".to_string()
                })?;
                let slot = cons_stock.entry(nci_acct).or_insert_with(Int::zero);
                *slot = slot.add(&reserve_nci_sum.negated());
                total_nci_equity = total_nci_equity.add(&reserve_nci_sum);
                nci_allocated_impact = nci_allocated_impact.sub(&reserve_nci_sum);
            }
            if let Some(earn_share) = stock_nci.earnings.get(&link.subsidiary_entity)
                && !earn_share.is_zero()
            {
                let nci_acct = link.nci_equity_account_id.ok_or_else(|| {
                    "NCI earnings share requires nci_equity_account_id".to_string()
                })?;
                let inc_acct = link.nci_income_account_id.ok_or_else(|| {
                    "NCI earnings share requires nci_income_account_id".to_string()
                })?;
                // Profit (>0): debit nci_income_account, credit nci_equity_account.
                // Loss (<0): credit nci_income_account, debit nci_equity_account.
                let inc_slot = cons_stock.entry(inc_acct).or_insert_with(Int::zero);
                *inc_slot = inc_slot.add(earn_share);
                let eq_slot = cons_stock.entry(nci_acct).or_insert_with(Int::zero);
                *eq_slot = eq_slot.add(&earn_share.negated());
                total_nci_equity = total_nci_equity.add(earn_share);
                nci_allocated_impact = nci_allocated_impact.sub(earn_share);
            }
        }

        // Split subsidiary capital into controlling + NCI + optional goodwill/acquisition components.
        let sub_cap_i128 = int_to_i128(&sub_capital_credit, "sub capital credit")?;
        if sub_cap_i128 == 0 && link.acquisition.is_none() {
            continue;
        }
        let controlling_cap = Int::from_i128(round_bps_share(
            sub_cap_i128,
            link.ownership_bps,
            link.rounding_law,
        )?);
        let nci_cap = sub_capital_credit.sub(&controlling_cap);

        let mut extra_equity_impact = Int::zero();
        let eliminated_investment = if let Some(acq) = &link.acquisition {
            if sub_cap_i128 != acq.historical_equity {
                return Err(format!(
                    "acquisition historical equity {} != subsidiary capital {}",
                    acq.historical_equity, sub_cap_i128
                ));
            }
            let mut comp_net_debit = Int::zero();
            for comp in &acq.components {
                let delta = if comp.side == 0 {
                    Int::from_i128(comp.mantissa)
                } else {
                    Int::from_i128(comp.mantissa).negated()
                };
                comp_net_debit = comp_net_debit.add(&delta);
                let slot = cons_stock.entry(comp.account_id).or_insert_with(Int::zero);
                *slot = slot.add(&delta);
                if accounts[&comp.account_id].kind.is_equity_or_earnings() {
                    extra_equity_impact = extra_equity_impact.add(&delta.negated());
                }
            }
            let gw = Int::from_i128(acq.goodwill);
            let consideration = Int::from_i128(acq.consideration);
            let excess = consideration.sub(&controlling_cap);
            if comp_net_debit.add(&gw) != excess {
                return Err("acquisition allocation components + goodwill != consideration - controlling share".into());
            }
            if acq.goodwill > 0 {
                let gw_acct = acq
                    .goodwill_account_id
                    .ok_or_else(|| "positive goodwill requires goodwill_account_id".to_string())?;
                let slot = cons_stock.entry(gw_acct).or_insert_with(Int::zero);
                *slot = slot.add(&gw);
            }
            consideration
        } else {
            controlling_cap
        };

        // Credit parent's investment account.
        let inv_slot = cons_stock
            .entry(link.investment_account_id)
            .or_insert_with(Int::zero);
        *inv_slot = inv_slot.add(&eliminated_investment.negated());

        let exp_slot = expected_investments
            .entry((link.parent_entity, link.investment_account_id))
            .or_insert_with(Int::zero);
        *exp_slot = exp_slot.add(&eliminated_investment);

        if !nci_cap.is_zero() {
            let nci_acct = link.nci_equity_account_id.ok_or_else(|| {
                "nonzero NCI capital share requires nci_equity_account_id".to_string()
            })?;
            let slot = cons_stock.entry(nci_acct).or_insert_with(Int::zero);
            *slot = slot.add(&nci_cap.negated());
            total_nci_equity = total_nci_equity.add(&nci_cap);
        }

        eliminated_sub_equity = eliminated_sub_equity
            .sub(&sub_capital_credit)
            .add(&extra_equity_impact);
    }

    // Verify every parent investment account matches sum of eliminated investments.
    for ((parent, inv_acct), expected) in &expected_investments {
        let actual = member_nets
            .get(&(*parent, *inv_acct))
            .cloned()
            .unwrap_or_else(Int::zero);
        if &actual != expected {
            return Err(format!(
                "investment account {inv_acct} on entity {parent} does not match expected controlling investment"
            ));
        }
    }

    // 5. Consolidated Balance Sheet totals and equity conservation proof.
    let mut total_assets = Int::zero();
    let mut total_liabilities = Int::zero();
    let mut total_equity = Int::zero();
    let mut consolidated_stock_nets = BTreeMap::new();
    for (&acct_id, net) in &cons_stock {
        let v = int_to_i128(net, "consolidated stock net")?;
        if v != 0 {
            consolidated_stock_nets.insert(acct_id, v);
        }
        match accounts[&acct_id].kind {
            AccountKind::Asset => total_assets = total_assets.add(net),
            AccountKind::Liability => total_liabilities = total_liabilities.add(&net.negated()),
            AccountKind::Equity | AccountKind::Revenue | AccountKind::Expense => {
                total_equity = total_equity.add(&net.negated());
            }
        }
    }
    let balance_sheet_residual = total_assets.sub(&total_liabilities).sub(&total_equity);

    let sub_ids: BTreeSet<u128> = active_stock_links
        .iter()
        .map(|l| l.subsidiary_entity)
        .collect();
    let mut parent_total_equity = Int::zero();
    let mut subsidiaries_total_equity = Int::zero();
    for (&(ent, acct_id), net) in &member_nets {
        if accounts[&acct_id].kind.is_equity_or_earnings() {
            let credit = net.negated();
            if sub_ids.contains(&ent) {
                subsidiaries_total_equity = subsidiaries_total_equity.add(&credit);
            } else {
                parent_total_equity = parent_total_equity.add(&credit);
            }
        }
    }
    let equity_eliminations = eliminated_sub_equity
        .add(&ic_equity_impact)
        .add(&nci_allocated_impact);
    let expected_cons_eq = parent_total_equity
        .add(&subsidiaries_total_equity)
        .add(&equity_eliminations)
        .add(&total_nci_equity);
    if expected_cons_eq != total_equity {
        return Err("consolidated equity conservation failed in reference oracle".into());
    }
    let controlling_interest_equity = total_equity.sub(&total_nci_equity);

    // 6. Consolidated Income Statement (single period OR dated mid-year segments).
    let mut cons_income: BTreeMap<u128, Int> = BTreeMap::new();
    let mut total_nci_ni = Int::zero();

    let single_segment;
    let segments: &[OracleIncomeSegment] = if input.income_segments.is_empty() {
        single_segment = [OracleIncomeSegment {
            effective_from: input.as_of,
            effective_through: input.as_of,
            members: income_members,
            income_pairs: input.income_pairs.clone(),
        }];
        &single_segment
    } else {
        &input.income_segments
    };

    for seg in segments {
        let seg_nets = fold_member_nets(&seg.members, &accounts)?;
        for (&(_, acct_id), net) in &seg_nets {
            let slot = cons_income.entry(acct_id).or_insert_with(Int::zero);
            *slot = slot.add(net);
        }
        apply_pair_eliminations(&seg.income_pairs, &mut cons_income, &accounts)?;

        let mut seg_links: Vec<&OracleOwnershipLink> = input
            .ownership
            .iter()
            .filter(|l| l.active_on(seg.effective_through))
            .collect();
        seg_links.sort_by_key(|l| (l.parent_entity, l.subsidiary_entity));
        let seg_order = validate_and_order_ownership(&seg_links, &known_entities)?;
        let seg_nci = attribute_nci_bottom_up(&seg_nets, &accounts, &seg_order, false)?;
        for link in &seg_links {
            if link.ownership_bps >= 10_000 {
                continue;
            }
            if let Some(share) = seg_nci.earnings.get(&link.subsidiary_entity)
                && !share.is_zero()
            {
                let inc_acct = link.nci_income_account_id.ok_or_else(|| {
                    "segment NCI income requires nci_income_account_id".to_string()
                })?;
                let slot = cons_income.entry(inc_acct).or_insert_with(Int::zero);
                *slot = slot.add(share);
                total_nci_ni = total_nci_ni.add(share);
            }
        }
    }

    let mut total_revenue = Int::zero();
    let mut total_expense = Int::zero();
    let mut consolidated_income_nets = BTreeMap::new();
    for (&acct_id, net) in &cons_income {
        let v = int_to_i128(net, "consolidated income net")?;
        if v != 0 {
            consolidated_income_nets.insert(acct_id, v);
        }
        match accounts[&acct_id].kind {
            AccountKind::Revenue => total_revenue = total_revenue.add(&net.negated()),
            AccountKind::Expense => total_expense = total_expense.add(net),
            _ => {}
        }
    }
    let controlling_net_income = total_revenue.sub(&total_expense);
    let consolidated_ni_before_nci = controlling_net_income.add(&total_nci_ni);

    Ok(OracleConsolidationOutput {
        total_assets: int_to_i128(&total_assets, "total_assets")?,
        total_liabilities: int_to_i128(&total_liabilities, "total_liabilities")?,
        total_equity: int_to_i128(&total_equity, "total_equity")?,
        balance_sheet_residual: int_to_i128(&balance_sheet_residual, "bs_residual")?,
        parent_total_equity: int_to_i128(&parent_total_equity, "parent_total_equity")?,
        subsidiaries_total_equity: int_to_i128(&subsidiaries_total_equity, "sub_total_equity")?,
        equity_eliminations: int_to_i128(&equity_eliminations, "equity_eliminations")?,
        non_controlling_interest_equity: int_to_i128(&total_nci_equity, "nci_equity")?,
        controlling_interest_equity: int_to_i128(&controlling_interest_equity, "ctrl_equity")?,
        total_revenue: int_to_i128(&total_revenue, "total_revenue")?,
        total_expense: int_to_i128(&total_expense, "total_expense")?,
        controlling_net_income: int_to_i128(&controlling_net_income, "controlling_ni")?,
        nci_net_income: int_to_i128(&total_nci_ni, "nci_ni")?,
        consolidated_net_income_before_nci: int_to_i128(
            &consolidated_ni_before_nci,
            "consolidated_ni_before_nci",
        )?,
        consolidated_stock_nets,
        consolidated_income_nets,
        translations,
    })
}

#[cfg(test)]
fn acct(id: u128, code: &str, kind: AccountKind) -> OracleAccount {
    OracleAccount {
        id,
        code: code.to_string(),
        kind,
    }
}

#[cfg(test)]
fn bal(account_id: u128, debits: i128, credits: i128) -> OracleBalance {
    OracleBalance {
        account_id,
        debits,
        credits,
    }
}

#[cfg(test)]
fn d(year: i32, month: u8, day: u8) -> DateDay {
    DateDay::from_ymd(year, month, day).unwrap()
}

#[cfg(test)]
fn standard_chart() -> Vec<OracleAccount> {
    vec![
        acct(1000, "Cash", AccountKind::Asset),
        acct(1300, "ICDueFrom", AccountKind::Asset),
        acct(1500, "Investment", AccountKind::Asset),
        acct(1600, "Goodwill", AccountKind::Asset),
        acct(2000, "AccountsPayable", AccountKind::Liability),
        acct(2300, "ICDueTo", AccountKind::Liability),
        acct(3000, "CommonStock", AccountKind::Equity),
        acct(3100, "RetainedEarnings", AccountKind::Equity),
        acct(3200, "NCI", AccountKind::Equity),
        acct(3300, "CTA", AccountKind::Equity),
        acct(3400, "Dividends", AccountKind::Equity),
        acct(4000, "Revenue", AccountKind::Revenue),
        acct(4100, "ICRevenue", AccountKind::Revenue),
        acct(5000, "Expense", AccountKind::Expense),
        acct(5100, "ICExpense", AccountKind::Expense),
        acct(5300, "FxDifference", AccountKind::Expense),
        acct(5900, "NCIIncome", AccountKind::Expense),
    ]
}

/// Pin registry law IDs consumed by the hand-worked consolidation vectors so
/// any mutation to `registries/rounding_laws.toml` or `registries/fx_laws.toml`
/// fails the vectors immediately (bead `fa-r8zg.28` item 5).
#[cfg(test)]
fn verify_pinned_registry_law_ids() {
    let rounding = fa_registry::rounding_laws_embedded().expect("rounding_laws.toml");
    let expected_rounding = [
        (RoundingLawId::HalfUp, 1u16, "HalfUp"),
        (RoundingLawId::HalfDown, 2u16, "HalfDown"),
        (RoundingLawId::HalfEven, 3u16, "HalfEven"),
        (RoundingLawId::HalfAwayFromZero, 4u16, "HalfAwayFromZero"),
        (RoundingLawId::HalfTowardZero, 5u16, "HalfTowardZero"),
        (RoundingLawId::Ceiling, 6u16, "Ceiling"),
        (RoundingLawId::Floor, 7u16, "Floor"),
        (RoundingLawId::TowardZero, 8u16, "TowardZero"),
        (RoundingLawId::AwayFromZero, 9u16, "AwayFromZero"),
    ];
    for (law, id, name) in expected_rounding {
        assert_eq!(law.id(), id);
        assert_eq!(law.registry_name(), name);
        let row = rounding
            .iter()
            .find(|r| r.id == id)
            .expect("pinned rounding law row must exist");
        assert_eq!(
            row.name, name,
            "rounding_laws.toml row id={id} drifted from pinned `{name}`"
        );
    }

    let classes = fa_registry::EntryClasses::embedded().expect("entry_classes.toml");
    let fx_laws = fa_registry::g0::FxLaws::embedded(&classes).expect("fx_laws.toml");
    let spot = fx_laws
        .laws
        .iter()
        .find(|l| l.id == 1)
        .expect("fx_laws.toml id=1 spot_close");
    assert_eq!(spot.code, "spot_close");
    assert_eq!(spot.rounding_law, "HalfEven");
    let trans = fx_laws
        .laws
        .iter()
        .find(|l| l.id == 5)
        .expect("fx_laws.toml id=5 translation_current_rate");
    assert_eq!(trans.code, "translation_current_rate");
    assert_eq!(trans.rounding_law, "HalfEven");
}

/// Six independent hand-worked consolidation group vectors (cited to ASC 810,
/// ASC 805, ASC 830-30 / IAS 21, and plan §12.3–§12.4) plus banker's tie check
/// and registry law-ID pinning (`fa-r8zg.28`).
#[test]
fn hand_worked_group_vectors_match() {
    verify_pinned_registry_law_ids();

    // Exact .5 tie check distinguishing HalfEven (id=3) from HalfUp (id=1):
    // 7500 bps * 2 = 1.5 -> HalfEven = 2 (even), HalfUp = 2;
    // 7500 bps * 6 = 4.5 -> HalfEven = 4 (even), HalfUp = 5;
    // 7500 bps * -6 = -4.5 -> HalfEven = -4 (even), HalfUp = -4 (toward +inf), HalfDown = -5.
    assert_eq!(
        round_bps_share(2, 7500, RoundingLawId::HalfEven).unwrap(),
        2
    );
    assert_eq!(
        round_bps_share(6, 7500, RoundingLawId::HalfEven).unwrap(),
        4
    );
    assert_eq!(round_bps_share(6, 7500, RoundingLawId::HalfUp).unwrap(), 5);
    assert_eq!(
        round_bps_share(-6, 7500, RoundingLawId::HalfEven).unwrap(),
        -4
    );
    assert_eq!(
        round_bps_share(-6, 7500, RoundingLawId::HalfUp).unwrap(),
        -4
    );
    assert_eq!(
        round_bps_share(-6, 7500, RoundingLawId::HalfDown).unwrap(),
        -5
    );

    // -----------------------------------------------------------------------
    // Vector 1: Wholly owned (100%) with goodwill and IC AR/AP + Rev/Exp
    // Ref: ASC 810-10-45-1, ASC 805-30-30-1.
    // P paid 35_000 for 100% of S's 30_000 capital -> Goodwill = 5_000.
    // IC AR/AP = 12_000, IC Fee Rev/Exp = 4_000.
    // Hand work:
    //   Assets = P Cash 50_000 + S Cash 48_000 + Goodwill 5_000 = 103_000.
    //   Liabilities = 0 (IC AP 12_000 eliminated).
    //   Total Equity = P eq 97_000 + S eq 36_000 - S cap 30_000 = 103_000; NCI = 0.
    //   Revenue = 20_000 + 15_000 = 35_000; Expense = 12_000 + 5_000 = 17_000.
    //   Consolidated NI = 18_000 (P 12_000 + S 6_000).
    // -----------------------------------------------------------------------
    let v1 = consolidate_group(&OracleConsolidationInput {
        as_of: d(2026, 12, 31),
        accounts: standard_chart(),
        stock_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![
                    bal(1000, 50_000, 0),
                    bal(1300, 12_000, 0),
                    bal(1500, 35_000, 0),
                    bal(3000, 0, 85_000),
                    bal(4000, 0, 20_000),
                    bal(4100, 0, 4_000),
                    bal(5000, 12_000, 0),
                ],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![
                    bal(1000, 48_000, 0),
                    bal(2300, 0, 12_000),
                    bal(3000, 0, 30_000),
                    bal(4000, 0, 15_000),
                    bal(5100, 4_000, 0),
                    bal(5000, 5_000, 0),
                ],
            },
        ],
        income_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![
                    bal(4000, 0, 20_000),
                    bal(4100, 0, 4_000),
                    bal(5000, 12_000, 0),
                ],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![
                    bal(4000, 0, 15_000),
                    bal(5100, 4_000, 0),
                    bal(5000, 5_000, 0),
                ],
            },
        ],
        income_segments: vec![],
        ownership: vec![OracleOwnershipLink {
            parent_entity: 1,
            subsidiary_entity: 2,
            ownership_bps: 10_000,
            effective_from: d(2026, 1, 1),
            effective_through: None,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3000],
            nci_equity_account_id: None,
            nci_income_account_id: None,
            rounding_law: RoundingLawId::HalfEven,
            acquisition: Some(OracleAcquisitionSpec {
                consideration: 35_000,
                historical_equity: 30_000,
                goodwill_account_id: Some(1600),
                goodwill: 5_000,
                components: vec![],
            }),
        }],
        stock_pairs: vec![
            OracleIntercompanyPair {
                pair_code: "IC-AR-AP".into(),
                kind: OraclePairKind::ReceivablePayable,
                entity_a: 1,
                account_a: 1300,
                entity_a_net: 12_000,
                entity_b: 2,
                account_b: 2300,
                entity_b_net: -12_000,
                difference_leg: None,
            },
            OracleIntercompanyPair {
                pair_code: "IC-FEE".into(),
                kind: OraclePairKind::RevenueExpense,
                entity_a: 1,
                account_a: 4100,
                entity_a_net: -4_000,
                entity_b: 2,
                account_b: 5100,
                entity_b_net: 4_000,
                difference_leg: None,
            },
        ],
        income_pairs: vec![OracleIntercompanyPair {
            pair_code: "IC-FEE".into(),
            kind: OraclePairKind::RevenueExpense,
            entity_a: 1,
            account_a: 4100,
            entity_a_net: -4_000,
            entity_b: 2,
            account_b: 5100,
            entity_b_net: 4_000,
            difference_leg: None,
        }],
        intercompany_accounts: vec![],
        foreign_translations: vec![],
    })
    .expect("Vector 1 wholly owned");
    assert_eq!(v1.balance_sheet_residual, 0);
    assert_eq!(v1.total_assets, 103_000);
    assert_eq!(v1.total_liabilities, 0);
    assert_eq!(v1.total_equity, 103_000);
    assert_eq!(v1.non_controlling_interest_equity, 0);
    assert_eq!(v1.controlling_interest_equity, 103_000);
    assert_eq!(v1.consolidated_stock_nets.get(&1600), Some(&5_000));
    assert_eq!(v1.total_revenue, 35_000);
    assert_eq!(v1.total_expense, 17_000);
    assert_eq!(v1.controlling_net_income, 18_000);
    assert_eq!(v1.nci_net_income, 0);

    // -----------------------------------------------------------------------
    // Vector 2: 80% owned subsidiary with profit (and odd cents rounding)
    // Ref: ASC 810-10-45-16 / 45-20; HalfEven law id=3.
    // S capital = 10_000 (ctrl 8_000, NCI 2_000); S reserve = 1_000 (ctrl 800, NCI 200);
    // S profit = 10_003 (80% = 8_002.4 -> HalfEven 8_002; NCI residual = 2_001).
    // P standalone: Cash 40_000, Inv 8_000, Cap 45_000, NI 3_000 -> P eq 48_000.
    // Hand work:
    //   Assets = 40_000 + 21_003 = 61_003; Total Equity = 61_003.
    //   NCI Equity = 2_000 + 200 + 2_001 = 4_201; Ctrl Equity = 61_003 - 4_201 = 56_802.
    //   Combined NI = 3_000 + 10_003 = 13_003; NCI NI = 2_001; Ctrl NI = 11_002.
    // -----------------------------------------------------------------------
    let v2 = consolidate_group(&OracleConsolidationInput {
        as_of: d(2026, 12, 31),
        accounts: standard_chart(),
        stock_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![
                    bal(1000, 40_000, 0),
                    bal(1500, 8_000, 0),
                    bal(3000, 0, 45_000),
                    bal(4000, 0, 8_000),
                    bal(5000, 5_000, 0),
                ],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![
                    bal(1000, 21_003, 0),
                    bal(3000, 0, 10_000),
                    bal(3100, 0, 1_000),
                    bal(4000, 0, 14_003),
                    bal(5000, 4_000, 0),
                ],
            },
        ],
        income_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![bal(4000, 0, 8_000), bal(5000, 5_000, 0)],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![bal(4000, 0, 14_003), bal(5000, 4_000, 0)],
            },
        ],
        income_segments: vec![],
        ownership: vec![OracleOwnershipLink {
            parent_entity: 1,
            subsidiary_entity: 2,
            ownership_bps: 8_000,
            effective_from: d(2026, 1, 1),
            effective_through: None,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3000],
            nci_equity_account_id: Some(3200),
            nci_income_account_id: Some(5900),
            rounding_law: RoundingLawId::HalfEven,
            acquisition: None,
        }],
        stock_pairs: vec![],
        income_pairs: vec![],
        intercompany_accounts: vec![],
        foreign_translations: vec![],
    })
    .expect("Vector 2 80% profit");
    assert_eq!(v2.balance_sheet_residual, 0);
    assert_eq!(v2.total_assets, 61_003);
    assert_eq!(v2.total_equity, 61_003);
    assert_eq!(v2.non_controlling_interest_equity, 4_201);
    assert_eq!(v2.controlling_interest_equity, 56_802);
    assert_eq!(v2.consolidated_net_income_before_nci, 13_003);
    assert_eq!(v2.nci_net_income, 2_001);
    assert_eq!(v2.controlling_net_income, 11_002);

    // -----------------------------------------------------------------------
    // Vector 3: 80% owned subsidiary with loss
    // Ref: ASC 810-10-45-21 (losses attributed to NCI even if reducing NCI).
    // S capital = 10_000 (ctrl 8_000, NCI 2_000); S loss = -4_003
    // (-4_003 * 80% = -3_202.4 -> HalfEven -3_202; NCI share of loss = -801).
    // P NI = +3_000.
    // Hand work:
    //   Assets = 40_000 + 5_997 = 45_997; Total Equity = 45_997.
    //   NCI Equity = 2_000 - 801 = 1_199; Ctrl Equity = 45_997 - 1_199 = 44_798.
    //   Combined NI = 3_000 - 4_003 = -1_003; NCI NI = -801; Ctrl NI = -202.
    // -----------------------------------------------------------------------
    let v3 = consolidate_group(&OracleConsolidationInput {
        as_of: d(2026, 12, 31),
        accounts: standard_chart(),
        stock_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![
                    bal(1000, 40_000, 0),
                    bal(1500, 8_000, 0),
                    bal(3000, 0, 45_000),
                    bal(4000, 0, 6_000),
                    bal(5000, 3_000, 0),
                ],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![
                    bal(1000, 5_997, 0),
                    bal(3000, 0, 10_000),
                    bal(4000, 0, 2_000),
                    bal(5000, 6_003, 0),
                ],
            },
        ],
        income_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![bal(4000, 0, 6_000), bal(5000, 3_000, 0)],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![bal(4000, 0, 2_000), bal(5000, 6_003, 0)],
            },
        ],
        income_segments: vec![],
        ownership: vec![OracleOwnershipLink {
            parent_entity: 1,
            subsidiary_entity: 2,
            ownership_bps: 8_000,
            effective_from: d(2026, 1, 1),
            effective_through: None,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3000],
            nci_equity_account_id: Some(3200),
            nci_income_account_id: Some(5900),
            rounding_law: RoundingLawId::HalfEven,
            acquisition: None,
        }],
        stock_pairs: vec![],
        income_pairs: vec![],
        intercompany_accounts: vec![],
        foreign_translations: vec![],
    })
    .expect("Vector 3 80% loss");
    assert_eq!(v3.balance_sheet_residual, 0);
    assert_eq!(v3.total_assets, 45_997);
    assert_eq!(v3.total_equity, 45_997);
    assert_eq!(v3.non_controlling_interest_equity, 1_199);
    assert_eq!(v3.controlling_interest_equity, 44_798);
    assert_eq!(v3.consolidated_net_income_before_nci, -1_003);
    assert_eq!(v3.nci_net_income, -801);
    assert_eq!(v3.controlling_net_income, -202);

    // -----------------------------------------------------------------------
    // Vector 4: Mid-year ownership change (60% in H1, 80% in H2)
    // Ref: ASC 810-10-45-23.
    // H1 (Jan 1..Jun 30): 60% owned; S NI = 4_000 -> ctrl 2_400, NCI 1_600.
    // H2 (Jul 1..Dec 31): 80% owned; S NI = 6_000 -> ctrl 4_800, NCI 1_200.
    // P NI: H1 3_000 + H2 4_000 = 7_000.
    // Hand work:
    //   Combined NI = 7_000 + 4_000 + 6_000 = 17_000.
    //   NCI NI = 1_600 + 1_200 = 2_800 (differs from naive year-end 20% = 2_000!).
    //   Ctrl NI = 17_000 - 2_800 = 14_200 (= P 7_000 + H1 2_400 + H2 4_800).
    //   Year-end BS (at 80% ending ownership):
    //     Assets = 50_000 + 30_000 = 80_000; Total Equity = 80_000;
    //     Ending NCI Equity = 20% * (20_000 cap + 10_000 earnings) = 6_000;
    //     Ending Ctrl Equity = 74_000.
    // -----------------------------------------------------------------------
    let v4 = consolidate_group(&OracleConsolidationInput {
        as_of: d(2026, 12, 31),
        accounts: standard_chart(),
        stock_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![
                    bal(1000, 50_000, 0),
                    bal(1500, 16_000, 0),
                    bal(3000, 0, 59_000),
                    bal(4000, 0, 12_000),
                    bal(5000, 5_000, 0),
                ],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![
                    bal(1000, 30_000, 0),
                    bal(3000, 0, 20_000),
                    bal(4000, 0, 25_000),
                    bal(5000, 15_000, 0),
                ],
            },
        ],
        income_members: vec![],
        income_segments: vec![
            OracleIncomeSegment {
                effective_from: d(2026, 1, 1),
                effective_through: d(2026, 6, 30),
                members: vec![
                    OracleMember {
                        entity_id: 1,
                        balances: vec![bal(4000, 0, 5_000), bal(5000, 2_000, 0)],
                    },
                    OracleMember {
                        entity_id: 2,
                        balances: vec![bal(4000, 0, 10_000), bal(5000, 6_000, 0)],
                    },
                ],
                income_pairs: vec![],
            },
            OracleIncomeSegment {
                effective_from: d(2026, 7, 1),
                effective_through: d(2026, 12, 31),
                members: vec![
                    OracleMember {
                        entity_id: 1,
                        balances: vec![bal(4000, 0, 7_000), bal(5000, 3_000, 0)],
                    },
                    OracleMember {
                        entity_id: 2,
                        balances: vec![bal(4000, 0, 15_000), bal(5000, 9_000, 0)],
                    },
                ],
                income_pairs: vec![],
            },
        ],
        ownership: vec![
            OracleOwnershipLink {
                parent_entity: 1,
                subsidiary_entity: 2,
                ownership_bps: 6_000,
                effective_from: d(2026, 1, 1),
                effective_through: Some(d(2026, 6, 30)),
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3000],
                nci_equity_account_id: Some(3200),
                nci_income_account_id: Some(5900),
                rounding_law: RoundingLawId::HalfEven,
                acquisition: None,
            },
            OracleOwnershipLink {
                parent_entity: 1,
                subsidiary_entity: 2,
                ownership_bps: 8_000,
                effective_from: d(2026, 7, 1),
                effective_through: None,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3000],
                nci_equity_account_id: Some(3200),
                nci_income_account_id: Some(5900),
                rounding_law: RoundingLawId::HalfEven,
                acquisition: None,
            },
        ],
        stock_pairs: vec![],
        income_pairs: vec![],
        intercompany_accounts: vec![],
        foreign_translations: vec![],
    })
    .expect("Vector 4 mid-year ownership change");
    assert_eq!(v4.balance_sheet_residual, 0);
    assert_eq!(v4.total_assets, 80_000);
    assert_eq!(v4.total_equity, 80_000);
    assert_eq!(v4.non_controlling_interest_equity, 6_000);
    assert_eq!(v4.controlling_interest_equity, 74_000);
    assert_eq!(v4.consolidated_net_income_before_nci, 17_000);
    assert_eq!(v4.nci_net_income, 2_800);
    assert_eq!(v4.controlling_net_income, 14_200);

    // -----------------------------------------------------------------------
    // Vector 5: Foreign subsidiary (ASC 830-30 / IAS 21 current-rate method)
    // FX law id=5 (`translation_current_rate`, HalfEven id=3).
    // USD Parent owns 80% of CAD Sub.
    // Rates: historical capital 0.70 (7/10), historical dividend 0.74 (37/50),
    //   average 0.72 (18/25), closing 0.75 (3/4).
    // CAD Sub: Cash 13_000, AP 2_000, Capital 10_000, Dividends DR 1_000,
    //   Rev 3_000, Exp 1_000 (NI = CAD 2_000).
    // Hand work:
    //   Translated Assets = 9_750, Liab = 1_500 -> Net Assets = 8_250.
    //   Translated Cap = 7_000, Div = -740, NI = 1_440 -> Non-CTA Eq = 7_700.
    //   Ending CTA = 8_250 - 7_700 = 550 (= NI spread 60 + Cap spread 500 - Div spread 10).
    //   80% Consolidation:
    //     Assets = 10_000 + 9_750 = 19_750; Liab = 1_500; Total Eq = 18_250.
    //     NCI Eq = 1_400 (cap) - 148 (div) + 110 (CTA) + 288 (NI) = 1_650 (= 20% * 8_250).
    //     Ctrl Eq = 18_250 - 1_650 = 16_600.
    //     NCI NI = 288; Ctrl NI = 1_152.
    // -----------------------------------------------------------------------
    let rate_close = OracleRate {
        from_scale: 2,
        to_scale: 2,
        rate_num: 3,
        rate_den: 4,
        rounding_law: RoundingLawId::HalfEven,
    };
    let rate_avg = OracleRate {
        from_scale: 2,
        to_scale: 2,
        rate_num: 18,
        rate_den: 25,
        rounding_law: RoundingLawId::HalfEven,
    };
    let rate_hist_cap = OracleRate {
        from_scale: 2,
        to_scale: 2,
        rate_num: 7,
        rate_den: 10,
        rounding_law: RoundingLawId::HalfEven,
    };
    let rate_hist_div = OracleRate {
        from_scale: 2,
        to_scale: 2,
        rate_num: 37,
        rate_den: 50,
        rounding_law: RoundingLawId::HalfEven,
    };
    let v5 = consolidate_group(&OracleConsolidationInput {
        as_of: d(2026, 1, 31),
        accounts: standard_chart(),
        stock_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![
                    bal(1000, 10_000, 0),
                    bal(1500, 5_600, 0),
                    bal(3000, 0, 15_600),
                ],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![
                    bal(1000, 13_000, 0),
                    bal(2000, 0, 2_000),
                    bal(3000, 0, 10_000),
                    bal(3400, 1_000, 0),
                    bal(4000, 0, 3_000),
                    bal(5000, 1_000, 0),
                ],
            },
        ],
        income_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![bal(4000, 0, 3_000), bal(5000, 1_000, 0)],
            },
        ],
        income_segments: vec![],
        ownership: vec![OracleOwnershipLink {
            parent_entity: 1,
            subsidiary_entity: 2,
            ownership_bps: 8_000,
            effective_from: d(2026, 1, 1),
            effective_through: None,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3000],
            nci_equity_account_id: Some(3200),
            nci_income_account_id: Some(5900),
            rounding_law: RoundingLawId::HalfEven,
            acquisition: None,
        }],
        stock_pairs: vec![],
        income_pairs: vec![],
        intercompany_accounts: vec![],
        foreign_translations: vec![OracleForeignTranslation {
            entity_id: 2,
            retained_earnings_account_id: 3100,
            cta_account_id: 3300,
            opening: OracleTranslationOpening::default(),
            equity_layers: vec![
                OracleEquityLayer {
                    account_id: 3000,
                    net_functional: -10_000,
                    rate: rate_hist_cap,
                    is_dividend: false,
                },
                OracleEquityLayer {
                    account_id: 3400,
                    net_functional: 1_000,
                    rate: rate_hist_div,
                    is_dividend: true,
                },
            ],
            closing_rate: rate_close,
            average_rate: rate_avg,
        }],
    })
    .expect("Vector 5 foreign subsidiary");
    assert_eq!(v5.balance_sheet_residual, 0);
    assert_eq!(v5.translations.len(), 1);
    assert_eq!(v5.translations[0].translated_net_income_reporting, 1_440);
    assert_eq!(v5.translations[0].period_net_income_spread, 60);
    assert_eq!(v5.translations[0].equity_and_dividend_spread, 490);
    assert_eq!(v5.translations[0].ending_cumulative_cta_credit, 550);
    assert_eq!(v5.total_assets, 19_750);
    assert_eq!(v5.total_liabilities, 1_500);
    assert_eq!(v5.total_equity, 18_250);
    assert_eq!(v5.non_controlling_interest_equity, 1_650);
    assert_eq!(v5.controlling_interest_equity, 16_600);
    assert_eq!(v5.nci_net_income, 288);
    assert_eq!(v5.controlling_net_income, 1_152);

    // -----------------------------------------------------------------------
    // Vector 6: FX-valued intercompany pair with a difference leg
    // Ref: plan §12.3, FA-INV-13, bead `fa-r8zg.19`, FX law id=1 (`spot_close`).
    // P booked IC receivable = USD 1_004; S booked IC payable = USD 1_000;
    // difference_leg = (5300 FxDifference, +4 debit).
    // Hand work:
    //   Elimination: CR 1300 1_004, DR 2300 1_000, DR 5300 4 (balanced 1_004 == 1_004).
    //   Assets = P Cash 8_996 + S Cash 6_000 = 14_996; Liab = 0.
    //   Total Equity = P 15_000 + S 5_000 - S cap 5_000 - FX diff 4 = 14_996.
    //   Equity eliminations = -5_004.
    // -----------------------------------------------------------------------
    let v6 = consolidate_group(&OracleConsolidationInput {
        as_of: d(2026, 3, 31),
        accounts: standard_chart(),
        stock_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![
                    bal(1000, 8_996, 0),
                    bal(1300, 1_004, 0),
                    bal(1500, 5_000, 0),
                    bal(3000, 0, 15_000),
                ],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![
                    bal(1000, 6_000, 0),
                    bal(2300, 0, 1_000),
                    bal(3000, 0, 5_000),
                ],
            },
        ],
        income_members: vec![
            OracleMember {
                entity_id: 1,
                balances: vec![],
            },
            OracleMember {
                entity_id: 2,
                balances: vec![],
            },
        ],
        income_segments: vec![],
        ownership: vec![OracleOwnershipLink {
            parent_entity: 1,
            subsidiary_entity: 2,
            ownership_bps: 10_000,
            effective_from: d(2026, 1, 1),
            effective_through: None,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3000],
            nci_equity_account_id: None,
            nci_income_account_id: None,
            rounding_law: RoundingLawId::HalfEven,
            acquisition: None,
        }],
        stock_pairs: vec![OracleIntercompanyPair {
            pair_code: "IC-FX-DIFF".into(),
            kind: OraclePairKind::ReceivablePayable,
            entity_a: 1,
            account_a: 1300,
            entity_a_net: 1_004,
            entity_b: 2,
            account_b: 2300,
            entity_b_net: -1_000,
            difference_leg: Some((5300, 4)),
        }],
        income_pairs: vec![],
        intercompany_accounts: vec![],
        foreign_translations: vec![],
    })
    .expect("Vector 6 FX pair with difference leg");
    assert_eq!(v6.balance_sheet_residual, 0);
    assert_eq!(v6.total_assets, 14_996);
    assert_eq!(v6.total_liabilities, 0);
    assert_eq!(v6.total_equity, 14_996);
    assert_eq!(v6.equity_eliminations, -5_004);
    assert_eq!(v6.controlling_interest_equity, 14_996);
    assert_eq!(v6.non_controlling_interest_equity, 0);
    assert_eq!(v6.consolidated_stock_nets.get(&5300), Some(&4));
    assert!(!v6.consolidated_stock_nets.contains_key(&1300));
    assert!(!v6.consolidated_stock_nets.contains_key(&2300));
}
