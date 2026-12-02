//! Engine-independent synthetic small-importer year generator, exact integer
//! oracle, and monthly tie-out comparator (bead `fa-txgy.6`).
//!
//! This module depends on **no** FrankenAccounting engine crate (only `std` and
//! `fa-time`), obeying `fa-oracles`'s topology allowlist so no shared engine bug
//! can make a tie-out agree. Every conversion, largest-remainder allocation,
//! FIFO lot relief, realized/unrealized FX calculation, and effective-date
//! aging bucket uses its own checked `i128`/`u128` arithmetic.
//!
//! The real-engine end-to-end runner that drives `fa::Book`, `fa-canon`,
//! `fa-journal`, `fa-notary`, and `fa-verify` against this oracle lives in
//! `crates/fa/tests/small_importer_year.rs`.

use std::collections::BTreeMap;

use fa_time::DateDay;

/// Default deterministic generator seed for the synthetic 12-month importer year.
pub const DEFAULT_SEED: u64 = 0x5FA1_2026_0001;

/// Fiscal year modeled by the synthetic small-importer workload.
pub const WORKLOAD_YEAR: i32 = 2026;

/// Inclusive upper bounds for effective-date aging bands:
/// `0`, `1..=30`, `31..=60`, `61..=90`, `91+` (matching `AgingBuckets::thirty_day()`).
pub const AGING_UPPER_BOUNDS: [u32; 4] = [0, 30, 60, 90];

/// Canonical account codes shared by the scenario generator, oracle, and runner.
pub mod accounts {
    pub const USD_CASH: &str = "1000";
    pub const EUR_CASH: &str = "1010";
    pub const AR: &str = "1200";
    pub const SUPPLIER_PREPAYMENTS: &str = "1350";
    pub const EXCISE_CREDIT_RECEIVABLE: &str = "1380";
    pub const INVENTORY_LOTS: &str = "1400";
    pub const INVENTORY_IN_TRANSIT: &str = "1410";
    pub const INVENTORY_QTY_OFFSET: &str = "1490";
    pub const FOREIGN_AP: &str = "2010";
    pub const FOREIGN_AP_VALUATION: &str = "2019";
    pub const OCEAN_FREIGHT_CLEARING: &str = "2110";
    pub const INSURANCE_CLEARING: &str = "2120";
    pub const CUSTOMS_DUTY_CLEARING: &str = "2130";
    pub const BROKERAGE_CLEARING: &str = "2140";
    pub const DRAYAGE_CLEARING: &str = "2150";
    pub const PORT_FEES_CLEARING: &str = "2160";
    pub const WAREHOUSE_HANDLING_CLEARING: &str = "2170";
    pub const EXCISE_LIABILITY: &str = "2180";
    pub const ACCRUED_CLOSE_LIABILITIES: &str = "2200";
    pub const FX_CONVERSION: &str = "2991";
    pub const PAID_IN_CAPITAL: &str = "3000";
    pub const SALES_REVENUE: &str = "4000";
    pub const SALES_DEDUCTIONS: &str = "4100";
    pub const COGS: &str = "5000";
    pub const CLOSE_ACCRUAL_EXPENSE: &str = "6100";
    pub const REALIZED_FX: &str = "7091";
    pub const UNREALIZED_FX: &str = "7092";
}

/// Exact rational exchange rate `num / den` (`USD` minor units per `EUR` minor unit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RationalRate {
    pub num: u128,
    pub den: u128,
}

impl RationalRate {
    #[must_use]
    pub const fn new(num: u128, den: u128) -> Self {
        Self { num, den }
    }
}

/// SplitMix64 PRNG (pure integer, replayable by seed across targets).
#[derive(Clone, Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range_inclusive(&mut self, lo: u64, hi: u64) -> u64 {
        assert!(lo <= hi);
        let span = hi - lo + 1;
        lo + (self.next_u64() % span)
    }
}

/// Exact non-negative `round_half_even(value * num / den)` using checked `u128` arithmetic.
#[must_use]
pub fn mul_div_half_even(value: u128, num: u128, den: u128) -> u128 {
    assert!(den > 0, "denominator must be positive");
    let prod = value
        .checked_mul(num)
        .expect("oracle mul_div_half_even product overflow");
    let q = prod / den;
    let r = prod % den;
    let twice_r = r
        .checked_mul(2)
        .expect("oracle mul_div_half_even remainder overflow");
    if twice_r > den || (twice_r == den && q % 2 == 1) {
        q.checked_add(1)
            .expect("oracle mul_div_half_even round-up overflow")
    } else {
        q
    }
}

/// Signed `round_half_even(value * num / den)` symmetric around zero.
#[must_use]
pub fn mul_div_half_even_signed(value: i128, num: u128, den: u128) -> i128 {
    let mag = value.unsigned_abs();
    let rounded = mul_div_half_even(mag, num, den);
    let signed = i128::try_from(rounded).expect("oracle signed result fits i128");
    if value < 0 { -signed } else { signed }
}

/// Independent Hamilton / largest-remainder allocation of `total` across positive `weights`.
///
/// Ties in exact remainders break by lowest target index, matching exact
/// largest-remainder pro-rata allocation.
#[must_use]
pub fn allocate_largest_remainder(total: i128, weights: &[u128]) -> Vec<i128> {
    assert!(!weights.is_empty(), "weights must be non-empty");
    assert!(total >= 0, "total must be non-negative");
    let total_u = u128::try_from(total).expect("non-negative total");
    let weight_sum: u128 = weights
        .iter()
        .copied()
        .try_fold(0u128, u128::checked_add)
        .expect("weight sum overflow");
    assert!(weight_sum > 0, "weight sum must be strictly positive");

    let mut shares = Vec::with_capacity(weights.len());
    let mut remainders = Vec::with_capacity(weights.len());
    let mut allocated = 0u128;
    for (idx, &w) in weights.iter().enumerate() {
        let num = total_u
            .checked_mul(w)
            .expect("largest_remainder numerator overflow");
        let q = num / weight_sum;
        let rem = num % weight_sum;
        shares.push(q);
        remainders.push((rem, idx));
        allocated = allocated
            .checked_add(q)
            .expect("largest_remainder sum overflow");
    }
    let leftover = total_u
        .checked_sub(allocated)
        .expect("allocated cannot exceed total");
    // Sort by descending remainder, ascending index on ties.
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for &(rem, idx) in remainders
        .iter()
        .take(usize::try_from(leftover).expect("leftover fits usize"))
    {
        assert!(rem > 0 || weights[idx] > 0);
        shares[idx] = shares[idx]
            .checked_add(1)
            .expect("largest_remainder share overflow");
    }
    shares
        .into_iter()
        .map(|s| i128::try_from(s).expect("share fits i128"))
        .collect()
}

/// One synthetic lot inside an arriving container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerLotSpec {
    pub lot_code: String,
    /// Quantity in discrete cases/units (`SHARE`/unit mantissa).
    pub quantity: i128,
    /// Weight in kilograms for freight/drayage allocation.
    pub weight_kg: u128,
    /// Volume in liters for warehousing/port/excise allocation.
    pub volume_l: u128,
    /// Foreign supplier FOB price for this lot in EUR cents.
    pub fob_eur_cents: i128,
    /// Excise declaration: `Some((rate_num, rate_den, credit_eligible_qty, credit_rate_num, credit_rate_den))`
    /// or `None` for explicit zero-rated goods.
    pub excise: Option<LotExciseSpec>,
}

/// Declared excise-at-entry terms for a taxable lot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LotExciseSpec {
    /// Excise rate in USD cents per liter (`rate_num / rate_den`).
    pub rate_num: u128,
    pub rate_den: u128,
    /// Eligible quantity (liters) covered by a declared credit entitlement (`0` = no entitlement).
    pub credit_eligible_volume: u128,
    /// Credit rate in USD cents per eligible liter (`credit_rate_num / credit_rate_den`).
    pub credit_rate_num: u128,
    pub credit_rate_den: u128,
}

/// Seven declared landed-cost component inputs for one container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContainerLandedCostInputs {
    /// Ocean freight total in USD cents (allocated by weight).
    pub ocean_freight_usd: i128,
    /// Marine insurance rate (`num / den`) applied to container customs basis (allocated by value).
    pub insurance_rate_num: u128,
    pub insurance_rate_den: u128,
    /// Customs duty rate (`num / den`) applied to container customs basis (allocated by value).
    pub duty_rate_num: u128,
    pub duty_rate_den: u128,
    /// Customs brokerage flat fee in USD cents (allocated by value).
    pub brokerage_usd: i128,
    /// Drayage in USD cents (allocated by weight).
    pub drayage_usd: i128,
    /// Port fees in USD cents (allocated by volume).
    pub port_fees_usd: i128,
    /// Warehouse handling in USD cents (allocated by volume).
    pub warehouse_handling_usd: i128,
}

/// One arriving container with foreign supplier invoice, optional prepayment,
/// seven landed-cost components, and excise at entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerEvent {
    pub container_id: String,
    pub payable_id: String,
    /// Optional prepayment date & EUR cents (even months prepay 30% in advance).
    pub prepayment: Option<(DateDay, i128)>,
    pub customs_date: DateDay,
    pub recognition_date: DateDay,
    pub lots: [ContainerLotSpec; 2],
    pub landed_costs: ContainerLandedCostInputs,
}

/// One distributor sales invoice with FIFO cost-of-goods relief.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SalesInvoiceEvent {
    pub invoice_id: String,
    pub effective_date: DateDay,
    pub quantity: i128,
    pub revenue_usd_cents: i128,
}

/// One customer cash receipt with an optional typed deduction/allowance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomerReceiptEvent {
    pub receipt_id: String,
    pub invoice_id: String,
    pub effective_date: DateDay,
    /// Gross AR settled in USD cents.
    pub gross_ar_usd_cents: i128,
    /// Typed deduction/allowance in USD cents (`0` = paid in full).
    pub deduction_usd_cents: i128,
}

/// One foreign supplier wire payment settling a previously recognized EUR payable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplierSettlementEvent {
    pub settlement_id: String,
    pub payable_id: String,
    pub effective_date: DateDay,
    pub eur_cents: i128,
}

/// Monthly FX rate table (exact rationals for each purpose).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonthRates {
    pub prepay_date: DateDay,
    pub prepay_spot: RationalRate,
    pub customs_date: DateDay,
    /// Official customs rate (deliberately distinct from recognition spot rate).
    pub customs_official: RationalRate,
    pub recognition_date: DateDay,
    pub recognition_spot: RationalRate,
    pub settlement_date: DateDay,
    pub settlement_rate: RationalRate,
    pub month_end: DateDay,
    pub period_close: RationalRate,
}

/// Complete event bundle for one calendar month (`1..=12`) of the workload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImporterMonthSpec {
    pub month: u8,
    pub period_code: String,
    pub month_end: DateDay,
    pub rates: MonthRates,
    pub container: ContainerEvent,
    pub invoices: Vec<SalesInvoiceEvent>,
    pub receipts: Vec<CustomerReceiptEvent>,
    pub settlement: Option<SupplierSettlementEvent>,
    /// Reviewed close accrual drafted by preparer and approved by second approver.
    pub close_accrual_usd_cents: i128,
}

/// Complete synthetic 12-month small-importer workload scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmallImporterScenario {
    pub seed: u64,
    pub year: i32,
    pub opening_date: DateDay,
    pub opening_usd_cash_cents: i128,
    pub opening_eur_cash_cents: i128,
    pub opening_eur_spot: RationalRate,
    pub months: Vec<ImporterMonthSpec>,
}

impl SmallImporterScenario {
    /// Deterministic count of business entries scheduled across the 12-month year
    /// (opening + container prepayments/recognitions/lots/excise + invoices +
    /// receipts + settlements + revaluations + monthly close accruals).
    #[must_use]
    pub fn expected_business_event_count(&self) -> usize {
        // 2 opening entries + per-month events
        let mut count = 2usize;
        for m in &self.months {
            if m.container.prepayment.is_some() {
                count += 1;
            }
            // recognition + 2 capitalized lot acquisitions + 1 excise credit/liability entry (if any)
            count += 3;
            if m.container.lots.iter().any(|l| l.excise.is_some()) {
                count += 1;
            }
            count += m.invoices.len();
            count += m.receipts.len();
            if m.settlement.is_some() {
                count += 1;
            }
            // period-end revaluation (when delta != 0) + reviewed close accrual
            count += 2;
        }
        count
    }
}

fn month_end_day(year: i32, month: u8) -> DateDay {
    let last_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => unreachable!("month must be 1..=12"),
    };
    DateDay::from_ymd(year, month, last_day).expect("valid month end")
}

/// Generate a deterministic 12-month synthetic small-importer workload from `seed`.
#[must_use]
pub fn generate_small_importer_year(seed: u64) -> SmallImporterScenario {
    let mut rng = SplitMix64::new(seed);
    let year = WORKLOAD_YEAR;
    let opening_date = DateDay::from_ymd(year, 1, 1).expect("valid opening date");
    let opening_usd_cash_cents = 50_000_000; // $500,000.00
    let opening_eur_cash_cents = 10_000_000; // EUR 100,000.00
    let opening_eur_spot = RationalRate::new(1080, 1000); // 1.080 USD/EUR

    let mut months = Vec::with_capacity(12);
    let mut open_invoices: Vec<(String, i128, u8)> = Vec::new();
    let mut open_payables: Vec<(String, i128)> = Vec::new();
    let mut available_qty: i128 = 0;

    for month in 1u8..=12 {
        let period_code = format!("FY{year}-P{month:02}");
        let prepay_date = DateDay::from_ymd(year, month, 3).expect("valid day");
        let customs_date = DateDay::from_ymd(year, month, 5).expect("valid day");
        let recognition_date = DateDay::from_ymd(year, month, 6).expect("valid day");
        let inv1_date = DateDay::from_ymd(year, month, 12).expect("valid day");
        let rcpt1_date = DateDay::from_ymd(year, month, 15).expect("valid day");
        let settle_date = DateDay::from_ymd(year, month, 18).expect("valid day");
        let inv2_date = DateDay::from_ymd(year, month, 22).expect("valid day");
        let rcpt2_date = DateDay::from_ymd(year, month, 25).expect("valid day");
        let month_end = month_end_day(year, month);

        // Deterministic USD/EUR rates in thousandths (1.050 .. 1.180), deliberately
        // distinct across prepay, customs, recognition, settlement, and month-end close.
        let base_milli = 1060u128 + u128::from(month) * 6 + u128::from(rng.range_inclusive(0, 15));
        let prepay_spot = RationalRate::new(base_milli - 12, 1000);
        let customs_official = RationalRate::new(base_milli + 37, 1000);
        let recognition_spot = RationalRate::new(base_milli, 1000);
        let settlement_rate =
            RationalRate::new(base_milli + u128::from(rng.range_inclusive(5, 22)), 1000);
        // Ensure month-end period_close differs from recognition_spot so revaluation is non-trivial.
        let close_offset = if month % 2 == 0 { 19u128 } else { 11u128 };
        let period_close = RationalRate::new(base_milli + close_offset, 1000);

        let qty_a = i128::from(rng.range_inclusive(45, 70));
        let qty_b = i128::from(rng.range_inclusive(35, 60));
        let fob_a_eur = qty_a * i128::from(rng.range_inclusive(4_200, 5_100)); // EUR 42-51/case
        let fob_b_eur = qty_b * i128::from(rng.range_inclusive(2_400, 3_100)); // EUR 24-31/case
        let total_fob_eur = fob_a_eur + fob_b_eur;

        // Even months prepay 30% of the EUR invoice on day 3 at prepay_spot;
        // odd months are 100% unpaid EUR payables recognized at recognition_spot.
        let prepayment = if month % 2 == 0 {
            let prepay_eur = (total_fob_eur * 30) / 100;
            Some((prepay_date, prepay_eur))
        } else {
            None
        };
        let unpaid_eur = total_fob_eur - prepayment.map_or(0, |(_, amt)| amt);
        let payable_id = format!("AP-M{month:02}");
        open_payables.push((payable_id.clone(), unpaid_eur));

        let vol_a = u128::try_from(qty_a).expect("qty_a > 0") * 9; // 9 L/case
        let vol_b = u128::try_from(qty_b).expect("qty_b > 0") * 9;
        let wt_a = u128::try_from(qty_a).expect("qty_a > 0") * 14; // 14 kg/case
        let wt_b = u128::try_from(qty_b).expect("qty_b > 0") * 11; // 11 kg/case

        let lot_a = ContainerLotSpec {
            lot_code: format!("LOT-M{month:02}-A"),
            quantity: qty_a,
            weight_kg: wt_a,
            volume_l: vol_a,
            fob_eur_cents: fob_a_eur,
            excise: Some(LotExciseSpec {
                // $1.35/L gross excise, 40% of volume eligible for $0.50/L credit entitlement
                rate_num: 135,
                rate_den: 1,
                credit_eligible_volume: (vol_a * 40) / 100,
                credit_rate_num: 50,
                credit_rate_den: 1,
            }),
        };
        let lot_b = ContainerLotSpec {
            lot_code: format!("LOT-M{month:02}-B"),
            quantity: qty_b,
            weight_kg: wt_b,
            volume_l: vol_b,
            fob_eur_cents: fob_b_eur,
            excise: None, // explicit zero-rated goods
        };
        available_qty += qty_a + qty_b;

        let landed_costs = ContainerLandedCostInputs {
            ocean_freight_usd: i128::from(rng.range_inclusive(180_000, 260_000)),
            insurance_rate_num: 15, // 1.5%
            insurance_rate_den: 1_000,
            duty_rate_num: 65, // 6.5%
            duty_rate_den: 1_000,
            brokerage_usd: 35_000,
            drayage_usd: i128::from(rng.range_inclusive(45_000, 68_000)),
            port_fees_usd: i128::from(rng.range_inclusive(22_000, 34_000)),
            warehouse_handling_usd: i128::from(rng.range_inclusive(28_000, 42_000)),
        };

        // Two distributor invoices per month relieving FIFO lots (spanning container boundaries).
        let sale1_qty = (available_qty * 35 / 100).clamp(15, available_qty - 15);
        available_qty -= sale1_qty;
        let sale2_qty = (available_qty * 40 / 100).clamp(15, available_qty - 10);
        available_qty -= sale2_qty;

        let price1 = i128::from(rng.range_inclusive(9_800, 11_500));
        let price2 = i128::from(rng.range_inclusive(9_200, 10_900));
        let inv1_id = format!("INV-M{month:02}-1");
        let inv2_id = format!("INV-M{month:02}-2");
        let inv1_rev = sale1_qty * price1;
        let inv2_rev = sale2_qty * price2;

        let invoices = vec![
            SalesInvoiceEvent {
                invoice_id: inv1_id.clone(),
                effective_date: inv1_date,
                quantity: sale1_qty,
                revenue_usd_cents: inv1_rev,
            },
            SalesInvoiceEvent {
                invoice_id: inv2_id.clone(),
                effective_date: inv2_date,
                quantity: sale2_qty,
                revenue_usd_cents: inv2_rev,
            },
        ];
        open_invoices.push((inv1_id, inv1_rev, month));
        open_invoices.push((inv2_id, inv2_rev, month));

        // Customer receipts: collect earlier invoices with typed deductions, deliberately
        // keeping newer invoices open across month-ends so AR aging spans multiple bands.
        let mut receipts = Vec::new();
        if month >= 2 && !open_invoices.is_empty() {
            let (target_inv, gross, _) = open_invoices.remove(0);
            let deduction = (gross * 2) / 100; // 2% promotional / short-pay allowance
            receipts.push(CustomerReceiptEvent {
                receipt_id: format!("RCPT-M{month:02}-1"),
                invoice_id: target_inv,
                effective_date: rcpt1_date,
                gross_ar_usd_cents: gross,
                deduction_usd_cents: deduction,
            });
        }
        if month >= 4 && open_invoices.len() >= 3 {
            let (target_inv, gross, _) = open_invoices.remove(0);
            // Zero deduction on second receipt to exercise both exact and deducted paths.
            receipts.push(CustomerReceiptEvent {
                receipt_id: format!("RCPT-M{month:02}-2"),
                invoice_id: target_inv,
                effective_date: rcpt2_date,
                gross_ar_usd_cents: gross,
                deduction_usd_cents: 0,
            });
        }

        // Foreign supplier settlement: from month 2 onward, settle the oldest open EUR payable,
        // keeping at least 1-2 open EUR payables across every month-end for AP aging & revaluation.
        let settlement = if month >= 2 && open_payables.len() >= 2 {
            let (target_ap, eur_amt) = open_payables.remove(0);
            Some(SupplierSettlementEvent {
                settlement_id: format!("WIRE-M{month:02}"),
                payable_id: target_ap,
                effective_date: settle_date,
                eur_cents: eur_amt,
            })
        } else {
            None
        };

        let close_accrual_usd_cents = 25_000 + i128::from(month) * 1_500;

        months.push(ImporterMonthSpec {
            month,
            period_code,
            month_end,
            rates: MonthRates {
                prepay_date,
                prepay_spot,
                customs_date,
                customs_official,
                recognition_date,
                recognition_spot,
                settlement_date: settle_date,
                settlement_rate,
                month_end,
                period_close,
            },
            container: ContainerEvent {
                container_id: format!("CONT-2026-{month:02}"),
                payable_id,
                prepayment,
                customs_date,
                recognition_date,
                lots: [lot_a, lot_b],
                landed_costs,
            },
            invoices,
            receipts,
            settlement,
            close_accrual_usd_cents,
        });
    }

    SmallImporterScenario {
        seed,
        year,
        opening_date,
        opening_usd_cash_cents,
        opening_eur_cash_cents,
        opening_eur_spot,
        months,
    }
}

/// One lot's expected or observed state at a month-end cutoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LotBalanceSnapshot {
    pub lot_code: String,
    pub effective_date: DateDay,
    pub original_qty: i128,
    pub relieved_qty: i128,
    pub open_qty: i128,
    pub original_cost: i128,
    pub relieved_cost: i128,
    pub open_cost: i128,
}

/// Effective-date aging band totals (`0`, `1..=30`, `31..=60`, `61..=90`, `91+`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgingBandSnapshot {
    pub debits: i128,
    pub credits: i128,
    pub item_count: u64,
}

/// Complete aging schedule for one account (`1200 AR` in USD or `2010 Foreign AP` in EUR).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgingSnapshot {
    pub bands: [AgingBandSnapshot; 5],
    pub total_debits: i128,
    pub total_credits: i128,
    pub total_items: u64,
}

impl Default for AgingSnapshot {
    fn default() -> Self {
        Self {
            bands: core::array::from_fn(|_| AgingBandSnapshot::default()),
            total_debits: 0,
            total_credits: 0,
            total_items: 0,
        }
    }
}

/// Complete month-end financial snapshot produced by the independent oracle OR
/// read back from the real FA engine for tie-out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonthSnapshot {
    pub month: u8,
    pub period_code: String,
    pub month_end: DateDay,
    /// Cumulative signed native USD trial balance (`debits - credits`) per account code,
    /// where `2991 FX Conversion` holds the USD counter-balance of EUR accounts
    /// (matching `Book::balance_as_of` native USD cells directly).
    pub native_usd_tb: BTreeMap<String, i128>,
    /// Cumulative signed functional USD balances (`debits - credits`) per account code,
    /// attributing each foreign-currency leg's carrying USD directly to its account
    /// so `2991 FX Conversion` nets to zero.
    pub functional_tb: BTreeMap<String, i128>,
    /// Cumulative signed EUR native balances (`debits - credits`) per account code.
    pub eur_tb: BTreeMap<String, i128>,
    /// Cumulative signed quantity balances (`debits - credits`) per account code.
    pub qty_tb: BTreeMap<String, i128>,
    /// All lots acquired through `month_end`, sorted by `(effective_date, lot_code)`.
    pub lots: Vec<LotBalanceSnapshot>,
    /// Effective-date aging of open USD receivables (`1200 AR`) as of `month_end`.
    pub ar_aging: AgingSnapshot,
    /// Effective-date aging of open EUR payables (`2010 Foreign AP`) as of `month_end`.
    pub ap_aging: AgingSnapshot,
    /// USD bank statement lines expected for month `m` (signed: positive inflow, negative outflow).
    pub bank_lines_usd: Vec<(DateDay, i128, String)>,
}

/// Per-container exact oracle outputs (useful both for internal verification and
/// for verifying customs vs recognition separation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleContainerOutcome {
    pub container_id: String,
    pub customs_basis_usd: i128,
    pub recognized_purchase_usd: i128,
    pub lot_capitalized_usd: [i128; 2],
    pub gross_excise_usd: i128,
    pub excise_credit_usd: i128,
    pub net_excise_usd: i128,
}

/// Complete 12-month output of the independent oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleYearSummary {
    pub seed: u64,
    pub months: Vec<MonthSnapshot>,
    pub containers: Vec<OracleContainerOutcome>,
}

/// One exact, unabsorbed tie-out discrepancy between oracle and observed book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieOutVariance {
    pub month: u8,
    pub period_code: String,
    pub category: String,
    pub key: String,
    pub expected: i128,
    pub actual: i128,
}

/// Full 12-month tie-out verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieOutReport {
    pub months_checked: usize,
    pub variances: Vec<TieOutVariance>,
}

impl TieOutReport {
    #[must_use]
    pub fn is_exact(&self) -> bool {
        self.months_checked == 12 && self.variances.is_empty()
    }

    #[must_use]
    pub fn variances_in_month(&self, month: u8) -> Vec<&TieOutVariance> {
        self.variances.iter().filter(|v| v.month == month).collect()
    }
}

fn add_balance(map: &mut BTreeMap<String, i128>, account: &str, delta: i128) {
    if delta == 0 {
        return;
    }
    let entry = map.entry(account.to_owned()).or_insert(0);
    *entry = entry.checked_add(delta).expect("oracle balance overflow");
    if *entry == 0 {
        map.remove(account);
    }
}

fn aging_band_index(effective_date: DateDay, as_of: DateDay) -> usize {
    assert!(
        effective_date.0 <= as_of.0,
        "open item effective_date must be <= as_of"
    );
    let age = u64::try_from(as_of.0 - effective_date.0).expect("non-negative age");
    AGING_UPPER_BOUNDS.partition_point(|&upper| u64::from(upper) < age)
}

#[derive(Clone, Debug)]
struct OracleOpenAr {
    effective_date: DateDay,
    open_usd: i128,
}

#[derive(Clone, Debug)]
struct OracleOpenAp {
    effective_date: DateDay,
    open_eur: i128,
    carrying_usd: i128,
    /// Accumulated credit-positive unrealized valuation adjustment on `2019 Foreign AP Valuation`.
    valuation_usd: i128,
}

/// Evaluate the entire 12-month scenario strictly inside the independent integer
/// oracle (zero FA engine calls).
#[must_use]
pub fn evaluate_independent_oracle(scenario: &SmallImporterScenario) -> OracleYearSummary {
    let mut native_usd_tb: BTreeMap<String, i128> = BTreeMap::new();
    let mut functional_tb: BTreeMap<String, i128> = BTreeMap::new();
    let mut eur_tb: BTreeMap<String, i128> = BTreeMap::new();
    let mut qty_tb: BTreeMap<String, i128> = BTreeMap::new();

    // Opening balances (2026-01-01):
    // 1. USD capital injection
    add_balance(
        &mut native_usd_tb,
        accounts::USD_CASH,
        scenario.opening_usd_cash_cents,
    );
    add_balance(
        &mut native_usd_tb,
        accounts::PAID_IN_CAPITAL,
        -scenario.opening_usd_cash_cents,
    );
    add_balance(
        &mut functional_tb,
        accounts::USD_CASH,
        scenario.opening_usd_cash_cents,
    );
    add_balance(
        &mut functional_tb,
        accounts::PAID_IN_CAPITAL,
        -scenario.opening_usd_cash_cents,
    );
    // 2. EUR cash treasury funding at opening SpotClose rate
    let opening_eur_usd = i128::try_from(mul_div_half_even(
        u128::try_from(scenario.opening_eur_cash_cents).expect("positive EUR"),
        scenario.opening_eur_spot.num,
        scenario.opening_eur_spot.den,
    ))
    .expect("fits i128");
    add_balance(
        &mut eur_tb,
        accounts::EUR_CASH,
        scenario.opening_eur_cash_cents,
    );
    add_balance(
        &mut eur_tb,
        accounts::FX_CONVERSION,
        -scenario.opening_eur_cash_cents,
    );
    add_balance(&mut native_usd_tb, accounts::FX_CONVERSION, opening_eur_usd);
    add_balance(
        &mut native_usd_tb,
        accounts::PAID_IN_CAPITAL,
        -opening_eur_usd,
    );
    add_balance(&mut functional_tb, accounts::EUR_CASH, opening_eur_usd);
    add_balance(
        &mut functional_tb,
        accounts::PAID_IN_CAPITAL,
        -opening_eur_usd,
    );
    // Note: FX_CONVERSION nets to 0 in functional USD (+opening_eur_usd - opening_eur_usd = 0).

    let mut lots: Vec<LotBalanceSnapshot> = Vec::new();
    let mut open_ar: BTreeMap<String, OracleOpenAr> = BTreeMap::new();
    let mut open_ap: BTreeMap<String, OracleOpenAp> = BTreeMap::new();

    let mut month_snapshots = Vec::with_capacity(scenario.months.len());
    let mut container_outcomes = Vec::with_capacity(scenario.months.len());

    for m in &scenario.months {
        let mut bank_lines_usd: Vec<(DateDay, i128, String)> = Vec::new();
        if m.month == 1 {
            bank_lines_usd.push((
                scenario.opening_date,
                scenario.opening_usd_cash_cents,
                "OPENING-CAPITAL".into(),
            ));
        }

        // --- 1. Foreign Purchase Prepayment (if even month) & Recognition ---
        let c = &m.container;
        let total_fob_eur = c.lots[0].fob_eur_cents + c.lots[1].fob_eur_cents;
        let (prepaid_eur, prepaid_usd) = if let Some((_pdate, eur_amt)) = c.prepayment {
            let usd = i128::try_from(mul_div_half_even(
                u128::try_from(eur_amt).expect("positive"),
                m.rates.prepay_spot.num,
                m.rates.prepay_spot.den,
            ))
            .expect("fits i128");
            // DR 1350 Prepayments (USD) / CR 2991 Conv (USD); DR 2991 Conv (EUR) / CR 1010 EUR Cash (EUR)
            add_balance(&mut native_usd_tb, accounts::SUPPLIER_PREPAYMENTS, usd);
            add_balance(&mut native_usd_tb, accounts::FX_CONVERSION, -usd);
            add_balance(&mut functional_tb, accounts::SUPPLIER_PREPAYMENTS, usd);
            add_balance(&mut functional_tb, accounts::EUR_CASH, -usd);
            add_balance(&mut eur_tb, accounts::FX_CONVERSION, eur_amt);
            add_balance(&mut eur_tb, accounts::EUR_CASH, -eur_amt);
            (eur_amt, usd)
        } else {
            (0, 0)
        };

        let unpaid_eur = total_fob_eur - prepaid_eur;
        let unpaid_usd = i128::try_from(mul_div_half_even(
            u128::try_from(unpaid_eur).expect("positive"),
            m.rates.recognition_spot.num,
            m.rates.recognition_spot.den,
        ))
        .expect("fits i128");
        let recognized_purchase_usd = prepaid_usd + unpaid_usd;

        // DR 1410 Inventory-in-Transit (recognized_purchase_usd)
        // CR 1350 Prepayments (prepaid_usd)
        // CR 2991 FX Conversion (unpaid_usd) + DR 2991 FX Conversion (unpaid_eur) + CR 2010 Foreign AP (unpaid_eur)
        add_balance(
            &mut native_usd_tb,
            accounts::INVENTORY_IN_TRANSIT,
            recognized_purchase_usd,
        );
        add_balance(
            &mut native_usd_tb,
            accounts::SUPPLIER_PREPAYMENTS,
            -prepaid_usd,
        );
        add_balance(&mut native_usd_tb, accounts::FX_CONVERSION, -unpaid_usd);
        add_balance(
            &mut functional_tb,
            accounts::INVENTORY_IN_TRANSIT,
            recognized_purchase_usd,
        );
        add_balance(
            &mut functional_tb,
            accounts::SUPPLIER_PREPAYMENTS,
            -prepaid_usd,
        );
        add_balance(&mut functional_tb, accounts::FOREIGN_AP, -unpaid_usd);
        add_balance(&mut eur_tb, accounts::FX_CONVERSION, unpaid_eur);
        add_balance(&mut eur_tb, accounts::FOREIGN_AP, -unpaid_eur);

        open_ap.insert(
            c.payable_id.clone(),
            OracleOpenAp {
                effective_date: c.recognition_date,
                open_eur: unpaid_eur,
                carrying_usd: unpaid_usd,
                valuation_usd: 0,
            },
        );

        // --- 2. Customs Basis (official rate on customs_date; NEVER book carrying value) ---
        let customs_basis_usd = i128::try_from(mul_div_half_even(
            u128::try_from(total_fob_eur).expect("positive"),
            m.rates.customs_official.num,
            m.rates.customs_official.den,
        ))
        .expect("fits i128");
        // Split recognized purchase USD across the two lots pro-rata by their EUR FOB values
        // (and split customs FOB values by the same EUR FOB weights for duty/insurance/brokerage).
        let fob_weights = [
            u128::try_from(c.lots[0].fob_eur_cents).expect("positive"),
            u128::try_from(c.lots[1].fob_eur_cents).expect("positive"),
        ];
        let lot_purchase_usd = allocate_largest_remainder(recognized_purchase_usd, &fob_weights);
        let lot_customs_fob_usd = allocate_largest_remainder(customs_basis_usd, &fob_weights);
        let value_weights = [
            u128::try_from(lot_customs_fob_usd[0]).expect("positive"),
            u128::try_from(lot_customs_fob_usd[1]).expect("positive"),
        ];
        let weight_weights = [c.lots[0].weight_kg, c.lots[1].weight_kg];
        let qty_weights = [
            u128::try_from(c.lots[0].quantity).expect("positive"),
            u128::try_from(c.lots[1].quantity).expect("positive"),
        ];

        // --- 3. Seven Landed-Cost Components ---
        let lc = &c.landed_costs;
        let insurance_usd = i128::try_from(mul_div_half_even(
            u128::try_from(customs_basis_usd).expect("positive"),
            lc.insurance_rate_num,
            lc.insurance_rate_den,
        ))
        .expect("fits i128");
        let duty_usd = i128::try_from(mul_div_half_even(
            u128::try_from(customs_basis_usd).expect("positive"),
            lc.duty_rate_num,
            lc.duty_rate_den,
        ))
        .expect("fits i128");

        let comp_allocs: [(&str, Vec<i128>); 7] = [
            (
                accounts::OCEAN_FREIGHT_CLEARING,
                allocate_largest_remainder(lc.ocean_freight_usd, &weight_weights),
            ),
            (
                accounts::INSURANCE_CLEARING,
                allocate_largest_remainder(insurance_usd, &value_weights),
            ),
            (
                accounts::CUSTOMS_DUTY_CLEARING,
                allocate_largest_remainder(duty_usd, &value_weights),
            ),
            (
                accounts::BROKERAGE_CLEARING,
                allocate_largest_remainder(lc.brokerage_usd, &value_weights),
            ),
            (
                accounts::DRAYAGE_CLEARING,
                allocate_largest_remainder(lc.drayage_usd, &weight_weights),
            ),
            (
                accounts::PORT_FEES_CLEARING,
                allocate_largest_remainder(lc.port_fees_usd, &qty_weights),
            ),
            (
                accounts::WAREHOUSE_HANDLING_CLEARING,
                allocate_largest_remainder(lc.warehouse_handling_usd, &qty_weights),
            ),
        ];

        // --- 4. Excise at Entry (capitalized net cost onto lot + credit receivable) ---
        let mut lot_net_excise = [0i128; 2];
        let mut total_gross_excise = 0i128;
        let mut total_excise_credit = 0i128;
        for (i, lot) in c.lots.iter().enumerate() {
            if let Some(ex) = lot.excise {
                let gross =
                    i128::try_from(mul_div_half_even(lot.volume_l, ex.rate_num, ex.rate_den))
                        .expect("fits i128");
                let credit = if ex.credit_eligible_volume > 0 {
                    i128::try_from(mul_div_half_even(
                        ex.credit_eligible_volume,
                        ex.credit_rate_num,
                        ex.credit_rate_den,
                    ))
                    .expect("fits i128")
                } else {
                    0
                };
                let net = gross - credit;
                lot_net_excise[i] = net;
                total_gross_excise += gross;
                total_excise_credit += credit;
            }
        }
        if total_excise_credit > 0 {
            add_balance(
                &mut native_usd_tb,
                accounts::EXCISE_CREDIT_RECEIVABLE,
                total_excise_credit,
            );
            add_balance(
                &mut native_usd_tb,
                accounts::EXCISE_LIABILITY,
                -total_excise_credit,
            );
            add_balance(
                &mut functional_tb,
                accounts::EXCISE_CREDIT_RECEIVABLE,
                total_excise_credit,
            );
            add_balance(
                &mut functional_tb,
                accounts::EXCISE_LIABILITY,
                -total_excise_credit,
            );
        }

        // --- 5. Capitalize Each Lot onto 1400 Inventory Lots ---
        let mut lot_cap_totals = [0i128; 2];
        for (i, lot) in c.lots.iter().enumerate() {
            let mut total_cap = lot_purchase_usd[i];
            add_balance(
                &mut native_usd_tb,
                accounts::INVENTORY_IN_TRANSIT,
                -lot_purchase_usd[i],
            );
            add_balance(
                &mut functional_tb,
                accounts::INVENTORY_IN_TRANSIT,
                -lot_purchase_usd[i],
            );
            for (clearing_acct, alloc) in &comp_allocs {
                total_cap += alloc[i];
                add_balance(&mut native_usd_tb, clearing_acct, -alloc[i]);
                add_balance(&mut functional_tb, clearing_acct, -alloc[i]);
            }
            if lot_net_excise[i] > 0 {
                total_cap += lot_net_excise[i];
                add_balance(
                    &mut native_usd_tb,
                    accounts::EXCISE_LIABILITY,
                    -lot_net_excise[i],
                );
                add_balance(
                    &mut functional_tb,
                    accounts::EXCISE_LIABILITY,
                    -lot_net_excise[i],
                );
            }
            add_balance(&mut native_usd_tb, accounts::INVENTORY_LOTS, total_cap);
            add_balance(&mut functional_tb, accounts::INVENTORY_LOTS, total_cap);
            add_balance(&mut qty_tb, accounts::INVENTORY_LOTS, lot.quantity);
            add_balance(&mut qty_tb, accounts::INVENTORY_QTY_OFFSET, -lot.quantity);

            lot_cap_totals[i] = total_cap;
            lots.push(LotBalanceSnapshot {
                lot_code: lot.lot_code.clone(),
                effective_date: c.recognition_date,
                original_qty: lot.quantity,
                relieved_qty: 0,
                open_qty: lot.quantity,
                original_cost: total_cap,
                relieved_cost: 0,
                open_cost: total_cap,
            });
        }

        container_outcomes.push(OracleContainerOutcome {
            container_id: c.container_id.clone(),
            customs_basis_usd,
            recognized_purchase_usd,
            lot_capitalized_usd: lot_cap_totals,
            gross_excise_usd: total_gross_excise,
            excise_credit_usd: total_excise_credit,
            net_excise_usd: total_gross_excise - total_excise_credit,
        });

        // --- 6. Distributor Sales Invoices with FIFO COGS Relief ---
        for inv in &m.invoices {
            // Revenue + AR
            add_balance(&mut native_usd_tb, accounts::AR, inv.revenue_usd_cents);
            add_balance(
                &mut native_usd_tb,
                accounts::SALES_REVENUE,
                -inv.revenue_usd_cents,
            );
            add_balance(&mut functional_tb, accounts::AR, inv.revenue_usd_cents);
            add_balance(
                &mut functional_tb,
                accounts::SALES_REVENUE,
                -inv.revenue_usd_cents,
            );
            open_ar.insert(
                inv.invoice_id.clone(),
                OracleOpenAr {
                    effective_date: inv.effective_date,
                    open_usd: inv.revenue_usd_cents,
                },
            );

            // FIFO lot relief over open lots in chronological creation order.
            let mut rem_qty = inv.quantity;
            let mut cogs_usd = 0i128;
            for lot in &mut lots {
                if rem_qty == 0 {
                    break;
                }
                if lot.open_qty == 0 {
                    continue;
                }
                let take_qty = rem_qty.min(lot.open_qty);
                let take_cost = if take_qty == lot.open_qty {
                    lot.open_cost
                } else {
                    i128::try_from(mul_div_half_even(
                        u128::try_from(lot.open_cost).expect("positive"),
                        u128::try_from(take_qty).expect("positive"),
                        u128::try_from(lot.open_qty).expect("positive"),
                    ))
                    .expect("fits i128")
                };
                lot.relieved_qty += take_qty;
                lot.open_qty -= take_qty;
                lot.relieved_cost += take_cost;
                lot.open_cost -= take_cost;
                rem_qty -= take_qty;
                cogs_usd += take_cost;
            }
            assert_eq!(rem_qty, 0, "insufficient open lot inventory in oracle");
            add_balance(&mut native_usd_tb, accounts::COGS, cogs_usd);
            add_balance(&mut native_usd_tb, accounts::INVENTORY_LOTS, -cogs_usd);
            add_balance(&mut functional_tb, accounts::COGS, cogs_usd);
            add_balance(&mut functional_tb, accounts::INVENTORY_LOTS, -cogs_usd);
            add_balance(&mut qty_tb, accounts::INVENTORY_QTY_OFFSET, inv.quantity);
            add_balance(&mut qty_tb, accounts::INVENTORY_LOTS, -inv.quantity);
        }

        // --- 7. Customer Receipts with Typed Deductions ---
        for rcpt in &m.receipts {
            let cash_in = rcpt.gross_ar_usd_cents - rcpt.deduction_usd_cents;
            add_balance(&mut native_usd_tb, accounts::USD_CASH, cash_in);
            add_balance(
                &mut native_usd_tb,
                accounts::SALES_DEDUCTIONS,
                rcpt.deduction_usd_cents,
            );
            add_balance(&mut native_usd_tb, accounts::AR, -rcpt.gross_ar_usd_cents);
            add_balance(&mut functional_tb, accounts::USD_CASH, cash_in);
            add_balance(
                &mut functional_tb,
                accounts::SALES_DEDUCTIONS,
                rcpt.deduction_usd_cents,
            );
            add_balance(&mut functional_tb, accounts::AR, -rcpt.gross_ar_usd_cents);
            bank_lines_usd.push((rcpt.effective_date, cash_in, rcpt.receipt_id.clone()));

            let ar_item = open_ar
                .get_mut(&rcpt.invoice_id)
                .expect("receipt must target open AR invoice");
            ar_item.open_usd -= rcpt.gross_ar_usd_cents;
            assert!(ar_item.open_usd >= 0);
            if ar_item.open_usd == 0 {
                open_ar.remove(&rcpt.invoice_id);
            }
        }

        // --- 8. Foreign Supplier Wire Settlement (Realized FX, Leaves Lots Untouched) ---
        if let Some(settle) = &m.settlement {
            let ap_item = open_ap
                .remove(&settle.payable_id)
                .expect("settlement must target open AP");
            assert_eq!(ap_item.open_eur, settle.eur_cents);
            let settlement_usd = i128::try_from(mul_div_half_even(
                u128::try_from(settle.eur_cents).expect("positive"),
                m.rates.settlement_rate.num,
                m.rates.settlement_rate.den,
            ))
            .expect("fits i128");
            // Liability debit removes carrying_usd; USD cash credit pays settlement_usd;
            // Realized FX absorbs (settlement_usd - carrying_usd) (positive = FX loss debit).
            // Allocated valuation relief (`SettlementAllocatedCarrying`) recycles the settled
            // item's accumulated valuation adjustment between `2019 Foreign AP Valuation` and
            // `7092 Unrealized FX`.
            let fx_diff = settlement_usd - ap_item.carrying_usd;
            add_balance(
                &mut native_usd_tb,
                accounts::FX_CONVERSION,
                ap_item.carrying_usd,
            );
            add_balance(&mut native_usd_tb, accounts::USD_CASH, -settlement_usd);
            add_balance(&mut native_usd_tb, accounts::REALIZED_FX, fx_diff);
            add_balance(
                &mut functional_tb,
                accounts::FOREIGN_AP,
                ap_item.carrying_usd,
            );
            add_balance(&mut functional_tb, accounts::USD_CASH, -settlement_usd);
            add_balance(&mut functional_tb, accounts::REALIZED_FX, fx_diff);
            if ap_item.valuation_usd != 0 {
                add_balance(
                    &mut native_usd_tb,
                    accounts::FOREIGN_AP_VALUATION,
                    ap_item.valuation_usd,
                );
                add_balance(
                    &mut native_usd_tb,
                    accounts::UNREALIZED_FX,
                    -ap_item.valuation_usd,
                );
                add_balance(
                    &mut functional_tb,
                    accounts::FOREIGN_AP_VALUATION,
                    ap_item.valuation_usd,
                );
                add_balance(
                    &mut functional_tb,
                    accounts::UNREALIZED_FX,
                    -ap_item.valuation_usd,
                );
            }
            add_balance(&mut eur_tb, accounts::FOREIGN_AP, settle.eur_cents);
            add_balance(&mut eur_tb, accounts::FX_CONVERSION, -settle.eur_cents);

            bank_lines_usd.push((
                settle.effective_date,
                -settlement_usd,
                settle.settlement_id.clone(),
            ));
        }

        // --- 9. Period-End Item Revaluation of Open Foreign AP Only (Never Inventory Lots!) ---
        if !open_ap.is_empty() {
            let total_open_eur: u128 = open_ap
                .values()
                .map(|item| u128::try_from(item.open_eur).expect("positive"))
                .sum();
            let target_base_mag = i128::try_from(mul_div_half_even(
                total_open_eur,
                m.rates.period_close.num,
                m.rates.period_close.den,
            ))
            .expect("fits i128");
            let weights: Vec<u128> = open_ap
                .values()
                .map(|item| u128::try_from(item.open_eur).expect("positive"))
                .collect();
            let shares = allocate_largest_remainder(target_base_mag, &weights);
            for (item, target_share) in open_ap.values_mut().zip(shares) {
                let current_carrying = item.carrying_usd + item.valuation_usd;
                let item_delta = target_share - current_carrying;
                if item_delta != 0 {
                    // Positive item_delta => credit liability valuation (`-item_delta`),
                    // debit unrealized FX (`+item_delta`).
                    add_balance(
                        &mut native_usd_tb,
                        accounts::FOREIGN_AP_VALUATION,
                        -item_delta,
                    );
                    add_balance(&mut native_usd_tb, accounts::UNREALIZED_FX, item_delta);
                    add_balance(
                        &mut functional_tb,
                        accounts::FOREIGN_AP_VALUATION,
                        -item_delta,
                    );
                    add_balance(&mut functional_tb, accounts::UNREALIZED_FX, item_delta);
                    item.valuation_usd += item_delta;
                }
            }
        }

        // --- 10. Monthly Reviewed Close Accrual (Preparer Draft -> Second Approver) ---
        add_balance(
            &mut native_usd_tb,
            accounts::CLOSE_ACCRUAL_EXPENSE,
            m.close_accrual_usd_cents,
        );
        add_balance(
            &mut native_usd_tb,
            accounts::ACCRUED_CLOSE_LIABILITIES,
            -m.close_accrual_usd_cents,
        );
        add_balance(
            &mut functional_tb,
            accounts::CLOSE_ACCRUAL_EXPENSE,
            m.close_accrual_usd_cents,
        );
        add_balance(
            &mut functional_tb,
            accounts::ACCRUED_CLOSE_LIABILITIES,
            -m.close_accrual_usd_cents,
        );

        // Conservation check inside the oracle itself: every unit sums to zero.
        let native_usd_sum: i128 = native_usd_tb.values().sum();
        let usd_sum: i128 = functional_tb.values().sum();
        let eur_sum: i128 = eur_tb.values().sum();
        let qty_sum: i128 = qty_tb.values().sum();
        assert_eq!(
            native_usd_sum, 0,
            "oracle native USD TB out of balance in month {}",
            m.month
        );
        assert_eq!(
            usd_sum, 0,
            "oracle USD TB out of balance in month {}",
            m.month
        );
        assert_eq!(
            eur_sum, 0,
            "oracle EUR TB out of balance in month {}",
            m.month
        );
        assert_eq!(
            qty_sum, 0,
            "oracle QTY TB out of balance in month {}",
            m.month
        );

        // --- 11. Effective-Date Aging Snapshots as of month_end ---
        let mut ar_aging = AgingSnapshot::default();
        for item in open_ar.values() {
            let band = aging_band_index(item.effective_date, m.month_end);
            ar_aging.bands[band].debits += item.open_usd;
            ar_aging.bands[band].item_count += 1;
            ar_aging.total_debits += item.open_usd;
            ar_aging.total_items += 1;
        }
        let mut ap_aging = AgingSnapshot::default();
        for item in open_ap.values() {
            let band = aging_band_index(item.effective_date, m.month_end);
            ap_aging.bands[band].credits += item.open_eur;
            ap_aging.bands[band].item_count += 1;
            ap_aging.total_credits += item.open_eur;
            ap_aging.total_items += 1;
        }

        month_snapshots.push(MonthSnapshot {
            month: m.month,
            period_code: m.period_code.clone(),
            month_end: m.month_end,
            native_usd_tb: native_usd_tb.clone(),
            functional_tb: functional_tb.clone(),
            eur_tb: eur_tb.clone(),
            qty_tb: qty_tb.clone(),
            lots: lots.clone(),
            ar_aging,
            ap_aging,
            bank_lines_usd,
        });
    }

    OracleYearSummary {
        seed: scenario.seed,
        months: month_snapshots,
        containers: container_outcomes,
    }
}

/// Compare two 12-month snapshot sequences cell-by-cell with zero tolerance.
///
/// Any difference — even a single cent (`±1`) in trial balance, lot quantity,
/// lot cost, or AR/AP aging bucket — surfaces in its exact month and is never
/// absorbed.
#[must_use]
pub fn tie_out_year(expected: &[MonthSnapshot], actual: &[MonthSnapshot]) -> TieOutReport {
    let mut variances = Vec::new();
    let count = expected.len().max(actual.len());
    for idx in 0..count {
        match (expected.get(idx), actual.get(idx)) {
            (Some(exp), Some(act)) => {
                tie_out_month(exp, act, &mut variances);
            }
            (Some(exp), None) => {
                variances.push(TieOutVariance {
                    month: exp.month,
                    period_code: exp.period_code.clone(),
                    category: "month_presence".into(),
                    key: "missing_actual_month".into(),
                    expected: 1,
                    actual: 0,
                });
            }
            (None, Some(act)) => {
                variances.push(TieOutVariance {
                    month: act.month,
                    period_code: act.period_code.clone(),
                    category: "month_presence".into(),
                    key: "unexpected_actual_month".into(),
                    expected: 0,
                    actual: 1,
                });
            }
            (None, None) => {}
        }
    }
    TieOutReport {
        months_checked: expected.len().min(actual.len()),
        variances,
    }
}

fn compare_balance_maps(
    month: u8,
    period_code: &str,
    category: &str,
    expected: &BTreeMap<String, i128>,
    actual: &BTreeMap<String, i128>,
    out: &mut Vec<TieOutVariance>,
) {
    let mut keys: Vec<&str> = expected
        .keys()
        .chain(actual.keys())
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        let e = expected.get(key).copied().unwrap_or(0);
        let a = actual.get(key).copied().unwrap_or(0);
        if e != a {
            out.push(TieOutVariance {
                month,
                period_code: period_code.to_owned(),
                category: category.to_owned(),
                key: key.to_owned(),
                expected: e,
                actual: a,
            });
        }
    }
}

fn compare_aging(
    month: u8,
    period_code: &str,
    category: &str,
    expected: &AgingSnapshot,
    actual: &AgingSnapshot,
    out: &mut Vec<TieOutVariance>,
) {
    for (idx, (eb, ab)) in expected.bands.iter().zip(actual.bands.iter()).enumerate() {
        if eb.debits != ab.debits {
            out.push(TieOutVariance {
                month,
                period_code: period_code.to_owned(),
                category: category.to_owned(),
                key: format!("band[{idx}].debits"),
                expected: eb.debits,
                actual: ab.debits,
            });
        }
        if eb.credits != ab.credits {
            out.push(TieOutVariance {
                month,
                period_code: period_code.to_owned(),
                category: category.to_owned(),
                key: format!("band[{idx}].credits"),
                expected: eb.credits,
                actual: ab.credits,
            });
        }
        if eb.item_count != ab.item_count {
            out.push(TieOutVariance {
                month,
                period_code: period_code.to_owned(),
                category: category.to_owned(),
                key: format!("band[{idx}].item_count"),
                expected: i128::from(eb.item_count),
                actual: i128::from(ab.item_count),
            });
        }
    }
    for (key, ev, av) in [
        ("total_debits", expected.total_debits, actual.total_debits),
        (
            "total_credits",
            expected.total_credits,
            actual.total_credits,
        ),
        (
            "total_items",
            i128::from(expected.total_items),
            i128::from(actual.total_items),
        ),
    ] {
        if ev != av {
            out.push(TieOutVariance {
                month,
                period_code: period_code.to_owned(),
                category: category.to_owned(),
                key: key.to_owned(),
                expected: ev,
                actual: av,
            });
        }
    }
}

fn tie_out_month(exp: &MonthSnapshot, act: &MonthSnapshot, out: &mut Vec<TieOutVariance>) {
    if exp.month != act.month {
        out.push(TieOutVariance {
            month: exp.month,
            period_code: exp.period_code.clone(),
            category: "month_metadata".into(),
            key: "month".into(),
            expected: i128::from(exp.month),
            actual: i128::from(act.month),
        });
    }
    if exp.period_code != act.period_code {
        out.push(TieOutVariance {
            month: exp.month,
            period_code: exp.period_code.clone(),
            category: "month_metadata".into(),
            key: format!("period_code({}!={})", exp.period_code, act.period_code),
            expected: 1,
            actual: 0,
        });
    }
    if exp.month_end != act.month_end {
        out.push(TieOutVariance {
            month: exp.month,
            period_code: exp.period_code.clone(),
            category: "month_metadata".into(),
            key: "month_end".into(),
            expected: i128::from(exp.month_end.0),
            actual: i128::from(act.month_end.0),
        });
    }
    compare_balance_maps(
        exp.month,
        &exp.period_code,
        "native_usd_tb",
        &exp.native_usd_tb,
        &act.native_usd_tb,
        out,
    );
    compare_balance_maps(
        exp.month,
        &exp.period_code,
        "functional_tb",
        &exp.functional_tb,
        &act.functional_tb,
        out,
    );
    compare_balance_maps(
        exp.month,
        &exp.period_code,
        "eur_tb",
        &exp.eur_tb,
        &act.eur_tb,
        out,
    );
    compare_balance_maps(
        exp.month,
        &exp.period_code,
        "qty_tb",
        &exp.qty_tb,
        &act.qty_tb,
        out,
    );

    if exp.lots.len() != act.lots.len() {
        out.push(TieOutVariance {
            month: exp.month,
            period_code: exp.period_code.clone(),
            category: "lots".into(),
            key: "lot_count".into(),
            expected: i128::try_from(exp.lots.len()).expect("fits i128"),
            actual: i128::try_from(act.lots.len()).expect("fits i128"),
        });
    } else {
        for (idx, (el, al)) in exp.lots.iter().zip(act.lots.iter()).enumerate() {
            if el.lot_code != al.lot_code {
                out.push(TieOutVariance {
                    month: exp.month,
                    period_code: exp.period_code.clone(),
                    category: "lots".into(),
                    key: format!("lot[{idx}].lot_code({}!={})", el.lot_code, al.lot_code),
                    expected: 1,
                    actual: 0,
                });
            }
            if el.effective_date != al.effective_date {
                out.push(TieOutVariance {
                    month: exp.month,
                    period_code: exp.period_code.clone(),
                    category: "lots".into(),
                    key: format!("{}.effective_date", el.lot_code),
                    expected: i128::from(el.effective_date.0),
                    actual: i128::from(al.effective_date.0),
                });
            }
            for (field, ev, av) in [
                ("original_qty", el.original_qty, al.original_qty),
                ("relieved_qty", el.relieved_qty, al.relieved_qty),
                ("open_qty", el.open_qty, al.open_qty),
                ("original_cost", el.original_cost, al.original_cost),
                ("relieved_cost", el.relieved_cost, al.relieved_cost),
                ("open_cost", el.open_cost, al.open_cost),
            ] {
                if ev != av {
                    out.push(TieOutVariance {
                        month: exp.month,
                        period_code: exp.period_code.clone(),
                        category: "lots".into(),
                        key: format!("{}.{field}", el.lot_code),
                        expected: ev,
                        actual: av,
                    });
                }
            }
        }
    }

    compare_aging(
        exp.month,
        &exp.period_code,
        "ar_aging",
        &exp.ar_aging,
        &act.ar_aging,
        out,
    );
    compare_aging(
        exp.month,
        &exp.period_code,
        "ap_aging",
        &exp.ap_aging,
        &act.ap_aging,
        out,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tie_out_catches_lot_identity_date_aging_total_and_metadata_drift() {
        let scenario = generate_small_importer_year(DEFAULT_SEED);
        let summary = evaluate_independent_oracle(&scenario);
        assert!(tie_out_year(&summary.months, &summary.months).is_exact());

        // 1. Swapped/mismatched lot_code must surface a variance even when qty/cost match.
        let mut wrong_lot_code = summary.months.clone();
        wrong_lot_code[0].lots[0].lot_code = "WRONG-LOT".into();
        let report = tie_out_year(&summary.months, &wrong_lot_code);
        assert!(!report.is_exact());
        assert!(
            report
                .variances
                .iter()
                .any(|v| v.category == "lots" && v.key.contains("lot_code"))
        );

        // 2. Changed lot effective_date must surface a variance.
        let mut wrong_lot_date = summary.months.clone();
        wrong_lot_date[0].lots[0].effective_date =
            DateDay(wrong_lot_date[0].lots[0].effective_date.0 + 1);
        let report = tie_out_year(&summary.months, &wrong_lot_date);
        assert!(!report.is_exact());
        assert!(
            report
                .variances
                .iter()
                .any(|v| v.category == "lots" && v.key.ends_with(".effective_date"))
        );

        // 3. Aging total drift with matching bands must surface a variance.
        let mut wrong_aging_total = summary.months.clone();
        wrong_aging_total[0].ar_aging.total_debits += 1;
        let report = tie_out_year(&summary.months, &wrong_aging_total);
        assert!(!report.is_exact());
        assert!(
            report
                .variances
                .iter()
                .any(|v| v.category == "ar_aging" && v.key == "total_debits")
        );

        // 4. Month metadata drift (period_code / month_end) must surface a variance.
        let mut wrong_meta = summary.months.clone();
        wrong_meta[0].period_code = "WRONG-P01".into();
        wrong_meta[0].month_end = DateDay(wrong_meta[0].month_end.0 + 1);
        let report = tie_out_year(&summary.months, &wrong_meta);
        assert!(!report.is_exact());
        assert!(
            report
                .variances
                .iter()
                .filter(|v| v.category == "month_metadata")
                .count()
                == 2
        );
    }
}
