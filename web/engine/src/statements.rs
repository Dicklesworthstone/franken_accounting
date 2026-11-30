//! Chapter 04, Statements: ops named `statements.<op>`.
//!
//! Every figure reads one book: Larkspur Valve Supply, a synthetic distributor of industrial
//! valves and pumps with a repair shop. Three fiscal years and two months of operations
//! (2024-01-02 through 2027-02-26), about eleven thousand entries, are generated here from one
//! fixed seed with integer arithmetic. None of it is real data.
//!
//! Who computes what, as the page says it:
//! - fa-statements computes every statement line: `evaluate` for the registered definitions,
//!   `custom::evaluate_custom` for definitions written as data, the partition lint,
//!   `custom::apply_presentation_rounding`, `cash_flow::evaluate_cash_flow`,
//!   `cash_flow::evaluate_equity_roll_forward` and the `markdown` IR, including the restatement
//!   diff. fa-query rewrites profile text (`fa_query::rewrite`).
//! - This module supplies what fa-statements leaves to its caller: the journal, the folds at one
//!   known-at frontier, the designated cash accounts, each cash leg's classification and the
//!   explicit selection of indirect adjustments. It also computes display aids (monthly bars,
//!   the largest legs, the comparison roundings), which the page labels as its own.

use std::collections::BTreeMap;

use fa_model::{EntryClass, Id128};
use fa_money::rounding::RoundingLaw;
use fa_statements::cash_flow::{
    CashFlowClassification as Cf, CashFlowInput, CashLegMovement, EquityActivityKind,
    EquityMovement, EquityRollForward, EquityRollForwardInput, IndirectAdjustmentCategory as Adj,
    IndirectAdjustmentLeg, evaluate_cash_flow, evaluate_equity_roll_forward,
};
use fa_statements::custom::{
    AccountSetExpr, CustomLineSource, CustomStatementDefinition, PresentationRoundingSpec, StatementLintReport,
    apply_presentation_rounding, evaluate_custom, lint_custom_statement_definition,
};
use fa_statements::markdown::{MarkdownRow, UnitFormatSpec, render_restatement_diff_ir, render_statement_ir};
use fa_statements::{
    Account, AccountBalance, ColumnInput, LineSource, Sign, Statement, StatementDefinition, StatementError,
    StatementInput, StatementKind, evaluate,
};
use fa_time::DateDay;

use crate::R;
use crate::json::{Json, Out};

pub fn handle(op: &str, req: &Json, out: &mut Out) -> Option<R> {
    let run: fn(&Json, &mut Out) -> R = match op {
        "statements.year" => year,
        "statements.explain" => explain,
        "statements.cash" => cash,
        "statements.restate" => restate,
        "statements.round" => round,
        "statements.custom" => custom,
        "statements.query" => query,
        _ => return None,
    };
    Some(run(req, out))
}

// ---------------------------------------------------------------- the chart

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Cash,
    Working,
    Fixed,
    Debt,
    Equity,
    Income,
    /// An expense the indirect method adds back: depreciation, stock compensation, bad debt.
    NonCash,
}

struct Acct {
    code: &'static str,
    name: &'static str,
    ty: u8,
    role: Role,
}

const fn a(code: &'static str, name: &'static str, ty: u8, role: Role) -> Acct {
    Acct { code, name, ty, role }
}

const CHART: &[Acct] = &[
    a("1010", "Operating account", 1, Role::Cash),
    a("1020", "Payroll account", 1, Role::Cash),
    a("1030", "Money-market sweep", 1, Role::Cash),
    a("1110", "Trade receivables", 1, Role::Working),
    a("1190", "Allowance for doubtful accounts", 1, Role::Working),
    a("1210", "Merchandise inventory", 1, Role::Working),
    a("1220", "Service parts", 1, Role::Working),
    a("1310", "Prepaid insurance", 1, Role::Working),
    a("1320", "Income taxes receivable", 1, Role::Working),
    a("1510", "Shop and warehouse equipment", 1, Role::Fixed),
    a("1520", "Delivery vehicles", 1, Role::Fixed),
    a("1590", "Accumulated depreciation", 1, Role::Fixed),
    a("2010", "Trade payables", 2, Role::Working),
    a("2110", "Accrued wages", 2, Role::Working),
    a("2120", "Payroll taxes payable", 2, Role::Working),
    a("2140", "Income taxes payable", 2, Role::Working),
    a("2150", "Contract liabilities: maintenance plans", 2, Role::Working),
    a("2405", "Term loan, current portion", 2, Role::Debt),
    a("2410", "Term loan", 2, Role::Debt),
    a("2420", "Revolving credit facility", 2, Role::Debt),
    a("3010", "Common stock", 3, Role::Equity),
    a("3020", "Additional paid-in capital", 3, Role::Equity),
    a("3100", "Retained earnings", 3, Role::Equity),
    a("4010", "Product sales", 4, Role::Income),
    a("4020", "Repair and service revenue", 4, Role::Income),
    a("4900", "Gain on equipment disposals", 4, Role::Income),
    a("4910", "Interest income", 4, Role::Income),
    a("5010", "Cost of products sold", 5, Role::Income),
    a("5020", "Cost of service parts", 5, Role::Income),
    a("5050", "Inventory shrink", 5, Role::Income),
    a("6010", "Salaries and wages", 5, Role::Income),
    a("6020", "Payroll taxes and benefits", 5, Role::Income),
    a("6030", "Stock-based compensation", 5, Role::NonCash),
    a("6110", "Rent", 5, Role::Income),
    a("6120", "Utilities", 5, Role::Income),
    a("6130", "Insurance", 5, Role::Income),
    a("6210", "Depreciation", 5, Role::NonCash),
    a("6310", "Bad debt expense", 5, Role::NonCash),
    a("6410", "Freight out", 5, Role::Income),
    a("6590", "Other operating expenses (opened Nov 2026)", 5, Role::Income),
    a("6910", "Income tax expense", 5, Role::Income),
    a("7010", "Interest expense", 5, Role::Income),
];

/// Summary accounts: part of the chart, never posted to, never mapped.
const SUMMARIES: &[(&str, &str, u8)] = &[
    ("1000", "Cash and cash equivalents", 1),
    ("1100", "Receivables", 1),
    ("1200", "Inventories", 1),
    ("1500", "Property and equipment", 1),
    ("2000", "Current liabilities", 2),
    ("2400", "Long-term debt", 2),
    ("3000", "Equity", 3),
    ("4000", "Revenue", 4),
    ("5000", "Cost of sales", 5),
    ("6000", "Operating expenses", 5),
    ("7000", "Other expense", 5),
];

/// Chart positions, looked up by account code when the crate compiles.
const fn idx(code: &str) -> usize {
    let want = code.as_bytes();
    let mut i = 0;
    while i < CHART.len() {
        let have = CHART[i].code.as_bytes();
        if have.len() == want.len() {
            let mut k = 0;
            while k < want.len() && have[k] == want[k] {
                k += 1;
            }
            if k == want.len() {
                return i;
            }
        }
        i += 1;
    }
    panic!("no such account code in the chart")
}

const OPER: usize = idx("1010");
const PAYROLL: usize = idx("1020");
const MM: usize = idx("1030");
const AR: usize = idx("1110");
const ALLOW: usize = idx("1190");
const INV: usize = idx("1210");
const PARTS: usize = idx("1220");
const PREPAID: usize = idx("1310");
const EQUIP: usize = idx("1510");
const VEH: usize = idx("1520");
const ACCDEP: usize = idx("1590");
const AP: usize = idx("2010");
const WAGES: usize = idx("2110");
const PTAX: usize = idx("2120");
const ITAX: usize = idx("2140");
const DEPOSITS: usize = idx("2150");
const LOAN: usize = idx("2410");
const REVOLVER: usize = idx("2420");
const COMMON: usize = idx("3010");
const APIC: usize = idx("3020");
const RE: usize = idx("3100");
const SALES: usize = idx("4010");
const SERVICE: usize = idx("4020");
const GAIN: usize = idx("4900");
const INTINC: usize = idx("4910");
const COGS: usize = idx("5010");
const PARTSCOST: usize = idx("5020");
const SHRINK: usize = idx("5050");
const SALARIES: usize = idx("6010");
const PAYTAXEXP: usize = idx("6020");
const SBC: usize = idx("6030");
const RENT: usize = idx("6110");
const UTIL: usize = idx("6120");
const INSURANCE: usize = idx("6130");
const DEPN: usize = idx("6210");
const BADDEBT: usize = idx("6310");
const FREIGHT: usize = idx("6410");
const TAXEXP: usize = idx("6910");
const INTEXP: usize = idx("7010");
const TAXREC: usize = idx("1320");
const LOANCUR: usize = idx("2405");

/// Annual insurance premium for the policy year starting 1 July.
const fn policy(year: i32) -> i128 {
    match year {
        2023 => 46_800_000,
        2024 => 48_600_000,
        2025 => 51_240_000,
        2026 => 54_120_000,
        _ => 57_000_000,
    }
}

const fn account_id(index: usize) -> u128 {
    0x4c41_524b_0000 + index as u128
}

fn accounts() -> Vec<Account> {
    let mut list: Vec<Account> = CHART
        .iter()
        .enumerate()
        .map(|(i, x)| Account {
            id: account_id(i),
            code: x.code.into(),
            name: x.name.into(),
            account_type: x.ty,
            is_leaf: true,
        })
        .collect();
    for (j, (code, name, ty)) in SUMMARIES.iter().enumerate() {
        list.push(Account {
            id: account_id(1000 + j),
            code: (*code).into(),
            name: (*name).into(),
            account_type: *ty,
            is_leaf: false,
        });
    }
    list
}

fn index_of(code: &str) -> Option<usize> {
    CHART.iter().position(|x| x.code == code)
}

const BOOK: Id128 = Id128(*b"larkspur-valve-1");

fn usd() -> Result<u32, String> {
    crate::units()
        .lookup("USD")
        .map(|u| u.0)
        .ok_or_else(|| "USD is not registered".to_string())
}

// ---------------------------------------------------------------- the journal

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Migration,
    Invoice,
    ServiceJob,
    Receipt,
    Purchase,
    PartsPurchase,
    SupplierRun,
    Freight,
    Utilities,
    Rent,
    Premium,
    InsuranceUsed,
    Funding,
    Payroll,
    PayrollTax,
    WageAccrual,
    WageReversal,
    Depreciation,
    Capex,
    Disposal,
    Interest,
    Principal,
    RevolverDraw,
    RevolverRepay,
    SweepOut,
    SweepIn,
    MmInterest,
    TaxAccrual,
    TaxPayment,
    Sbc,
    Dividend,
    ShareIssue,
    Provision,
    WriteOff,
    DepositIn,
    DepositEarned,
    Count,
    Close,
    Restatement,
    Reclose,
    AuditAdjustment,
    LoanReclass,
    TaxReclass,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Migration => "Opening balances from the legacy ledger",
            Kind::Invoice => "Product invoice",
            Kind::ServiceJob => "Repair job invoice",
            Kind::Receipt => "Lockbox deposit",
            Kind::Purchase => "Supplier bill",
            Kind::PartsPurchase => "Service parts bill",
            Kind::SupplierRun => "Supplier payment run",
            Kind::Freight => "Carrier invoice",
            Kind::Utilities => "Utility bill",
            Kind::Rent => "Rent",
            Kind::Premium => "Annual insurance premium",
            Kind::InsuranceUsed => "Insurance expensed",
            Kind::Funding => "Payroll account funding",
            Kind::Payroll => "Payroll",
            Kind::PayrollTax => "Payroll tax remittance",
            Kind::WageAccrual => "Wages accrued at year end",
            Kind::WageReversal => "Reversal of the year-end wage accrual",
            Kind::Depreciation => "Monthly depreciation",
            Kind::Capex => "Equipment purchase",
            Kind::Disposal => "Equipment sold",
            Kind::Interest => "Loan interest",
            Kind::Principal => "Term loan principal",
            Kind::RevolverDraw => "Revolver draw",
            Kind::RevolverRepay => "Revolver repayment",
            Kind::SweepOut => "Sweep to money market",
            Kind::SweepIn => "Sweep from money market",
            Kind::MmInterest => "Money-market interest",
            Kind::TaxAccrual => "Quarterly income tax accrual",
            Kind::TaxPayment => "Estimated tax payment",
            Kind::Sbc => "Stock-based compensation",
            Kind::Dividend => "Dividend paid",
            Kind::ShareIssue => "Private placement of common stock",
            Kind::Provision => "Allowance provision",
            Kind::WriteOff => "Receivable written off",
            Kind::DepositIn => "Maintenance plan paid in advance",
            Kind::DepositEarned => "Maintenance plan revenue earned",
            Kind::Count => "Year-end inventory count",
            Kind::Close => "Year-end close",
            Kind::Restatement => "Restatement: December 2025 count error",
            Kind::Reclose => "Reclose after a late entry",
            Kind::AuditAdjustment => "Audit adjustment: unrecorded freight",
            Kind::LoanReclass => "Term loan: next installment to current",
            Kind::TaxReclass => "FY2025 tax overpaid: claim against the next estimate",
        }
    }
    /// Direct-method line for a cash leg.
    fn direct(self) -> &'static str {
        match self {
            Kind::Receipt => "Receipts from customers",
            Kind::DepositIn => "Maintenance plans paid in advance",
            Kind::SupplierRun => "Payments to suppliers",
            Kind::Rent | Kind::Premium => "Rent and insurance",
            Kind::Payroll | Kind::PayrollTax => "Payroll and payroll taxes",
            Kind::Interest => "Interest paid",
            Kind::MmInterest => "Interest received",
            Kind::TaxPayment => "Income taxes paid",
            Kind::Capex => "Equipment purchased",
            Kind::Disposal => "Equipment sold",
            Kind::Principal => "Term loan repaid",
            Kind::RevolverDraw => "Revolver drawn",
            Kind::RevolverRepay => "Revolver repaid",
            Kind::Dividend => "Dividends paid",
            Kind::ShareIssue => "Shares issued",
            _ => "Other",
        }
    }
}

#[derive(Clone)]
struct Entry {
    seq: u32,
    rec: i32,
    ord: u32,
    eff: i32,
    class: EntryClass,
    kind: Kind,
    cf: Option<Cf>,
    refno: u32,
    /// Positive debits, negative credits, in USD cents.
    legs: Vec<(usize, i128)>,
    digest: [u8; 32],
}

impl Entry {
    fn period(&self) -> String {
        let d = DateDay(self.eff);
        if self.class == EntryClass::CLOSING {
            format!("FY{}-CL", d.year())
        } else if self.class == EntryClass::MIGRATION {
            format!("FY{}-OP", d.year())
        } else {
            format!("FY{}-P{:02}", d.year(), d.month())
        }
    }
}

struct Mark {
    seq: u32,
    day: i32,
    key: &'static str,
    label: &'static str,
}

struct Book {
    entries: Vec<Entry>,
    head: u32,
    head_day: i32,
    marks: Vec<Mark>,
}

impl Book {
    fn seq_at(&self, day: i32) -> u32 {
        self.entries.iter().take_while(|e| e.rec <= day).last().map_or(0, |e| e.seq)
    }
    fn day_of(&self, seq: u32) -> i32 {
        self.entries
            .get(seq.saturating_sub(1) as usize)
            .map_or(self.head_day, |e| e.rec)
    }
    fn mark(&self, key: &str) -> u32 {
        self.marks.iter().find(|m| m.key == key).map_or(self.head, |m| m.seq)
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> i128 {
        i128::from(self.next() % n.max(1))
    }
}

fn dd(y: i32, m: u8, d: u8) -> i32 {
    DateDay::from_ymd(y, m, d).map_or(0, |x| x.0)
}
fn date(d: i32) -> String {
    DateDay(d).render()
}
fn business(d: i32) -> bool {
    let day = DateDay(d);
    let (_, m, n) = day.ymd();
    day.weekday().iso() <= 5 && !matches!((m, n), (1, 1) | (7, 4) | (12, 25))
}
fn next_business(mut d: i32) -> i32 {
    while !business(d) {
        d += 1;
    }
    d
}
fn prev_business(mut d: i32) -> i32 {
    while !business(d) {
        d -= 1;
    }
    d
}
fn add_business(mut d: i32, n: i32) -> i32 {
    for _ in 0..n {
        d = next_business(d + 1);
    }
    d
}

const START: (i32, u8, u8) = (2024, 1, 2);
const HEAD: (i32, u8, u8) = (2027, 2, 26);
/// The December 2025 count missed a double-counted pallet of control valves.
const COUNT_ERROR: i128 = 41_230_000;
/// Monthly term-loan principal: $50,000.
const LOAN_INSTALLMENT: i128 = 5_000_000;
const COUNT_ERROR_TAX: i128 = 10_307_500;
const AUDIT_FREIGHT: i128 = 8_640_000;
const AUDIT_FREIGHT_TAX: i128 = 2_160_000;

struct Asset {
    cost: i128,
    life: i128,
    acc: i128,
    taken: i128,
    vehicle: bool,
    gone: bool,
    from: i32,
}

struct Gen {
    rng: Rng,
    entries: Vec<Entry>,
    ord: u32,
    refno: u32,
    cash: [i128; 3],
    inventory: i128,
    parts: i128,
    revolver: i128,
    loan: i128,
    /// The part of `loan` due within twelve months, held on 2405.
    loan_current: i128,
    /// Pretax income by (year, quarter), from every non-closing, non-tax income leg.
    pretax: BTreeMap<(i32, u8), i128>,
}

impl Gen {
    fn post(&mut self, eff: i32, rec: i32, class: EntryClass, kind: Kind, cf: Option<Cf>, legs: Vec<(usize, i128)>) {
        let legs: Vec<_> = legs.into_iter().filter(|(_, v)| *v != 0).collect();
        if legs.len() < 2 {
            return;
        }
        let day = DateDay(eff);
        let quarter = (day.year(), (day.month() - 1) / 3);
        for &(i, v) in &legs {
            if i < 3 {
                self.cash[i] += v;
            }
            if CHART[i].ty >= 4 && i != TAXEXP && class != EntryClass::CLOSING {
                *self.pretax.entry(quarter).or_insert(0) -= v;
            }
        }
        self.ord += 1;
        self.refno += 1;
        self.entries.push(Entry {
            seq: 0,
            rec: rec.max(eff),
            ord: self.ord,
            eff,
            class,
            kind,
            cf,
            refno: self.refno,
            legs,
            digest: [0; 32],
        });
    }
    fn original(&mut self, eff: i32, kind: Kind, cf: Option<Cf>, legs: Vec<(usize, i128)>) {
        self.post(eff, eff, EntryClass::ORIGINAL, kind, cf, legs);
    }
}

/// Larkspur's three years and two months, in recording order, numbered from commit 1.
fn book() -> Result<Book, String> {
    let mut g = Gen {
        rng: Rng(0x4c41_524b_5350_5552),
        entries: Vec::with_capacity(12_000),
        ord: 0,
        refno: 10_000,
        cash: [0; 3],
        inventory: 0,
        parts: 0,
        revolver: 0,
        loan: 0,
        loan_current: 0,
        pretax: BTreeMap::new(),
    };
    let start = dd(START.0, START.1, START.2);
    let head = dd(HEAD.0, HEAD.1, HEAD.2);

    // Fixed assets in service at go-live: (cost, life in months, months already depreciated).
    let mut assets: Vec<Asset> = Vec::new();
    for &(cost, life, done, vehicle) in &[
        (92_000_000, 84, 60, false),
        (124_000_000, 84, 41, false),
        (76_000_000, 84, 26, false),
        (64_000_000, 84, 18, false),
        (130_000_000, 84, 9, false),
        (18_600_000, 60, 52, true),
        (21_200_000, 60, 40, true),
        (19_800_000, 60, 33, true),
        (22_400_000, 60, 21, true),
        (20_500_000, 60, 12, true),
        (21_500_000, 60, 4, true),
    ] {
        assets.push(Asset { cost, life, acc: cost * done / life, taken: done, vehicle, gone: false, from: start - 2 });
    }
    let equipment: i128 = assets.iter().filter(|x| !x.vehicle).map(|x| x.cost).sum();
    let vehicles: i128 = assets.iter().filter(|x| x.vehicle).map(|x| x.cost).sum();
    let accumulated: i128 = assets.iter().map(|x| x.acc).sum();

    // Go-live: the legacy trial balance at 31 Dec 2023, migrated into FY2024's opening period.
    let opening_ar: i128 = 561_248_000;
    let opening_ap: i128 = 298_070_000;
    let mut opening = vec![
        (OPER, 318_425_000),
        (PAYROLL, 4_200_000),
        (MM, 150_000_000),
        (AR, opening_ar),
        (ALLOW, -9_600_000),
        (INV, 502_030_000),
        (PARTS, 41_260_000),
        (PREPAID, policy(2023) / 2),
        (EQUIP, equipment),
        (VEH, vehicles),
        (ACCDEP, -accumulated),
        (AP, -opening_ap),
        (PTAX, -11_830_000),
        (ITAX, -28_600_000),
        (DEPOSITS, -22_000_000),
        (LOANCUR, -LOAN_INSTALLMENT * 12),
        (LOAN, -(600_000_000 - LOAN_INSTALLMENT * 12)),
        (COMMON, -12_000_000),
        (APIC, -488_000_000),
    ];
    let plug: i128 = opening.iter().map(|(_, v)| v).sum();
    opening.push((RE, -plug));
    g.post(dd(2024, 1, 1), start, EntryClass::MIGRATION, Kind::Migration, None, opening);
    g.inventory = 502_030_000;
    g.parts = 41_260_000;
    g.loan = 600_000_000;
    g.loan_current = LOAN_INSTALLMENT * 12;

    // Opening receivables and payables settle over the first weeks, invoice by invoice.
    let mut receipts: BTreeMap<i32, i128> = BTreeMap::new();
    let mut writeoffs: BTreeMap<i32, i128> = BTreeMap::new();
    let mut payables: BTreeMap<i32, i128> = BTreeMap::new();
    for k in 0..40 {
        let share = if k == 39 { opening_ar - opening_ar / 40 * 39 } else { opening_ar / 40 };
        *receipts.entry(next_business(start + 1 + k * 45 / 40)).or_insert(0) += share;
        let owed = if k == 39 { opening_ap - opening_ap / 40 * 39 } else { opening_ap / 40 };
        *payables.entry(start + 2 + k).or_insert(0) += owed;
    }
    let mut remit: BTreeMap<i32, i128> = BTreeMap::new();
    remit.insert(dd(2024, 1, 3), 11_830_000);
    let mut tax_due: BTreeMap<i32, i128> = BTreeMap::new();
    tax_due.insert(dd(2024, 1, 16), 28_600_000);
    // The FY2025 tax overpaid, found on 14 September 2026, goes against the next estimate.
    let mut credit = true;
    // Maintenance plans: (monthly revenue, months left, revenue in the last month).
    let mut plans: Vec<(i128, i128, i128)> = vec![(3_666_667, 6, 22_000_000 - 3_666_667 * 5)];

    let season = [86i128, 88, 97, 102, 108, 110, 106, 105, 104, 102, 97, 95];
    let growth = |y: i32| -> i128 {
        match y {
            2024 => 100,
            2025 => 109,
            2026 => 117,
            _ => 121,
        }
    };
    let capex: BTreeMap<i32, (i128, bool)> = [
        (dd(2024, 3, 18), (28_640_000, false)),
        (dd(2024, 8, 5), (16_890_000, true)),
        (dd(2024, 11, 12), (41_270_000, false)),
        (dd(2025, 2, 24), (23_860_000, false)),
        (dd(2025, 5, 15), (7_430_000, true)),
        (dd(2025, 9, 8), (51_200_000, false)),
        (dd(2025, 12, 3), (17_140_000, true)),
        (dd(2026, 2, 9), (39_600_000, false)),
        (dd(2026, 4, 20), (18_360_000, true)),
        (dd(2026, 7, 13), (184_600_000, false)),
        (dd(2026, 8, 24), (26_850_000, false)),
        (dd(2026, 11, 16), (7_980_000, true)),
        (dd(2026, 12, 7), (33_420_000, false)),
    ]
    .into_iter()
    .collect();
    // (day, asset index at go-live, proceeds)
    let disposals = [(dd(2025, 6, 12), 5usize, 4_150_000i128), (dd(2026, 10, 7), 3, 26_800_000)];

    let mut week_sales: i128 = 0;
    let mut week_parts: i128 = 0;
    let mut month_sales: i128 = 0;
    let mut cogs_days: Vec<i128> = Vec::new();
    let mut payroll_pending: Option<(i128, i128)> = None;
    let mut d = start;
    while d <= head {
        let day = DateDay(d);
        let (y, m, n) = day.ymd();
        let g_y = growth(y);
        let s_m = season[usize::from(m - 1)];
        let month_end = day.is_month_end();
        let first_business = d == next_business(dd(y, m, 1));
        let fifteenth = prev_business(dd(y, m, 15));
        let last_business = prev_business(day.month_end().0);
        let wage_rate: i128 = match y {
            2024 => 35_200_000,
            2025 => 37_200_000,
            _ => 40_100_000,
        };

        if first_business {
            let rent = 14_250_000 * [100i128, 103, 106, 109][(y - 2024).clamp(0, 3) as usize] / 100;
            g.original(d, Kind::Rent, Some(Cf::Operating), vec![(RENT, rent), (OPER, -rent)]);
        }
        if d == next_business(dd(y, 7, 1)) {
            let premium = policy(y);
            g.original(d, Kind::Premium, Some(Cf::Operating), vec![(PREPAID, premium), (OPER, -premium)]);
        }
        if let Some(amount) = tax_due.remove(&d) {
            if credit && d > dd(2026, 9, 14) {
                credit = false;
                let applied = COUNT_ERROR_TAX.min(amount);
                g.original(d, Kind::TaxPayment, Some(Cf::Operating), vec![(ITAX, amount), (TAXREC, -applied), (OPER, applied - amount)]);
            } else {
                g.original(d, Kind::TaxPayment, Some(Cf::Operating), vec![(ITAX, amount), (OPER, -amount)]);
            }
        }
        if let Some(amount) = remit.remove(&d) {
            g.original(d, Kind::PayrollTax, Some(Cf::Operating), vec![(PTAX, amount), (OPER, -amount)]);
        }
        // Payroll: funded the business day before each pay date, paid from the payroll account.
        for pay in [fifteenth, last_business] {
            if d == prev_business(pay - 1) {
                let gross = wage_rate + g.rng.below(1_500_000) - 750_000;
                let withheld = gross * 22 / 100;
                g.original(d, Kind::Funding, Some(Cf::InternalTransfer), vec![(PAYROLL, gross - withheld), (OPER, withheld - gross)]);
                payroll_pending = Some((gross, withheld));
            }
            if d == pay {
                if let Some((gross, withheld)) = payroll_pending.take() {
                    let employer = gross * 85 / 1000;
                    g.original(
                        d,
                        Kind::Payroll,
                        Some(Cf::Operating),
                        vec![(SALARIES, gross), (PAYTAXEXP, employer), (PAYROLL, withheld - gross), (PTAX, -(withheld + employer))],
                    );
                    *remit.entry(add_business(d, 2)).or_insert(0) += withheld + employer;
                }
            }
        }

        if business(d) {
            // Sales: seven to eleven invoices a day, about one in ten a repair job.
            let count = 7 + g.rng.below(5);
            let mut cogs_today = 0;
            for _ in 0..count {
                let f = 20 + g.rng.below(61) * g.rng.below(41) / 10;
                let service = g.rng.below(10) == 0;
                let base: i128 = if service { 1_950_000 } else { 1_725_000 };
                let amount = base * s_m * g_y * f / 800_000 + g.rng.below(100);
                let lag = if y >= 2026 { g.rng.below(41) - 3 } else { g.rng.below(31) - 5 };
                let paid = next_business(d + 30 + lag as i32);
                if g.rng.below(400) == 0 {
                    *writeoffs.entry(next_business(paid + 150)).or_insert(0) += amount;
                } else {
                    *receipts.entry(paid).or_insert(0) += amount;
                }
                month_sales += amount;
                if service {
                    let cost = amount * 30 / 100;
                    g.parts -= cost;
                    week_parts += cost;
                    g.original(d, Kind::ServiceJob, None, vec![(AR, amount), (SERVICE, -amount), (PARTSCOST, cost), (PARTS, -cost)]);
                } else {
                    let ratio = if y >= 2026 { 6_160 } else { 6_120 } + g.rng.below(160);
                    let cost = amount * ratio / 10_000;
                    g.inventory -= cost;
                    week_sales += amount;
                    cogs_today += cost;
                    g.original(d, Kind::Invoice, None, vec![(AR, amount), (SALES, -amount), (COGS, cost), (INV, -cost)]);
                }
            }
            // Replenishment toward a target of weeks of cost of sales on hand.
            cogs_days.push(cogs_today);
            let recent: i128 = cogs_days.iter().rev().take(20).sum();
            let daily = recent / cogs_days.len().clamp(1, 20) as i128;
            let weeks: i128 = if y >= 2026 { 110 } else { 95 };
            let target = daily * 5 * weeks / 10;
            let buy = (daily + (target - g.inventory) / 20).max(0);
            let bills = 2 + g.rng.below(3) as usize;
            let weights: Vec<i128> = (0..bills).map(|_| 40 + g.rng.below(120)).collect();
            let total: i128 = weights.iter().sum();
            let mut left = buy;
            for (k, w) in weights.iter().enumerate() {
                let part = if k + 1 == bills { left } else { buy * w / total };
                left -= part;
                let keyed = d + g.rng.below(4) as i32;
                let due = d + if g.rng.below(3) == 0 { 45 } else { 30 };
                *payables.entry(due).or_insert(0) += part;
                g.inventory += part;
                g.post(d, keyed, EntryClass::ORIGINAL, Kind::Purchase, None, vec![(INV, part), (AP, -part)]);
            }
            if let Some(amount) = receipts.remove(&d) {
                g.original(d, Kind::Receipt, Some(Cf::Operating), vec![(OPER, amount), (AR, -amount)]);
            }
            if let Some(amount) = writeoffs.remove(&d) {
                g.original(d, Kind::WriteOff, None, vec![(ALLOW, amount), (AR, -amount)]);
            }
            let weekday = day.weekday().iso();
            if weekday == 1 && week_sales > 0 {
                let freight = week_sales * 15 / 1000;
                *payables.entry(d + 30).or_insert(0) += freight;
                g.post(d, d + 1, EntryClass::ORIGINAL, Kind::Freight, None, vec![(FREIGHT, freight), (AP, -freight)]);
                week_sales = 0;
            }
            if weekday == 3 && week_parts > 0 {
                *payables.entry(d + 30).or_insert(0) += week_parts;
                g.parts += week_parts;
                g.original(d, Kind::PartsPurchase, None, vec![(PARTS, week_parts), (AP, -week_parts)]);
                week_parts = 0;
            }
            // The supplier run is Thursday's, or Wednesday's when Thursday is a holiday.
            if weekday == 4 || (weekday == 3 && !business(d + 1)) {
                let horizon = d + 7;
                let due: Vec<i32> = payables.range(..=horizon).map(|(k, _)| *k).collect();
                let amount: i128 = due.iter().map(|k| payables.remove(k).unwrap_or(0)).sum();
                g.original(d, Kind::SupplierRun, Some(Cf::Operating), vec![(AP, amount), (OPER, -amount)]);
            }
        }
        if d == next_business(dd(y, m, 8)) {
            let bill = 3_800_000 + g.rng.below(1_200_000) - 600_000;
            *payables.entry(d + 20).or_insert(0) += bill;
            g.original(d, Kind::Utilities, None, vec![(UTIL, bill), (AP, -bill)]);
        }
        if d == next_business(dd(y, m, 10)) {
            for _ in 0..1 + g.rng.below(3) {
                let paid = (18_000 + g.rng.below(42_000)) * 100;
                g.original(d, Kind::DepositIn, Some(Cf::Operating), vec![(OPER, paid), (DEPOSITS, -paid)]);
                plans.push((paid / 12, 13, paid - paid / 12 * 11));
            }
        }
        if n == 28 {
            let interest = g.loan * 625 / 120_000 + g.revolver * 740 / 120_000;
            g.original(d, Kind::Interest, Some(Cf::Operating), vec![(INTEXP, interest), (OPER, -interest)]);
            if g.loan > 0 {
                // The installment is paid from the current portion; the installment now twelve
                // months out moves from the long-term account to the current one.
                let principal = LOAN_INSTALLMENT.min(g.loan);
                g.loan -= principal;
                g.loan_current -= principal;
                g.original(d, Kind::Principal, Some(Cf::Financing), vec![(LOANCUR, principal), (OPER, -principal)]);
                let next = (LOAN_INSTALLMENT * 12).min(g.loan) - g.loan_current;
                if next > 0 {
                    g.loan_current += next;
                    g.original(d, Kind::LoanReclass, None, vec![(LOAN, next), (LOANCUR, -next)]);
                }
            }
        }
        if [dd(y, 3, 20), dd(y, 6, 22), dd(y, 9, 21), dd(y, 12, 18)].iter().any(|x| next_business(*x) == d) {
            let dividend = match y {
                2024 => 45_000_000,
                2025 => 50_000_000,
                _ => 55_000_000,
            };
            g.original(d, Kind::Dividend, Some(Cf::Financing), vec![(RE, dividend), (OPER, -dividend)]);
        }
        if d == dd(2026, 6, 30) {
            g.original(d, Kind::ShareIssue, Some(Cf::Financing), vec![(OPER, 300_000_000), (COMMON, -3_000_000), (APIC, -297_000_000)]);
        }
        if let Some(&(cost, vehicle)) = capex.get(&d) {
            assets.push(Asset { cost, life: if vehicle { 60 } else { 84 }, acc: 0, taken: 0, vehicle, gone: false, from: d });
            g.original(d, Kind::Capex, Some(Cf::Investing), vec![(if vehicle { VEH } else { EQUIP }, cost), (OPER, -cost)]);
        }
        for &(when, which, proceeds) in &disposals {
            if when == d {
                let x = &mut assets[which];
                x.gone = true;
                let gain = proceeds - (x.cost - x.acc);
                let legs = vec![(OPER, proceeds), (ACCDEP, x.acc), (if x.vehicle { VEH } else { EQUIP }, -x.cost), (GAIN, -gain)];
                g.original(d, Kind::Disposal, Some(Cf::Investing), legs);
            }
        }

        if month_end {
            let booked = add_business(d, 3);
            // Depreciation: straight line from the month after purchase; the last month takes the remainder.
            let mut charge = 0;
            for x in assets.iter_mut().filter(|x| !x.gone && x.from < day.month_start().0 && x.taken < x.life) {
                let this = if x.taken + 1 == x.life { x.cost - x.acc } else { x.cost / x.life };
                x.acc += this;
                x.taken += 1;
                charge += this;
            }
            g.post(d, booked, EntryClass::ORIGINAL, Kind::Depreciation, None, vec![(DEPN, charge), (ACCDEP, -charge)]);
            // The policy year runs July to June; June takes the remainder.
            let used = if m <= 6 { policy(y - 1) } else { policy(y) };
            let monthly = if m == 6 { used - used / 12 * 11 } else { used / 12 };
            g.original(d, Kind::InsuranceUsed, None, vec![(INSURANCE, monthly), (PREPAID, -monthly)]);
            let sbc = match y {
                2024 => 3_800_000,
                2025 => 4_250_000,
                _ => 4_700_000,
            };
            g.post(d, booked, EntryClass::ORIGINAL, Kind::Sbc, None, vec![(SBC, sbc), (APIC, -sbc)]);
            let provision = month_sales * 4 / 1000;
            month_sales = 0;
            g.post(d, booked, EntryClass::ORIGINAL, Kind::Provision, None, vec![(BADDEBT, provision), (ALLOW, -provision)]);
            let mut earned = 0;
            for p in plans.iter_mut().filter(|p| p.1 > 0) {
                if p.1 == 13 {
                    p.1 = 12;
                    continue;
                }
                earned += if p.1 == 1 { p.2 } else { p.0 };
                p.1 -= 1;
            }
            plans.retain(|p| p.1 > 0);
            g.original(d, Kind::DepositEarned, None, vec![(DEPOSITS, earned), (SERVICE, -earned)]);
            let interest = g.cash[MM] * 4 / 1000;
            g.original(d, Kind::MmInterest, Some(Cf::Operating), vec![(MM, interest), (INTINC, -interest)]);
            // Cash management: pull from the sweep, then the revolver; push idle cash out.
            let operating = g.cash[OPER];
            if operating < 120_000_000 && g.cash[MM] > 0 {
                let pull = g.cash[MM].min(150_000_000);
                g.original(d, Kind::SweepIn, Some(Cf::InternalTransfer), vec![(OPER, pull), (MM, -pull)]);
            }
            if g.cash[OPER] < 100_000_000 {
                g.revolver += 150_000_000;
                g.original(d, Kind::RevolverDraw, Some(Cf::Financing), vec![(OPER, 150_000_000), (REVOLVER, -150_000_000)]);
            } else if g.cash[OPER] > 450_000_000 && g.revolver > 0 {
                let repay = g.revolver.min(150_000_000);
                g.revolver -= repay;
                g.original(d, Kind::RevolverRepay, Some(Cf::Financing), vec![(REVOLVER, repay), (OPER, -repay)]);
            }
            if g.cash[OPER] > 350_000_000 && g.revolver == 0 {
                let push = g.cash[OPER] - 250_000_000;
                g.original(d, Kind::SweepOut, Some(Cf::InternalTransfer), vec![(MM, push), (OPER, -push)]);
            }
            if m % 3 == 0 {
                let quarter = (y, (m - 1) / 3);
                let pretax = g.pretax.get(&quarter).copied().unwrap_or(0);
                let tax = (pretax / 4).max(0);
                if m == 12 {
                    // Year end first: the count, the wage accrual and its reversal, all booked in January.
                    let jan = |x: u8| dd(y + 1, 1, x);
                    let mut shrink = g.inventory * (40 + g.rng.below(30)) / 10_000;
                    if y == 2025 {
                        shrink -= COUNT_ERROR;
                    }
                    g.inventory -= shrink;
                    g.post(d, jan(8), EntryClass::ADJUSTING, Kind::Count, None, vec![(SHRINK, shrink), (INV, -shrink)]);
                    let stub = wage_rate * 3 / 10;
                    g.post(d, jan(5), EntryClass::ADJUSTING, Kind::WageAccrual, None, vec![(SALARIES, stub), (WAGES, -stub)]);
                    g.post(jan(1), jan(5), EntryClass::REVERSAL, Kind::WageReversal, None, vec![(WAGES, stub), (SALARIES, -stub)]);
                    let pretax = g.pretax.get(&quarter).copied().unwrap_or(0);
                    let tax = (pretax / 4).max(0);
                    g.post(d, add_business(d, 8), EntryClass::ORIGINAL, Kind::TaxAccrual, None, vec![(TAXEXP, tax), (ITAX, -tax)]);
                    tax_due.insert(next_business(dd(y + 1, 1, 15)), tax);
                } else {
                    g.post(d, add_business(d, 8), EntryClass::ORIGINAL, Kind::TaxAccrual, None, vec![(TAXEXP, tax), (ITAX, -tax)]);
                    tax_due.insert(next_business(dd(y, m + 1, 15)), tax);
                }
            }
        }
        d += 1;
    }

    // Recording order. Closes, the restatement and the audit adjustment come after everything
    // recorded before them; each close takes only what is still unclosed when it runs.
    let mut entries = g.entries;
    let mut ord = g.ord;
    let mut late: Vec<Entry> = Vec::new();
    let reclose = |entries: &[Entry], late: &[Entry], year: i32, rec: i32| -> Vec<(usize, i128)> {
        let (from, through) = (dd(year, 1, 1), dd(year, 12, 31));
        let mut open: BTreeMap<usize, i128> = BTreeMap::new();
        for e in entries.iter().chain(late).filter(|e| e.eff >= from && e.eff <= through && e.rec <= rec) {
            for &(i, v) in &e.legs {
                if CHART[i].ty >= 4 {
                    *open.entry(i).or_insert(0) += v;
                }
            }
        }
        let mut legs: Vec<(usize, i128)> = open.into_iter().filter(|(_, v)| *v != 0).map(|(i, v)| (i, -v)).collect();
        let to_re: i128 = legs.iter().map(|(_, v)| v).sum();
        legs.push((RE, -to_re));
        legs
    };
    let push = |late: &mut Vec<Entry>, ord: &mut u32, eff: i32, rec: i32, class: EntryClass, kind: Kind, legs: Vec<(usize, i128)>| {
        *ord += 1;
        late.push(Entry { seq: 0, rec, ord: *ord, eff, class, kind, cf: None, refno: 90_000 + *ord, legs, digest: [0; 32] });
    };
    for (year, rec) in [(2024, dd(2025, 1, 24)), (2025, dd(2026, 1, 23))] {
        let legs = reclose(&entries, &late, year, rec);
        push(&mut late, &mut ord, dd(year, 12, 31), rec, EntryClass::CLOSING, Kind::Close, legs);
    }
    let found = dd(2026, 9, 14);
    push(
        &mut late,
        &mut ord,
        dd(2025, 12, 31),
        found,
        EntryClass::RESTATEMENT,
        Kind::Restatement,
        vec![(SHRINK, COUNT_ERROR), (INV, -COUNT_ERROR), (ITAX, COUNT_ERROR_TAX), (TAXEXP, -COUNT_ERROR_TAX)],
    );
    // FY2025's tax was paid in January at the unrestated amount, so the reduction is now a
    // receivable: an asset, not a debit balance among the liabilities.
    push(
        &mut late,
        &mut ord,
        found,
        found,
        EntryClass::ORIGINAL,
        Kind::TaxReclass,
        vec![(TAXREC, COUNT_ERROR_TAX), (ITAX, -COUNT_ERROR_TAX)],
    );
    let legs = reclose(&entries, &late, 2025, found);
    push(&mut late, &mut ord, dd(2025, 12, 31), found, EntryClass::CLOSING, Kind::Reclose, legs);
    let close26 = dd(2027, 1, 22);
    let legs = reclose(&entries, &late, 2026, close26);
    push(&mut late, &mut ord, dd(2026, 12, 31), close26, EntryClass::CLOSING, Kind::Close, legs);
    let audit = dd(2027, 2, 11);
    push(
        &mut late,
        &mut ord,
        dd(2026, 12, 31),
        audit,
        EntryClass::ADJUSTING,
        Kind::AuditAdjustment,
        vec![(FREIGHT, AUDIT_FREIGHT), (AP, -AUDIT_FREIGHT), (ITAX, AUDIT_FREIGHT_TAX), (TAXEXP, -AUDIT_FREIGHT_TAX)],
    );
    let legs = reclose(&entries, &late, 2026, audit);
    push(&mut late, &mut ord, dd(2026, 12, 31), audit, EntryClass::CLOSING, Kind::Reclose, legs);
    entries.extend(late);
    entries.retain(|e| e.rec <= head);
    entries.sort_by_key(|e| (e.rec, e.ord));
    for (k, e) in entries.iter_mut().enumerate() {
        e.seq = k as u32 + 1;
        if e.legs.iter().map(|(_, v)| v).sum::<i128>() != 0 {
            return Err(format!("generated entry {} does not balance", e.seq));
        }
        let mut bytes = Vec::with_capacity(16 + e.legs.len() * 20);
        bytes.extend_from_slice(&e.seq.to_be_bytes());
        bytes.extend_from_slice(&e.eff.to_be_bytes());
        bytes.extend_from_slice(&e.class.0.to_be_bytes());
        for &(i, v) in &e.legs {
            bytes.extend_from_slice(CHART[i].code.as_bytes());
            bytes.extend_from_slice(&v.to_be_bytes());
        }
        e.digest = fa_verify::blake3::hash_parts(b"fa-web:larkspur-entry:v1", &[&bytes]);
    }
    let head_seq = entries.len() as u32;
    let mut b = Book { entries, head: head_seq, head_day: head, marks: Vec::new() };
    let at = |b: &Book, key: &'static str, label: &'static str, day: i32| Mark { seq: b.seq_at(day), day, key, label };
    let find = |b: &Book, kind: Kind, year: i32| b.entries.iter().find(|e| e.kind == kind && DateDay(e.eff).year() == year).map(|e| (e.seq, e.rec));
    let mut marks = Vec::new();
    if let Some((seq, day)) = find(&b, Kind::Close, 2025) {
        marks.push(Mark { seq, day, key: "close25", label: "FY2025 closed" });
    }
    marks.push(at(&b, "issued25", "FY2025 statements issued", dd(2026, 2, 26)));
    if let Some((seq, day)) = find(&b, Kind::Reclose, 2025) {
        marks.push(Mark { seq, day, key: "restated", label: "FY2025 restated" });
    }
    if let Some((seq, day)) = find(&b, Kind::Close, 2026) {
        marks.push(Mark { seq, day, key: "close26", label: "FY2026 closed" });
    }
    if let Some((seq, day)) = find(&b, Kind::Reclose, 2026) {
        marks.push(Mark { seq, day, key: "audit26", label: "Audit adjustment and reclose" });
    }
    marks.push(at(&b, "issued26", "FY2026 statements issued", dd(2027, 2, 25)));
    b.marks = marks;
    Ok(b)
}

// ---------------------------------------------------------------- folds

#[derive(Clone, Copy)]
struct Window {
    from: Option<i32>,
    through: i32,
    known: u32,
    skip_closing: bool,
}

fn included(e: &Entry, w: Window) -> bool {
    e.seq <= w.known
        && e.eff <= w.through
        && w.from.is_none_or(|f| e.eff >= f)
        && !(w.skip_closing && e.class == EntryClass::CLOSING)
}

fn fold(b: &Book, w: Window) -> Vec<(i128, i128)> {
    let mut sums = vec![(0i128, 0i128); CHART.len()];
    for e in b.entries.iter().filter(|e| included(e, w)) {
        for &(i, v) in &e.legs {
            if v > 0 {
                sums[i].0 += v;
            } else {
                sums[i].1 -= v;
            }
        }
    }
    sums
}

fn balances(sums: &[(i128, i128)], unit: u32, only: impl Fn(usize) -> bool) -> Vec<AccountBalance> {
    sums.iter()
        .enumerate()
        .filter(|(i, s)| (s.0 != 0 || s.1 != 0) && only(*i))
        .map(|(i, s)| AccountBalance { account_id: account_id(i), unit_id: unit, debits: s.0, credits: s.1 })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Basis {
    Stock,
    Activity,
}

fn fiscal(year: i32, basis: Basis, known: u32) -> Window {
    match basis {
        Basis::Stock => Window { from: None, through: dd(year, 12, 31), known, skip_closing: false },
        Basis::Activity => Window { from: Some(dd(year, 1, 1)), through: dd(year, 12, 31), known, skip_closing: true },
    }
}

/// "23 Jan 2026" from a day number.
fn pretty(d: i32, with_year: bool) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let iso = date(d);
    let mut it = iso.split('-');
    let (y, m, day) = (it.next().unwrap_or(""), it.next().unwrap_or("1"), it.next().unwrap_or("1"));
    let month = MONTHS[(m.parse::<usize>().unwrap_or(1).clamp(1, 12)) - 1];
    let day = day.trim_start_matches('0');
    if with_year { format!("{day} {month} {y}") } else { format!("{day} {month}") }
}

/// A column's label at the frontier, and its state: "closed" once the year has ended, "open"
/// while it runs (the column holds what is known so far), "future" before it begins.
fn col_label(b: &Book, year: i32, basis: Basis, known: u32) -> (String, &'static str) {
    let day = b.day_of(known);
    if day > dd(year, 12, 31) {
        let label = match basis {
            Basis::Stock => format!("31 Dec {year}"),
            Basis::Activity => format!("FY{year}"),
        };
        (label, "closed")
    } else if day >= dd(year, 1, 1) {
        let label = match basis {
            Basis::Stock => format!("At {}", pretty(day, true)),
            Basis::Activity => format!("FY{year} to {}", pretty(day, false)),
        };
        (label, "open")
    } else {
        // The year has not begun: a balance-sheet column holds the balances at the frontier.
        let label = match basis {
            Basis::Stock => format!("At {}", pretty(day, true)),
            Basis::Activity => format!("FY{year} not begun"),
        };
        (label, "future")
    }
}

fn column(b: &Book, year: i32, basis: Basis, known: u32, unit: u32) -> ColumnInput {
    let w = fiscal(year, basis, known);
    let periods = match basis {
        Basis::Stock => vec![format!("FY{year}-P12")],
        Basis::Activity => (1..=12).map(|p| format!("FY{year}-P{p:02}")).collect(),
    };
    ColumnInput {
        label: col_label(b, year, basis, known).0,
        periods,
        effective_from: w.from.map(DateDay),
        effective_through: DateDay(w.through),
        balances: balances(&fold(b, w), unit, |_| true),
    }
}

fn input(b: &Book, basis: Basis, known: u32, unit: u32) -> StatementInput {
    StatementInput {
        book_id: BOOK,
        branch_id: Id128::TRUNK,
        known_at: u64::from(known),
        accounts: accounts(),
        units: vec![unit],
        columns: vec![column(b, 2026, basis, known, unit), column(b, 2025, basis, known, unit)],
    }
}

// ---------------------------------------------------------------- Larkspur's definitions

const LARKSPUR_BS: &str = r#"schema_version = 1
name = "larkspur-balance-sheet"
title = "Larkspur Valve Supply: classified balance sheet"
version = 4
kind = "BalanceSheet"
check_lines = ["balance_check"]

[[mapping]]
name = "cash"
kind = "AccountCodePrefixes"
prefixes = ["10"]

[[mapping]]
name = "receivables"
kind = "AccountCodes"
codes = ["1110"]

[[mapping]]
name = "allowance"
kind = "AccountCodes"
codes = ["1190"]

[[mapping]]
name = "inventories"
kind = "AccountCodePrefixes"
prefixes = ["12"]

[[mapping]]
name = "prepaid"
kind = "AccountCodes"
codes = ["1310"]

[[mapping]]
name = "tax_receivable"
kind = "AccountCodes"
codes = ["1320"]

[[mapping]]
name = "equipment"
kind = "AccountCodes"
codes = ["1510", "1520"]

[[mapping]]
name = "depreciation"
kind = "AccountCodes"
codes = ["1590"]

[[mapping]]
name = "payables"
kind = "AccountCodes"
codes = ["2010"]

[[mapping]]
name = "payroll"
kind = "AccountCodes"
codes = ["2110", "2120"]

[[mapping]]
name = "income_tax"
kind = "AccountCodes"
codes = ["2140"]

[[mapping]]
name = "deposits"
kind = "AccountCodes"
codes = ["2150"]

[[mapping]]
name = "revolver"
kind = "AccountCodes"
codes = ["2420"]

[[mapping]]
name = "term_loan_current"
kind = "AccountCodes"
codes = ["2405"]

[[mapping]]
name = "term_loan"
kind = "AccountCodes"
codes = ["2410"]

[[mapping]]
name = "common"
kind = "AccountCodes"
codes = ["3010"]

[[mapping]]
name = "apic"
kind = "AccountCodes"
codes = ["3020"]

[[mapping]]
name = "retained"
kind = "AccountCodes"
codes = ["3100"]

[[mapping]]
name = "nominal"
kind = "AccountTypes"
types = ["Revenue", "Expense"]

[[line]]
code = "cash"
label = "Cash and cash equivalents"
mapping = "cash"
sign = "debit"

[[line]]
code = "receivables"
label = "Trade receivables"
mapping = "receivables"
sign = "debit"

[[line]]
code = "allowance"
label = "Allowance for doubtful accounts"
mapping = "allowance"
sign = "debit"

[[line]]
code = "receivables_net"
label = "Trade receivables, net"
add = ["allowance", "receivables"]
subtract = []

[[line]]
code = "inventories"
label = "Inventories"
mapping = "inventories"
sign = "debit"

[[line]]
code = "prepaid"
label = "Prepaid insurance"
mapping = "prepaid"
sign = "debit"

[[line]]
code = "tax_receivable"
label = "Income taxes receivable"
mapping = "tax_receivable"
sign = "debit"

[[line]]
code = "current_assets"
label = "Total current assets"
add = ["cash", "inventories", "prepaid", "receivables_net", "tax_receivable"]
subtract = []

[[line]]
code = "equipment"
label = "Equipment and vehicles, at cost"
mapping = "equipment"
sign = "debit"

[[line]]
code = "depreciation"
label = "Accumulated depreciation"
mapping = "depreciation"
sign = "debit"

[[line]]
code = "equipment_net"
label = "Equipment and vehicles, net"
add = ["depreciation", "equipment"]
subtract = []

[[line]]
code = "total_assets"
label = "Total assets"
add = ["current_assets", "equipment_net"]
subtract = []

[[line]]
code = "payables"
label = "Trade payables"
mapping = "payables"
sign = "credit"

[[line]]
code = "payroll"
label = "Accrued wages and payroll taxes"
mapping = "payroll"
sign = "credit"

[[line]]
code = "income_tax"
label = "Income taxes payable"
mapping = "income_tax"
sign = "credit"

[[line]]
code = "deposits"
label = "Contract liabilities (deferred revenue)"
mapping = "deposits"
sign = "credit"

[[line]]
code = "revolver"
label = "Revolving credit facility"
mapping = "revolver"
sign = "credit"

[[line]]
code = "term_loan_current"
label = "Current portion of term loan"
mapping = "term_loan_current"
sign = "credit"

[[line]]
code = "current_liabilities"
label = "Total current liabilities"
add = ["deposits", "income_tax", "payables", "payroll", "revolver", "term_loan_current"]
subtract = []

[[line]]
code = "term_loan"
label = "Term loan, less current portion"
mapping = "term_loan"
sign = "credit"

[[line]]
code = "total_liabilities"
label = "Total liabilities"
add = ["current_liabilities", "term_loan"]
subtract = []

[[line]]
code = "common"
label = "Common stock"
mapping = "common"
sign = "credit"

[[line]]
code = "apic"
label = "Additional paid-in capital"
mapping = "apic"
sign = "credit"

[[line]]
code = "retained"
label = "Retained earnings"
mapping = "retained"
sign = "credit"

[[line]]
code = "unclosed"
label = "Earnings not yet closed"
mapping = "nominal"
sign = "credit"

[[line]]
code = "total_equity"
label = "Total equity"
add = ["apic", "common", "retained", "unclosed"]
subtract = []

[[line]]
code = "liabilities_and_equity"
label = "Total liabilities and equity"
add = ["total_equity", "total_liabilities"]
subtract = []

[[line]]
code = "balance_check"
label = "Assets less liabilities and equity"
add = ["total_assets"]
subtract = ["liabilities_and_equity"]
"#;

const LARKSPUR_IS: &str = r#"schema_version = 1
name = "larkspur-income-statement"
title = "Larkspur Valve Supply: multi-step income statement"
version = 4
kind = "IncomeStatement"
check_lines = []

[[mapping]]
name = "product_sales"
kind = "AccountCodes"
codes = ["4010"]

[[mapping]]
name = "service_revenue"
kind = "AccountCodes"
codes = ["4020"]

[[mapping]]
name = "cost_of_sales"
kind = "AccountCodePrefixes"
prefixes = ["50"]

[[mapping]]
name = "payroll"
kind = "AccountCodes"
codes = ["6010", "6020"]

[[mapping]]
name = "stock_comp"
kind = "AccountCodes"
codes = ["6030"]

[[mapping]]
name = "occupancy"
kind = "AccountCodes"
codes = ["6110", "6120", "6130"]

[[mapping]]
name = "depreciation"
kind = "AccountCodes"
codes = ["6210"]

[[mapping]]
name = "bad_debt"
kind = "AccountCodes"
codes = ["6310"]

[[mapping]]
name = "freight"
kind = "AccountCodes"
codes = ["6410"]

[[mapping]]
name = "other"
kind = "AccountCodes"
codes = ["6590"]

[[mapping]]
name = "interest_income"
kind = "AccountCodes"
codes = ["4910"]

[[mapping]]
name = "disposals"
kind = "AccountCodes"
codes = ["4900"]

[[mapping]]
name = "interest_expense"
kind = "AccountCodes"
codes = ["7010"]

[[mapping]]
name = "income_tax"
kind = "AccountCodes"
codes = ["6910"]

[[line]]
code = "product_sales"
label = "Product sales"
mapping = "product_sales"
sign = "credit"

[[line]]
code = "service_revenue"
label = "Repair and service revenue"
mapping = "service_revenue"
sign = "credit"

[[line]]
code = "revenue"
label = "Revenue"
add = ["product_sales", "service_revenue"]
subtract = []

[[line]]
code = "cost_of_sales"
label = "Cost of sales"
mapping = "cost_of_sales"
sign = "debit"

[[line]]
code = "gross_profit"
label = "Gross profit"
add = ["revenue"]
subtract = ["cost_of_sales"]

[[line]]
code = "payroll"
label = "Salaries, wages and payroll taxes"
mapping = "payroll"
sign = "debit"

[[line]]
code = "stock_comp"
label = "Stock-based compensation"
mapping = "stock_comp"
sign = "debit"

[[line]]
code = "occupancy"
label = "Rent, utilities and insurance"
mapping = "occupancy"
sign = "debit"

[[line]]
code = "freight"
label = "Freight out"
mapping = "freight"
sign = "debit"

[[line]]
code = "bad_debt"
label = "Bad debt expense"
mapping = "bad_debt"
sign = "debit"

[[line]]
code = "depreciation"
label = "Depreciation"
mapping = "depreciation"
sign = "debit"

[[line]]
code = "other"
label = "Other operating expenses"
mapping = "other"
sign = "debit"

[[line]]
code = "operating_expenses"
label = "Operating expenses"
add = ["bad_debt", "depreciation", "freight", "occupancy", "other", "payroll", "stock_comp"]
subtract = []

[[line]]
code = "disposals"
label = "Gain on equipment disposals"
mapping = "disposals"
sign = "credit"

[[line]]
code = "operating_income"
label = "Operating income"
add = ["disposals", "gross_profit"]
subtract = ["operating_expenses"]

[[line]]
code = "interest_income"
label = "Interest income"
mapping = "interest_income"
sign = "credit"

[[line]]
code = "interest_expense"
label = "Interest expense"
mapping = "interest_expense"
sign = "debit"

[[line]]
code = "pretax_income"
label = "Income before income taxes"
add = ["interest_income", "operating_income"]
subtract = ["interest_expense"]

[[line]]
code = "income_tax"
label = "Income tax expense"
mapping = "income_tax"
sign = "debit"

[[line]]
code = "net_income"
label = "Net income"
add = ["pretax_income"]
subtract = ["income_tax"]
"#;

const LENDER: &str = r#"schema_version = 1
name = "lender-ebitda"
title = "Covenant view for the revolver: EBITDA"
version = 1
kind = "IncomeStatement"
check_lines = []

[[mapping]]
name = "revenue"
kind = "AccountTypes"
types = ["Revenue"]

[[mapping]]
name = "non_operating"
kind = "AccountCodes"
codes = ["4900", "4910"]

[[mapping]]
name = "operating_revenue"
kind = "Difference"
include = "revenue"
exclude = "non_operating"

[[mapping]]
name = "expenses"
kind = "AccountTypes"
types = ["Expense"]

[[mapping]]
name = "depreciation"
kind = "AccountCodes"
codes = ["6210"]

[[mapping]]
name = "interest"
kind = "AccountCodes"
codes = ["7010"]

[[mapping]]
name = "taxes"
kind = "AccountCodePrefixes"
prefixes = ["69"]

[[mapping]]
name = "below_ebitda"
kind = "Union"
children = ["depreciation", "interest", "taxes"]

[[mapping]]
name = "operating_costs"
kind = "Difference"
include = "expenses"
exclude = "below_ebitda"

[[line]]
code = "operating_revenue"
label = "Operating revenue"
mapping = "operating_revenue"
sign = "credit"

[[line]]
code = "operating_costs"
label = "Operating costs before depreciation"
mapping = "operating_costs"
sign = "debit"

[[line]]
code = "ebitda"
label = "EBITDA"
add = ["operating_revenue"]
subtract = ["operating_costs"]

[[line]]
code = "depreciation"
label = "Depreciation"
mapping = "depreciation"
sign = "debit"

[[line]]
code = "interest"
label = "Interest expense"
mapping = "interest"
sign = "debit"

[[line]]
code = "other_income"
label = "Interest income and disposal gains"
mapping = "non_operating"
sign = "credit"

[[line]]
code = "taxes"
label = "Income taxes"
mapping = "taxes"
sign = "debit"

[[line]]
code = "net_income"
label = "Net income"
add = ["ebitda", "other_income"]
subtract = ["depreciation", "interest", "taxes"]
"#;

/// The FY2025 income statement definition, written before account 6590 existed.
const STALE_IS: &str = r#"schema_version = 1
name = "larkspur-income-statement"
title = "Larkspur Valve Supply: income statement (FY2025 version)"
version = 2
kind = "IncomeStatement"
check_lines = []

[[mapping]]
name = "revenue"
kind = "AccountTypes"
types = ["Revenue"]

[[mapping]]
name = "cost_of_sales"
kind = "AccountCodePrefixes"
prefixes = ["50"]

[[mapping]]
name = "operating"
kind = "AccountCodePrefixes"
prefixes = ["60", "61", "62", "63", "64"]

[[mapping]]
name = "interest"
kind = "AccountCodes"
codes = ["7010"]

[[mapping]]
name = "tax"
kind = "AccountCodes"
codes = ["6910"]

[[line]]
code = "revenue"
label = "Revenue"
mapping = "revenue"
sign = "credit"

[[line]]
code = "cost_of_sales"
label = "Cost of sales"
mapping = "cost_of_sales"
sign = "debit"

[[line]]
code = "operating"
label = "Operating expenses"
mapping = "operating"
sign = "debit"

[[line]]
code = "interest"
label = "Interest expense"
mapping = "interest"
sign = "debit"

[[line]]
code = "tax"
label = "Income tax expense"
mapping = "tax"
sign = "debit"

[[line]]
code = "net_income"
label = "Net income"
add = ["revenue"]
subtract = ["cost_of_sales", "interest", "operating", "tax"]
"#;

/// A working-capital view with the allowance mapped twice.
const DOUBLE_BS: &str = r#"schema_version = 1
name = "working-capital"
title = "Working capital, with the allowance mapped twice"
version = 1
kind = "BalanceSheet"
check_lines = ["balance_check"]

[[mapping]]
name = "cash"
kind = "AccountCodePrefixes"
prefixes = ["10"]

[[mapping]]
name = "receivables"
kind = "AccountCodePrefixes"
prefixes = ["11"]

[[mapping]]
name = "allowance"
kind = "AccountCodes"
codes = ["1190"]

[[mapping]]
name = "assets"
kind = "AccountTypes"
types = ["Asset"]

[[mapping]]
name = "named_assets"
kind = "Union"
children = ["cash", "receivables"]

[[mapping]]
name = "other_assets"
kind = "Difference"
include = "assets"
exclude = "named_assets"

[[mapping]]
name = "claims"
kind = "AccountTypes"
types = ["Liability", "Equity", "Revenue", "Expense"]

[[line]]
code = "cash"
label = "Cash"
mapping = "cash"
sign = "debit"

[[line]]
code = "receivables"
label = "Receivables"
mapping = "receivables"
sign = "debit"

[[line]]
code = "allowance"
label = "Less allowance"
mapping = "allowance"
sign = "debit"

[[line]]
code = "other_assets"
label = "Everything else"
mapping = "other_assets"
sign = "debit"

[[line]]
code = "claims"
label = "Liabilities and equity"
mapping = "claims"
sign = "credit"

[[line]]
code = "balance_check"
label = "Assets less claims"
add = ["allowance", "cash", "other_assets", "receivables"]
subtract = ["claims"]
"#;

fn definition(toml: &str) -> Result<CustomStatementDefinition, String> {
    CustomStatementDefinition::from_toml(toml).map_err(|e| e.to_string())
}

fn preset(name: &str) -> Result<String, String> {
    Ok(match name {
        "bs" => LARKSPUR_BS.into(),
        "is" => LARKSPUR_IS.into(),
        "lender" => LENDER.into(),
        "stale" => STALE_IS.into(),
        "double" => DOUBLE_BS.into(),
        "template" => CustomStatementDefinition::us_gaap_small_company_balance_sheet()
            .to_toml()
            .map_err(|e| e.to_string())?,
        other => return Err(format!("no preset `{other}`")),
    })
}

/// The footing a statement document gives a line, as fa-statements' Markdown IR classifies a
/// registered definition's lines: identity checks, total equity and net income double, other
/// formulas single, account lines none.
/// Larkspur's own definitions follow US practice: a double rule under the bottom line and under
/// both balance-sheet grand totals. The crate's Markdown IR, for registered definitions, doubles
/// check lines, `total_equity` and `net_income`.
fn footing(def: &CustomStatementDefinition, code: &str, formula: bool) -> &'static str {
    if def.check_lines.iter().any(|c| c == code) || matches!(code, "total_assets" | "liabilities_and_equity" | "net_income") {
        "double"
    } else if formula {
        "single"
    } else {
        "none"
    }
}

/// Which way a rise in a line moves net income (income statement) or equity (balance sheet):
/// -1 for lines made only of liabilities or only of expenses, +1 otherwise. A formula takes the
/// direction of its first added line. The page's rule, used to color restatement deltas.
fn polarity(def: &CustomStatementDefinition, code: &str, depth: u8) -> i8 {
    let Some(line) = def.lines.iter().find(|l| l.code == code) else { return 0 };
    match &line.source {
        CustomLineSource::AccountSet { expr, .. } => {
            let types: Vec<u8> = accounts().iter().filter(|a| a.is_leaf && expr.matches(a)).map(|a| a.account_type).collect();
            if !types.is_empty() && (types.iter().all(|t| *t == 2) || types.iter().all(|t| *t == 5)) { -1 } else { 1 }
        }
        CustomLineSource::Formula { add, .. } => match add.first() {
            Some(first) if depth < 16 => polarity(def, first, depth + 1),
            _ => 1,
        },
    }
}

fn type_name(t: u8) -> &'static str {
    fa_model::AccountType(t).name().unwrap_or("?")
}

fn expr_text(e: &AccountSetExpr) -> String {
    match e {
        AccountSetExpr::AccountTypes(t) => {
            format!("types {}", t.iter().map(|x| type_name(*x)).collect::<Vec<_>>().join(", "))
        }
        AccountSetExpr::AccountCodes(c) => format!("codes {}", c.join(", ")),
        AccountSetExpr::AccountCodePrefixes(p) => {
            format!("prefixes {}", p.iter().map(|x| format!("{x}…")).collect::<Vec<_>>().join(", "))
        }
        AccountSetExpr::Union(children) => {
            format!("any of ({})", children.iter().map(expr_text).collect::<Vec<_>>().join("; "))
        }
        AccountSetExpr::Difference { include, exclude } => {
            format!("{} except {}", expr_text(include), expr_text(exclude))
        }
    }
}

fn write_definition(out: &mut Out, def: &CustomStatementDefinition) -> R {
    let digest = def.digest().map_err(|e| e.to_string())?;
    let bytes = def.canonical_bytes().map_err(|e| e.to_string())?;
    out.s("name", &def.name)
        .s("title", &def.title)
        .n("version", i64::from(def.version))
        .s("kind", def.kind.name())
        .s("digest", &crate::hex(&digest.0))
        .n("bytes", bytes.len() as i64);
    out.arr_at("check_lines");
    for c in &def.check_lines {
        out.item_s(c);
    }
    out.end_arr();
    out.arr_at("lines");
    for line in &def.lines {
        out.obj().s("code", &line.code).s("label", &line.label);
        match &line.source {
            CustomLineSource::AccountSet { expr, sign } => {
                out.s("src", "accounts").s("expr", &expr_text(expr)).s(
                    "sign",
                    match sign {
                        Sign::Debit => "debit",
                        Sign::Credit => "credit",
                    },
                );
                out.s("footing", footing(def, &line.code, false));
            }
            CustomLineSource::Formula { add, subtract } => {
                out.s("src", "formula");
                out.arr_at("add");
                for x in add {
                    out.item_s(x);
                }
                out.end_arr().arr_at("sub");
                for x in subtract {
                    out.item_s(x);
                }
                out.end_arr();
                out.s("footing", footing(def, &line.code, true));
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

fn write_columns(out: &mut Out, s: &Statement) {
    out.arr_at("columns");
    for c in &s.columns {
        out.obj().s("label", &c.label).opt_s("from", c.effective_from.map(|d| d.render()).as_deref()).s(
            "through",
            &c.effective_through.render(),
        );
        out.end_obj();
    }
    out.end_arr();
}

fn write_amounts(out: &mut Out, key: &str, values: &[i128]) {
    out.arr_at(key);
    for v in values {
        out.item_big(*v);
    }
    out.end_arr();
}

/// A custom statement with its definition and the page's own hash of the crate's canonical bytes.
fn write_statement(out: &mut Out, def: &CustomStatementDefinition, s: &Statement) -> R {
    write_definition(out, def)?;
    let bytes = s.canonical_bytes().map_err(|e| e.to_string())?;
    out.s("page_hash", &crate::hex(&fa_verify::blake3::hash(&bytes)))
        .n("output_bytes", bytes.len() as i64)
        .n("mapped", s.mappings.len() as i64);
    write_columns(out, s);
    out.arr_at("values");
    for line in &s.lines {
        out.obj().s("code", &line.code);
        write_amounts(out, "amounts", &line.amounts);
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

fn known(req: &Json, b: &Book) -> u32 {
    req.int("known_at")
        .and_then(|k| u32::try_from(k).ok())
        .map_or(b.head, |k| k.clamp(1, b.head))
}

fn larkspur(b: &Book, which: &str, known: u32, unit: u32) -> Result<(CustomStatementDefinition, Statement), String> {
    let (toml, basis) = if which == "is" { (LARKSPUR_IS, Basis::Activity) } else { (LARKSPUR_BS, Basis::Stock) };
    let def = definition(toml)?;
    let s = evaluate_custom(&def, &input(b, basis, known, unit)).map_err(|e| e.to_string())?;
    Ok((def, s))
}

fn line_value(s: &Statement, code: &str, col: usize) -> i128 {
    s.lines.iter().find(|l| l.code == code).and_then(|l| l.amounts.get(col).copied()).unwrap_or(0)
}

// ---------------------------------------------------------------- statements.year

fn write_book(out: &mut Out, b: &Book, known: u32) {
    let legs: usize = b.entries.iter().map(|e| e.legs.len()).sum();
    out.obj_at("book")
        .n("entries", b.entries.len() as i64)
        .n("legs", legs as i64)
        .n("accounts", CHART.len() as i64)
        .n("summaries", SUMMARIES.len() as i64)
        .n("head", i64::from(b.head))
        .s("head_day", &date(b.head_day))
        .n("known_at", i64::from(known))
        .s("known_day", &date(b.day_of(known)))
        .s("first_day", &date(dd(START.0, START.1, START.2)));
    out.arr_at("marks");
    for m in &b.marks {
        out.obj().n("seq", i64::from(m.seq)).s("day", &date(m.day)).s("key", m.key).s("label", m.label).end_obj();
    }
    out.end_arr();
    // Entries recorded per week: [first day of the week, last seq recorded that week, count].
    out.arr_at("weeks");
    let first = dd(START.0, START.1, START.2);
    let mut i = 0usize;
    let mut week = first;
    while week <= b.head_day {
        let end = week + 7;
        let mut n = 0i64;
        while i < b.entries.len() && b.entries[i].rec < end {
            i += 1;
            n += 1;
        }
        out.arr().item_s(&date(week)).item_n(i as i64).item_n(n).end_arr();
        week = end;
    }
    out.end_arr();
    out.end_obj();
}

fn year(req: &Json, out: &mut Out) -> R {
    let b = book()?;
    let unit = usd()?;
    let k = known(req, &b);
    write_book(out, &b, k);
    out.obj_at("states");
    for (key, basis) in [("bs", Basis::Stock), ("is", Basis::Activity)] {
        out.arr_at(key);
        for y in [2026, 2025] {
            out.item_s(col_label(&b, y, basis, k).1);
        }
        out.end_arr();
    }
    out.end_obj();
    let (bs_def, bs) = larkspur(&b, "bs", k, unit)?;
    out.obj_at("bs");
    write_statement(out, &bs_def, &bs)?;
    out.end_obj();
    let (is_def, is) = larkspur(&b, "is", k, unit)?;
    out.obj_at("is");
    write_statement(out, &is_def, &is)?;
    out.end_obj();
    out.arr_at("cash");
    for (col, year) in [(0usize, 2026), (1, 2025)] {
        out.obj();
        write_cash(out, &b, year, k, unit, line_value(&is, "net_income", col), "")?;
        out.end_obj();
    }
    out.end_arr();
    out.arr_at("equity");
    for (col, year) in [(0usize, 2026), (1, 2025)] {
        out.obj();
        write_equity(out, &b, year, k, unit, line_value(&is, "net_income", col), false)?;
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

// ---------------------------------------------------------------- cash flow

struct CashSource {
    input: CashFlowInput,
    /// Per indirect category: account index → contribution.
    by_account: BTreeMap<Adj, BTreeMap<usize, i128>>,
    /// Per classification: direct line → (inflows, outflows).
    direct: BTreeMap<Cf, BTreeMap<&'static str, (i128, i128)>>,
    transfers: usize,
}

/// The cash-flow source a caller of `evaluate_cash_flow` must supply: designated cash accounts,
/// every cash leg classified, and an explicit selection of whole non-cash legs for the indirect
/// method. `broken` reproduces one caller mistake, so the crate's refusal can be shown.
fn cash_source(b: &Book, year: i32, known: u32, unit: u32, net_income: i128, broken: &str) -> CashSource {
    let from = dd(year, 1, 1);
    let through = dd(year, 12, 31);
    let cash_ids: Vec<usize> = if broken == "payroll" { vec![OPER, MM] } else { vec![OPER, PAYROLL, MM] };
    let is_cash = |i: usize| cash_ids.contains(&i);
    let before = fold(b, Window { from: None, through: from - 1, known, skip_closing: false });
    let after = fold(b, Window { from: None, through, known, skip_closing: false });
    let mut movements = Vec::new();
    let mut adjustments = Vec::new();
    let mut by_account: BTreeMap<Adj, BTreeMap<usize, i128>> = BTreeMap::new();
    let mut direct: BTreeMap<Cf, BTreeMap<&'static str, (i128, i128)>> = BTreeMap::new();
    let mut transfers = 0;
    let w = Window { from: Some(from), through, known, skip_closing: true };
    for e in b.entries.iter().filter(|e| included(e, w)) {
        // `cf` classifies the cash legs; `judged` is the classification the adjustments follow.
        // "sale" moves only the cash leg of an equipment sale into operating; "judgment" moves
        // both, consistently, which the arithmetic accepts.
        let mut cf = e.cf;
        let mut judged = e.cf;
        if e.kind == Kind::Disposal && (broken == "sale" || broken == "judgment") {
            cf = Some(Cf::Operating);
            if broken == "judgment" {
                judged = cf;
            }
        }
        let has_cash = e.legs.iter().any(|(i, _)| CHART[*i].role == Role::Cash);
        if cf == Some(Cf::InternalTransfer) {
            transfers += 1;
        }
        let mut select = |leg: u32, i: usize, v: i128, category: Adj, debit_minus_credit: bool| {
            if broken == "noncash" && category == Adj::NonCash {
                return;
            }
            let signed = if debit_minus_credit { v } else { -v };
            *by_account.entry(category).or_default().entry(i).or_insert(0) += signed;
            adjustments.push(IndirectAdjustmentLeg {
                entry_digest: e.digest,
                leg_index: leg,
                recorded_seq: u64::from(e.seq),
                effective_day: DateDay(e.eff),
                account_id: account_id(i),
                unit_id: unit,
                category,
                debit_minus_credit,
                debits: v.max(0),
                credits: (-v).max(0),
            });
        };
        let noncash_entry = !has_cash && e.legs.iter().any(|(i, _)| CHART[*i].role == Role::NonCash);
        for (leg, &(i, v)) in e.legs.iter().enumerate() {
            let leg = leg as u32;
            let role = CHART[i].role;
            if role == Role::Cash {
                if !is_cash(i) {
                    continue;
                }
                let class = cf.unwrap_or(Cf::Operating);
                movements.push(CashLegMovement {
                    entry_digest: e.digest,
                    leg_index: leg,
                    recorded_seq: u64::from(e.seq),
                    effective_day: DateDay(e.eff),
                    account_id: account_id(i),
                    unit_id: unit,
                    classification: class,
                    debits: v.max(0),
                    credits: (-v).max(0),
                });
                if class != Cf::InternalTransfer {
                    let slot = direct.entry(class).or_default().entry(e.kind.direct()).or_insert((0, 0));
                    if v > 0 {
                        slot.0 += v;
                    } else {
                        slot.1 -= v;
                    }
                }
                continue;
            }
            let income = CHART[i].ty >= 4;
            match (has_cash, judged) {
                // Operating cash entries: their non-cash balance-sheet legs are working capital.
                (true, Some(Cf::Operating)) if !income => select(leg, i, v, Adj::WorkingCapital, false),
                // Investing and financing entries: their income legs (a disposal gain) leave operations.
                (true, Some(Cf::Investing | Cf::Financing)) if income => select(leg, i, v, Adj::NonOperating, true),
                // No cash at all: add back a non-cash charge through its expense leg, otherwise
                // count the balance-sheet legs as working capital.
                (false, _) if noncash_entry && income => select(leg, i, v, Adj::NonCash, true),
                // A reclassification between debt accounts moves no cash and no working capital.
                (false, _) if !noncash_entry && role == Role::Working => select(leg, i, v, Adj::WorkingCapital, false),
                _ => {}
            }
        }
    }
    let stock = |sums: &[(i128, i128)]| balances(sums, unit, |i| cash_ids.contains(&i));
    let input = CashFlowInput {
        book_id: BOOK,
        branch_id: Id128::TRUNK,
        known_at: u64::from(known),
        label: col_label(b, year, Basis::Activity, known).0,
        effective_from: DateDay(from),
        effective_through: DateDay(through),
        accounts: accounts(),
        cash_account_ids: cash_ids.iter().map(|i| account_id(*i)).collect(),
        units: vec![unit],
        opening_cash_balances: stock(&before),
        closing_cash_balances: stock(&after),
        net_income_by_unit: [(unit, net_income)].into_iter().collect(),
        cash_movements: movements,
        indirect_adjustments: adjustments,
    };
    CashSource { input, by_account, direct, transfers }
}

fn adj_name(a: Adj) -> &'static str {
    match a {
        Adj::NonCash => "NonCash",
        Adj::WorkingCapital => "WorkingCapital",
        Adj::NonOperating => "NonOperating",
    }
}
fn cf_name(c: Cf) -> &'static str {
    match c {
        Cf::Operating => "Operating",
        Cf::Investing => "Investing",
        Cf::Financing => "Financing",
        Cf::ExchangeEffect => "ExchangeEffect",
        Cf::InternalTransfer => "InternalTransfer",
    }
}

fn write_refusal(out: &mut Out, e: &StatementError) {
    out.obj_at("refused").s("message", &e.to_string());
    if let StatementError::Identity { line, column, residual, .. } = e {
        out.s("line", line).s("column", column).big("residual", *residual);
    }
    out.end_obj();
}

fn write_cash(out: &mut Out, b: &Book, year: i32, known: u32, unit: u32, net_income: i128, broken: &str) -> R {
    let src = cash_source(b, year, known, unit, net_income, broken);
    out.s("label", &src.input.label)
        .s("state", col_label(b, year, Basis::Activity, known).1)
        .s("break", broken)
        .big("net_income_input", net_income)
        .s("from", &src.input.effective_from.render())
        .s("through", &src.input.effective_through.render())
        .n("cash_legs", src.input.cash_movements.len() as i64)
        .n("adjustment_legs", src.input.indirect_adjustments.len() as i64)
        .n("transfers", src.transfers as i64);
    out.arr_at("cash_accounts");
    for id in &src.input.cash_account_ids {
        if let Some(i) = CHART.iter().enumerate().position(|(k, _)| account_id(k) == *id) {
            out.item_s(CHART[i].code);
        }
    }
    out.end_arr();
    out.obj_at("by_account");
    for (category, accounts) in &src.by_account {
        out.arr_at(adj_name(*category));
        let mut rows: Vec<_> = accounts.iter().filter(|(_, v)| **v != 0).collect();
        rows.sort_by_key(|(_, v)| std::cmp::Reverse(v.unsigned_abs()));
        for (i, v) in rows {
            out.arr().item_s(CHART[*i].code).item_s(CHART[*i].name).item_big(*v).end_arr();
        }
        out.end_arr();
    }
    out.end_obj();
    out.obj_at("direct");
    for (class, lines) in &src.direct {
        out.arr_at(cf_name(*class));
        for (label, (inflow, outflow)) in lines {
            out.arr().item_s(label).item_big(*inflow).item_big(*outflow).end_arr();
        }
        out.end_arr();
    }
    out.end_obj();
    match evaluate_cash_flow(&src.input) {
        Ok(statement) => {
            let digest = statement.digest().map_err(|e| e.to_string())?;
            let Some(u) = statement.units.first() else {
                return Err("the cash-flow statement has no unit".into());
            };
            out.s("digest", &crate::hex(&digest.0));
            out.obj_at("unit").big("opening", u.opening_cash);
            for (key, s) in [
                ("operating", &u.operating),
                ("investing", &u.investing),
                ("financing", &u.financing),
                ("exchange", &u.exchange_effects),
            ] {
                out.obj_at(key).big("in", s.inflows).big("out", s.outflows).big("net", s.net).end_obj();
            }
            out.big("net_income", u.net_income)
                .big("non_cash", u.non_cash_adjustments)
                .big("working_capital", u.working_capital_changes)
                .big("non_operating", u.non_operating_adjustments)
                .big("indirect", u.indirect_operating_cash)
                .big("residual", u.direct_vs_indirect_residual)
                .big("net_change", u.net_cash_change)
                .big("closing", u.closing_cash)
                .big("tie_out", u.cash_tie_out_residual)
                .end_obj();
        }
        Err(e) => write_refusal(out, &e),
    }
    Ok(())
}

fn cash(req: &Json, out: &mut Out) -> R {
    let b = book()?;
    let unit = usd()?;
    let k = known(req, &b);
    let year = req.int("year").unwrap_or(2026) as i32;
    let col = if year == 2025 { 1 } else { 0 };
    let is = larkspur(&b, "is", k, unit)?.1;
    write_cash(out, &b, year, k, unit, line_value(&is, "net_income", col), req.str("break").unwrap_or(""))
}

// ---------------------------------------------------------------- equity roll-forward

fn equity_source(b: &Book, year: i32, known: u32, unit: u32, net_income: i128, broken: bool) -> EquityRollForwardInput {
    let from = dd(year, 1, 1);
    let through = dd(year, 12, 31);
    let nominal_or_equity = |i: usize| (3..=5).contains(&CHART[i].ty);
    let before = fold(b, Window { from: None, through: from - 1, known, skip_closing: false });
    let after = fold(b, Window { from: None, through, known, skip_closing: false });
    let mut movements = Vec::new();
    let w = Window { from: Some(from), through, known, skip_closing: false };
    for e in b.entries.iter().filter(|e| included(e, w)) {
        let closing = e.class == EntryClass::CLOSING;
        for (leg, &(i, v)) in e.legs.iter().enumerate() {
            let ty = CHART[i].ty;
            if !(ty == 3 || (closing && ty >= 4 && !broken)) {
                continue;
            }
            let kind = if closing {
                EquityActivityKind::ClosingTransfer
            } else {
                match e.kind {
                    Kind::Dividend => EquityActivityKind::Distribution,
                    Kind::ShareIssue => EquityActivityKind::Issuance,
                    _ => EquityActivityKind::OtherEquity,
                }
            };
            movements.push(EquityMovement {
                entry_digest: e.digest,
                leg_index: leg as u32,
                recorded_seq: u64::from(e.seq),
                effective_day: DateDay(e.eff),
                class: e.class,
                kind,
                account_id: account_id(i),
                unit_id: unit,
                debits: v.max(0),
                credits: (-v).max(0),
                case_ordinal: None,
                relates_to: None,
            });
        }
    }
    EquityRollForwardInput {
        book_id: BOOK,
        branch_id: Id128::TRUNK,
        known_at: u64::from(known),
        label: col_label(b, year, Basis::Activity, known).0,
        effective_from: DateDay(from),
        effective_through: DateDay(through),
        accounts: accounts(),
        units: vec![unit],
        opening_balances: balances(&before, unit, nominal_or_equity),
        closing_balances: balances(&after, unit, nominal_or_equity),
        net_income_by_unit: [(unit, net_income)].into_iter().collect(),
        equity_movements: movements,
    }
}

fn write_equity(out: &mut Out, b: &Book, year: i32, known: u32, unit: u32, net_income: i128, broken: bool) -> R {
    let src = equity_source(b, year, known, unit, net_income, broken);
    out.s("label", &src.label).s("state", col_label(b, year, Basis::Activity, known).1).n("movements", src.equity_movements.len() as i64);
    match evaluate_equity_roll_forward(&src) {
        Ok(EquityRollForward { units, .. }) => {
            let Some(u) = units.first() else {
                return Err("the equity roll-forward has no unit".into());
            };
            out.obj_at("unit")
                .big("opening_contributed", u.opening_contributed_equity)
                .big("opening_unclosed", u.opening_unclosed_earnings)
                .big("opening", u.opening_total_equity)
                .big("prior_period", u.prior_period_adjustments)
                .big("opening_adjusted", u.opening_equity_as_adjusted)
                .big("net_income", u.net_income)
                .big("issuances", u.issuances)
                .big("distributions", u.distributions)
                .big("other", u.other_equity_movements)
                .big("closing_transfers", u.closing_transfers_net)
                .big("net_change", u.net_equity_change)
                .big("closing_contributed", u.closing_contributed_equity)
                .big("closing_unclosed", u.closing_unclosed_earnings)
                .big("closing", u.closing_total_equity)
                .big("tie_out", u.equity_tie_out_residual)
                .end_obj();
        }
        Err(e) => write_refusal(out, &e),
    }
    Ok(())
}

// ---------------------------------------------------------------- statements.explain

fn explain(req: &Json, out: &mut Out) -> R {
    let b = book()?;
    let unit = usd()?;
    let k = known(req, &b);
    let which = if req.str("stmt") == Some("is") { "is" } else { "bs" };
    let col = usize::from(req.int("col") == Some(1));
    let code = req.str("line").ok_or("which line?")?;
    let (def, s) = larkspur(&b, which, k, unit)?;
    let line = def.lines.iter().find(|l| l.code == code).ok_or_else(|| format!("no line `{code}`"))?;
    let year = if col == 0 { 2026 } else { 2025 };
    let basis = if which == "is" { Basis::Activity } else { Basis::Stock };
    let w = fiscal(year, basis, k);
    out.s("stmt", which).n("col", col as i64).s("column", &s.columns[col].label);
    out.obj_at("window")
        .opt_s("from", w.from.map(date).as_deref())
        .s("through", &date(w.through))
        .n("known_at", i64::from(k))
        .s("known_day", &date(b.day_of(k)))
        .b("excludes_closing", w.skip_closing)
        .end_obj();
    out.obj_at("line").s("code", &line.code).s("label", &line.label).big("amount", line_value(&s, code, col));
    match &line.source {
        CustomLineSource::Formula { add, subtract } => {
            out.s("src", "formula").s("footing", footing(&def, code, true));
            out.end_obj();
            out.arr_at("operands");
            for (list, sign) in [(add, "+"), (subtract, "−")] {
                for op in list {
                    let label = def.lines.iter().find(|l| &l.code == op).map_or("", |l| l.label.as_str());
                    out.obj().s("code", op).s("label", label).s("sign", sign).big("amount", line_value(&s, op, col)).end_obj();
                }
            }
            out.end_arr();
        }
        CustomLineSource::AccountSet { expr, sign } => {
            out.s("src", "accounts")
                .s("expr", &expr_text(expr))
                .s("sign", if *sign == Sign::Debit { "debit" } else { "credit" })
                .s("footing", footing(&def, code, false));
            out.end_obj();
            let mapped: Vec<usize> = s
                .mappings
                .iter()
                .filter(|m| m.line_code == code)
                .filter_map(|m| index_of(&m.account.code))
                .collect();
            let sums = fold(&b, w);
            let mut month = vec![[0i128; 12]; CHART.len()];
            let mut opening = vec![0i128; CHART.len()];
            let mut legs: Vec<(&Entry, usize, i128)> = Vec::new();
            let mut late = 0i64;
            let year_start = dd(year, 1, 1);
            for e in &b.entries {
                let inside = included(e, w);
                for (n, &(i, v)) in e.legs.iter().enumerate() {
                    if !mapped.contains(&i) {
                        continue;
                    }
                    if !inside {
                        if e.seq > k && e.eff <= w.through && w.from.is_none_or(|f| e.eff >= f) {
                            late += 1;
                        }
                        continue;
                    }
                    if e.eff < year_start {
                        opening[i] += v;
                    } else {
                        month[i][usize::from(DateDay(e.eff).month() - 1)] += v;
                    }
                    legs.push((e, n, v));
                }
            }
            let credit = *sign == Sign::Credit;
            let signed = |v: i128| if credit { -v } else { v };
            out.arr_at("accounts");
            for &i in &mapped {
                let count = legs.iter().filter(|(e, n, _)| e.legs[*n].0 == i).count();
                out.obj()
                    .s("code", CHART[i].code)
                    .s("name", CHART[i].name)
                    .s("type", type_name(CHART[i].ty))
                    .big("debits", sums[i].0)
                    .big("credits", sums[i].1)
                    .big("amount", signed(sums[i].0 - sums[i].1))
                    .big("opening", signed(opening[i]))
                    .n("legs", count as i64);
                out.arr_at("months");
                for v in month[i] {
                    out.item_big(signed(v));
                }
                out.end_arr().end_obj();
            }
            out.end_arr();
            let pick = req
                .str("account")
                .and_then(index_of)
                .filter(|i| mapped.contains(i))
                .or_else(|| mapped.iter().copied().max_by_key(|i| (sums[*i].0 - sums[*i].1).unsigned_abs()));
            if let Some(i) = pick {
                let mut mine: Vec<_> = legs.iter().filter(|(e, n, _)| e.legs[*n].0 == i).collect();
                let total = mine.len();
                mine.sort_by_key(|(e, _, v)| (std::cmp::Reverse(v.unsigned_abs()), e.seq));
                out.obj_at("legs").s("account", CHART[i].code).s("name", CHART[i].name).n("total", total as i64).n("late", late);
                out.arr_at("rows");
                for (e, n, v) in mine.into_iter().take(10) {
                    out.obj()
                        .n("seq", i64::from(e.seq))
                        .s("eff", &date(e.eff))
                        .s("rec", &date(e.rec))
                        .s("class", e.class.name().unwrap_or("?"))
                        .s("memo", &format!("{} #{}", e.kind.label(), e.refno))
                        .s("period", &e.period())
                        .n("leg", *n as i64)
                        .n("legs", e.legs.len() as i64)
                        .big("amount", *v)
                        .s("id", &crate::hex(&e.digest[..6]))
                        .end_obj();
                }
                out.end_arr().end_obj();
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- statements.restate

fn registered(b: &Book, name: &str, known: u32, unit: u32) -> Result<(StatementDefinition, Statement), String> {
    let def = StatementDefinition::embedded(name).map_err(|e| e.to_string())?;
    let basis = if name == "income-statement" { Basis::Activity } else { Basis::Stock };
    let s = evaluate(&def, &input(b, basis, known, unit)).map_err(|e| e.to_string())?;
    Ok((def, s))
}

fn usd_spec(unit: u32) -> Vec<UnitFormatSpec> {
    vec![UnitFormatSpec { unit_id: unit, code: "USD".into(), scale: 2 }]
}

/// FY2025 alone, as a one-column statement, for the restatement diff.
fn fy2025(mut s: Statement) -> Statement {
    s.columns.remove(0);
    for line in &mut s.lines {
        line.amounts.remove(0);
    }
    s
}

fn restate(req: &Json, out: &mut Out) -> R {
    let b = book()?;
    let unit = usd()?;
    let which = if req.str("stmt") == Some("bs") { "bs" } else { "is" };
    let orig = b.mark("issued25");
    let now = known(req, &b).max(orig);
    out.n("orig_seq", i64::from(orig))
        .s("orig_day", &date(b.day_of(orig)))
        .n("now_seq", i64::from(now))
        .s("now_day", &date(b.day_of(now)));
    write_book(out, &b, now);
    // The restatement case's entries, as recorded.
    out.arr_at("case");
    for e in b.entries.iter().filter(|e| matches!(e.kind, Kind::Restatement | Kind::TaxReclass) || (e.kind == Kind::Reclose && DateDay(e.eff).year() == 2025)) {
        out.obj()
            .n("seq", i64::from(e.seq))
            .s("eff", &date(e.eff))
            .s("rec", &date(e.rec))
            .s("class", e.class.name().unwrap_or("?"))
            .s("memo", e.kind.label())
            .s("period", &e.period());
        out.arr_at("legs");
        for &(i, v) in &e.legs {
            out.arr().item_s(CHART[i].code).item_s(CHART[i].name).item_big(v).end_arr();
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    // The registered definition, through the crate's own restatement diff.
    let name = if which == "is" { "income-statement" } else { "balance-sheet" };
    let (def, a) = registered(&b, name, orig, unit)?;
    let (_, c) = registered(&b, name, now, unit)?;
    let ir = render_restatement_diff_ir(&fy2025(a), &fy2025(c), &def, &usd_spec(unit)).map_err(|e| e.to_string())?;
    out.obj_at("registered").s("markdown", &ir.markdown).s("digest", &crate::hex(&ir.digest().map_err(|e| e.to_string())?.0));
    out.arr_at("rows");
    if let Some(t) = ir.tables.first() {
        for MarkdownRow { line_code, footing, cells } in &t.rows {
            out.obj().s("code", line_code).s("footing", &format!("{footing:?}").to_lowercase());
            out.arr_at("cells");
            for c in cells {
                out.item_s(c);
            }
            out.end_arr().end_obj();
        }
    }
    out.end_arr().end_obj();
    // Larkspur's own definition, run at both sequences; the delta is the page's subtraction.
    let (ldef, la) = larkspur(&b, which, orig, unit)?;
    let (_, lc) = larkspur(&b, which, now, unit)?;
    out.arr_at("lines");
    for line in &ldef.lines {
        let formula = matches!(line.source, CustomLineSource::Formula { .. });
        let x = line_value(&la, &line.code, 1);
        let y = line_value(&lc, &line.code, 1);
        out.obj()
            .s("code", &line.code)
            .s("label", &line.label)
            .s("footing", footing(&ldef, &line.code, formula))
            .big("orig", x)
            .big("now", y)
            .big("delta", y - x)
            .n("effect", i64::from(polarity(&ldef, &line.code, 0)))
            .end_obj();
    }
    out.end_arr();
    // FY2025's equity roll-forward, as reported and as restated.
    let broken = req.bool("break") == Some(true);
    for (key, seq, s) in [("equity_orig", orig, &la), ("equity_now", now, &lc)] {
        let ni = if which == "is" {
            line_value(s, "net_income", 1)
        } else {
            line_value(&larkspur(&b, "is", seq, unit)?.1, "net_income", 1)
        };
        out.obj_at(key);
        write_equity(out, &b, 2025, seq, unit, ni, broken && key == "equity_now")?;
        out.end_obj();
    }
    Ok(())
}

// ---------------------------------------------------------------- statements.round

fn round(req: &Json, out: &mut Out) -> R {
    let b = book()?;
    let unit = usd()?;
    let k = known(req, &b);
    let law_name = req.str("law").unwrap_or("HalfEven");
    let law = RoundingLaw::from_name(law_name).ok_or_else(|| format!("no rounding law `{law_name}`"))?;
    let digits = u8::try_from(req.int("digits").unwrap_or(5)).map_err(|_| "digits out of range")?;
    let which = if req.str("stmt") == Some("is") { "is" } else { "bs" };
    let spec = PresentationRoundingSpec {
        rounding_law: law,
        scale_reduction_digits: digits,
        residual_line_code: "rounding".into(),
        residual_line_label: "Presentation rounding".into(),
    };
    let (def, s) = larkspur(&b, which, k, unit)?;
    let p = apply_presentation_rounding(&s, &def, &spec).map_err(|e| e.to_string())?;
    out.s("law", law.name())
        .n("law_id", i64::from(law.id()))
        .n("digits", i64::from(digits))
        .big("divisor", p.divisor)
        .s("digest", &crate::hex(&p.digest().map_err(|e| e.to_string())?.0))
        .n("known_at", i64::from(k));
    write_columns(out, &s);
    out.arr_at("lines");
    for line in &p.lines {
        let src = def.lines.iter().find(|l| l.code == line.code);
        let formula = src.is_some_and(|l| matches!(l.source, CustomLineSource::Formula { .. }));
        out.obj()
            .s("code", &line.code)
            .s("label", &line.label)
            .b("residual", line.is_residual_line)
            .s("footing", if line.is_residual_line { "none" } else { footing(&def, &line.code, formula) });
        if let Some(CustomLineSource::Formula { add, subtract }) = src.map(|l| &l.source) {
            out.arr_at("add");
            for x in add {
                out.item_s(x);
            }
            out.end_arr().arr_at("sub");
            for x in subtract {
                out.item_s(x);
            }
            out.end_arr();
        }
        write_amounts(out, "exact", &line.exact_amounts);
        write_amounts(out, "shown", &line.presented_amounts);
        write_amounts(out, "error", &line.rounding_errors);
        out.end_obj();
    }
    out.end_arr();
    // The registered balance sheet through the crate's document IR, rounded the same way.
    let (rdef, rs) = registered(&b, "balance-sheet", k, unit)?;
    let presented = apply_presentation_rounding(&rs, &CustomStatementDefinition::from_builtin(&rdef), &spec)
        .map_err(|e| e.to_string())?;
    match render_statement_ir(&rs, &rdef, &usd_spec(unit)).and_then(|ir| ir.with_presentation(&[presented])) {
        Ok(ir) => out.s("markdown", &ir.markdown),
        Err(e) => out.s("markdown_refused", &e.to_string()),
    };
    Ok(())
}

// ---------------------------------------------------------------- statements.custom

fn write_lint(out: &mut Out, lint: &StatementLintReport) {
    out.obj_at("lint")
        .b("clean", lint.is_clean())
        .n("covered", i64::from(lint.covered_leaf_count))
        .n("mapped", i64::from(lint.mapped_leaf_count));
    for (key, list) in [
        ("unmapped", &lint.unmapped_leaves),
        ("unknown", &lint.unknown_referenced_codes),
        ("summary", &lint.summary_referenced_codes),
        ("outside", &lint.outside_coverage_codes),
        ("empty_lines", &lint.empty_account_lines),
    ] {
        out.arr_at(key);
        for x in list {
            out.item_s(x);
        }
        out.end_arr();
    }
    out.arr_at("twice");
    for (code, lines) in &lint.multiply_mapped_leaves {
        out.arr().item_s(code);
        for l in lines {
            out.item_s(l);
        }
        out.end_arr();
    }
    out.end_arr();
    out.end_obj();
}

fn custom(req: &Json, out: &mut Out) -> R {
    let b = book()?;
    let unit = usd()?;
    let k = known(req, &b);
    let text = match req.str("preset") {
        Some(name) => {
            let text = preset(name)?;
            out.s("toml", &text);
            text
        }
        None => req.str("toml").unwrap_or("").to_string(),
    };
    let def = match CustomStatementDefinition::from_toml(&text) {
        Ok(def) => def,
        Err(e) => {
            out.b("parsed", false).s("error", &e.to_string());
            return Ok(());
        }
    };
    out.b("parsed", true);
    out.obj_at("def");
    write_definition(out, &def)?;
    out.end_obj();
    let chart = accounts();
    let lint = lint_custom_statement_definition(&def, &chart).map_err(|e| e.to_string())?;
    write_lint(out, &lint);
    // The chart as tiles: every leaf, the line(s) it maps to, its FY2026 balance.
    let basis = if def.kind == StatementKind::IncomeStatement { Basis::Activity } else { Basis::Stock };
    let sums = fold(&b, fiscal(2026, basis, k));
    let covered = def.kind.covered_types();
    out.arr_at("tiles");
    for (i, x) in CHART.iter().enumerate() {
        let mut lines: Vec<&str> = lint.mappings.iter().filter(|(c, _)| c == x.code).map(|(_, l)| l.as_str()).collect();
        if let Some((_, many)) = lint.multiply_mapped_leaves.iter().find(|(c, _)| c == x.code) {
            lines = many.iter().map(String::as_str).collect();
        }
        out.obj()
            .s("code", x.code)
            .s("name", x.name)
            .s("type", type_name(x.ty))
            .b("covered", covered.contains(&x.ty))
            .big("balance", sums[i].0 - sums[i].1);
        out.arr_at("lines");
        for l in lines {
            out.item_s(l);
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    match evaluate_custom(&def, &input(&b, basis, k, unit)) {
        Ok(s) => {
            out.obj_at("statement");
            let bytes = s.canonical_bytes().map_err(|e| e.to_string())?;
            out.s("page_hash", &crate::hex(&fa_verify::blake3::hash(&bytes)));
            write_columns(out, &s);
            out.arr_at("values");
            for line in &s.lines {
                out.obj().s("code", &line.code);
                write_amounts(out, "amounts", &line.amounts);
                out.end_obj();
            }
            out.end_arr().end_obj();
        }
        Err(e) => write_refusal(out, &e),
    }
    Ok(())
}

// ---------------------------------------------------------------- statements.query

/// Days of a monthly period code `FYyyyy-Pmm`: [first, last].
fn period_days(code: &str) -> Option<(i32, i32)> {
    let rest = code.strip_prefix("FY")?;
    let (y, p) = rest.split_once("-P")?;
    if y.len() != 4 || p.len() != 2 {
        return None;
    }
    let y: i32 = y.parse().ok()?;
    let p: u8 = p.parse().ok()?;
    if !(2024..=2027).contains(&y) || !(1..=12).contains(&p) {
        return None;
    }
    let first = DateDay::from_ymd(y, p, 1).ok()?;
    Some((first.0, first.month_end().0))
}

fn issuance(b: &Book, year: i32) -> Option<u32> {
    match year {
        2025 => Some(b.mark("issued25")),
        2026 => Some(b.mark("issued26")),
        2024 => Some(b.seq_at(dd(2025, 2, 27))),
        _ => None,
    }
}

/// The last sequence recorded before an RFC3339 instant. This page's book stamps each commit
/// with a day only, so an instant reads every commit of the days before it and none of its own.
fn instant(b: &Book, text: &str) -> Result<u32, String> {
    let day = DateDay::parse(text.get(..10).unwrap_or("")).map_err(|_| format!("`{text}` is not an RFC3339 instant"))?;
    Ok(b.seq_at(day.0 - 1))
}

fn query(req: &Json, out: &mut Out) -> R {
    let text = req.str("text").unwrap_or("");
    let profiled = match fa_query::rewrite(text) {
        Ok(p) => p,
        Err(r) => {
            out.obj_at("refusal")
                .s("law", &format!("{:?}", r.law))
                .n("at", r.at as i64)
                .s("message", &r.message)
                .s("fix", &r.fix)
                .end_obj();
            return Ok(());
        }
    };
    let b = book()?;
    let unit = usd()?;
    // What fa-query compiled.
    out.obj_at("profiled");
    match &profiled.known_at {
        fa_query::KnownAt::Head => out.s("known_at", "HEAD"),
        fa_query::KnownAt::Seq(n) => out.s("known_at", &format!("SEQ {n}")),
        fa_query::KnownAt::Instant(s) => out.s("known_at", &format!("instant {s}")),
        fa_query::KnownAt::Reported(fa_query::Reported::Originally) => out.s("known_at", "as originally reported"),
        fa_query::KnownAt::Reported(fa_query::Reported::IssuedTo(a)) => out.s("known_at", &format!("as issued to {a}")),
        fa_query::KnownAt::Reported(fa_query::Reported::In(c)) => out.s("known_at", &format!("as reported in {c}")),
    };
    out.opt_s("period", profiled.period.as_deref())
        .opt_s("branch", profiled.branch.as_deref())
        .b("certify", profiled.certify);
    match &profiled.effective {
        Some(fa_time::EffectiveSelector::AsOf(d)) => out.s("effective", &format!("on or before {}", d.render())),
        Some(fa_time::EffectiveSelector::Range { start, end }) => {
            out.s("effective", &format!("from {} up to, not including, {}", start.render(), end.render()))
        }
        Some(other) => out.s("effective", &format!("{other:?}")),
        None => out.null("effective"),
    };
    let selection = match &profiled.selection {
        fa_query::Selection::Native(_) => "native read".to_string(),
        fa_query::Selection::TrialBalance => "CALL fa.trial_balance".to_string(),
        fa_query::Selection::ExplainBalance { account } => format!("CALL fa.explain_balance('{account}')"),
        fa_query::Selection::OpenItems { account } => format!("CALL fa.open_items({})", account.as_deref().unwrap_or("")),
        fa_query::Selection::Statement { definition } => format!("CALL fa.statement('{definition}')"),
        fa_query::Selection::AccessLog { reader } => format!("CALL fa.access_log({})", reader.as_deref().unwrap_or("")),
        fa_query::Selection::Procedure { id, arguments } => format!("CALL fa.{id} with {} argument(s)", arguments.len()),
    };
    out.s("selection", &selection);
    out.end_obj();

    // Resolving the coordinate against this page's book.
    let periods: Option<Vec<String>> = profiled.period.as_ref().map(|p| match p.split_once("..") {
        Some((a, z)) => vec![a.trim_matches('\'').to_string(), z.trim_matches('\'').to_string()],
        None => vec![p.clone()],
    });
    let resolved: Result<(u32, String), String> = (|| {
        if let Some(branch) = &profiled.branch {
            return Err(format!("this book has no branch `{branch}`: no scenario or draft was ever forked from it"));
        }
        let first_period = periods.as_ref().and_then(|p| p.first().cloned());
        Ok(match &profiled.known_at {
            fa_query::KnownAt::Head => (b.head, format!("HEAD, the last commit, recorded {}", date(b.head_day))),
            fa_query::KnownAt::Seq(n) => {
                let n = u32::try_from(*n).ok().filter(|n| *n >= 1 && *n <= b.head).ok_or_else(|| {
                    format!("sequence {n} is outside this book's history, 1 to {}", b.head)
                })?;
                (n, format!("recorded {}", date(b.day_of(n))))
            }
            fa_query::KnownAt::Instant(s) => {
                let n = instant(&b, s)?;
                (n, format!("the last commit recorded before {s}, on {}; this book stamps commits by day", date(b.day_of(n))))
            }
            fa_query::KnownAt::Reported(how) => {
                let code = first_period.ok_or("a restatement view needs FOR PERIOD")?;
                let (start, _) = period_days(&code).ok_or_else(|| format!("this book has no period `{code}`"))?;
                let y = DateDay(start).year();
                match how {
                    fa_query::Reported::In(c) => {
                        return Err(format!("this page retains no statement certificates, so `{c}` names nothing it can read"));
                    }
                    fa_query::Reported::IssuedTo(a) if !matches!(a.as_str(), "board" | "lender") => {
                        return Err(format!("FY{y}'s statements were issued to the board and the lender, not to `{a}`"));
                    }
                    _ => {}
                }
                let n = issuance(&b, y).ok_or_else(|| format!("no statements for FY{y} have been issued or locked yet"))?;
                (n, format!("FY{y}'s statements were issued on {}", date(b.day_of(n))))
            }
        })
    })();
    let (seq, note) = match resolved {
        Ok(x) => x,
        Err(e) => {
            out.s("unresolved", &e);
            return Ok(());
        }
    };
    out.obj_at("resolved").n("seq", i64::from(seq)).s("note", &note).end_obj();
    let span = match &periods {
        Some(list) => {
            let mut days = Vec::new();
            for code in list {
                days.push(period_days(code).ok_or_else(|| format!("this book has no period `{code}`")));
            }
            match days.into_iter().collect::<Result<Vec<_>, _>>() {
                Ok(d) => Some((d[0].0, d[d.len() - 1].1)),
                Err(e) => {
                    out.s("unresolved", &e);
                    return Ok(());
                }
            }
        }
        None => None,
    };
    if let Some((a, z)) = span {
        if a > z {
            out.s("unresolved", "the period range runs backwards");
            return Ok(());
        }
        out.obj_at("span").s("from", &date(a)).s("through", &date(z)).end_obj();
    }
    match &profiled.selection {
        fa_query::Selection::Native(native) => {
            let bound = match (native.period_range(), span) {
                (true, Some((a, z))) => native.bind_period_range(a, z + 1),
                _ => native.clone(),
            };
            out.obj_at("native").s("statement", &bound.statement(u64::from(seq))).b("period_range", native.period_range());
            if let Some(plan) = native.aggregation() {
                out.arr_at("aggregate");
                for c in &plan.columns {
                    let what = match &c.value {
                        fa_query::Value::Key(i) => format!("group key, native column {i}"),
                        fa_query::Value::Aggregate { function, native, amount } => format!(
                            "{function:?} of {}{}",
                            native.map_or("rows".to_string(), |i| format!("native column {i}")),
                            if *amount { ", an amount: summed exactly per unit, a null refused" } else { "" }
                        ),
                        fa_query::Value::DistinctAmountCount { .. } => "distinct leg amounts".to_string(),
                    };
                    out.arr().item_s(&c.name).item_s(&what).end_arr();
                }
                out.end_arr();
            }
            out.b("open_amount", native.open_amount().is_some()).end_obj();
        }
        fa_query::Selection::Statement { definition } => {
            let Some((a, z)) = span else {
                out.s("unresolved", "fa.statement reads the statement's FOR PERIOD; name one");
                return Ok(());
            };
            let def = match StatementDefinition::embedded(definition) {
                Ok(d) => d,
                Err(e) => {
                    out.s("unresolved", &e.to_string());
                    return Ok(());
                }
            };
            let activity = def.kind() == StatementKind::IncomeStatement;
            let w = if activity {
                Window { from: Some(a), through: z, known: seq, skip_closing: true }
            } else {
                Window { from: None, through: z, known: seq, skip_closing: false }
            };
            let mut list: Vec<String> = periods.clone().unwrap_or_default();
            list.dedup();
            let source = StatementInput {
                book_id: BOOK,
                branch_id: Id128::TRUNK,
                known_at: u64::from(seq),
                accounts: accounts(),
                units: vec![unit],
                columns: vec![ColumnInput {
                    label: profiled.period.clone().unwrap_or_default(),
                    periods: list,
                    effective_from: w.from.map(DateDay),
                    effective_through: DateDay(z),
                    balances: balances(&fold(&b, w), unit, |_| true),
                }],
            };
            match evaluate(&def, &source) {
                Ok(s) => {
                    out.obj_at("statement").s("title", def.title());
                    out.arr_at("rows");
                    for (line, src) in s.lines.iter().zip(def.lines()) {
                        out.arr()
                            .item_s(&line.code)
                            .item_s(&line.label)
                            .item_big(line.amounts[0])
                            .item_s(if matches!(src.source, LineSource::Formula { .. }) { "formula" } else { "accounts" })
                            .end_arr();
                    }
                    out.end_arr().end_obj();
                }
                Err(e) => write_refusal(out, &e),
            }
        }
        fa_query::Selection::TrialBalance | fa_query::Selection::ExplainBalance { .. } => {
            let Some((_, z)) = span else {
                out.s("unresolved", "name the period with FOR PERIOD");
                return Ok(());
            };
            let only = match &profiled.selection {
                fa_query::Selection::ExplainBalance { account } => match index_of(account) {
                    Some(i) => Some(i),
                    None => {
                        out.s("unresolved", &format!("this book has no leaf account `{account}`"));
                        return Ok(());
                    }
                },
                _ => None,
            };
            let w = Window { from: None, through: z, known: seq, skip_closing: false };
            let sums = fold(&b, w);
            out.obj_at("balances").s("through", &date(z));
            out.arr_at("rows");
            for (i, x) in CHART.iter().enumerate() {
                if only.is_some_and(|o| o != i) || (sums[i].0 == 0 && sums[i].1 == 0 && only.is_none()) {
                    continue;
                }
                out.arr().item_s(x.code).item_s(x.name).item_big(sums[i].0).item_big(sums[i].1).end_arr();
            }
            out.end_arr();
            if let Some(i) = only {
                let legs = b.entries.iter().filter(|e| included(e, w)).flat_map(|e| e.legs.iter()).filter(|(j, _)| *j == i).count();
                out.n("legs", legs as i64);
            }
            out.end_obj();
        }
        fa_query::Selection::OpenItems { .. } => {
            out.s("unresolved", "open items need settlement links between legs; this synthetic book records lockbox deposits against the receivables account in daily totals, so it has none to read");
        }
        fa_query::Selection::AccessLog { .. } => {
            out.s("unresolved", "this book has no bound sessions, so it records no access events");
        }
        fa_query::Selection::Procedure { id, .. } => {
            out.s("unresolved", &format!("`fa.{id}` is a Lantern procedure; fa-lantern needs fgdb's storage layer, which has no WebAssembly build yet"));
        }
    }
    Ok(())
}
