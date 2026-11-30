//! Ops for chapter 09, Capital projects, each named `projects.<op>`.
//!
//! - `projects.book`: a synthetic 36-month copper concentrator project run on the reference
//!   oracle (`fa-reference`). The authorized budget's WBS lines are balance limits, purchase
//!   commitments are two-phase holds posted as atomic batches, certified invoices resolve them
//!   (a part-certified invoice through fa-money's registered proportional-post law), borrowing
//!   costs are capitalized until the plant is placed in service, owner's costs are spread over
//!   the register by fa-money's largest-remainder law, and depreciation and depletion are
//!   fa-money's cumulative straight-line law. The lead schedules and balance sheets come from
//!   fa-statements over the oracle's folds.
//! - `projects.policy`: a capitalization policy written as a Canon rule (fa-canon), compiled and
//!   evaluated over a batch of supplier invoices.
//! - `projects.allocate`: one overhead pool spread over up to 4,096 tagged assets by every
//!   allocation and rounding law in fa-money, with the portable receipt and its replay.
//! - `projects.deplete`: units-of-production depletion over a life-of-mine plan with a reserve
//!   revision, against rate-per-tonne rounding, and one straight-line schedule.
//!
//! Every amount is an integer mantissa in USD cents. Nothing here is a float, except the
//! fractional remainders `projects.allocate` reports for drawing.

use std::collections::BTreeMap;

use fa_money::proportional_post::{HeldLeg, ProportionalPostLaw, ProportionalPostRequest};
use fa_money::{Amount, ArithmeticBudget, BudgetLimits, Rate, RoundingLaw, UnitId};
use fa_reference::{Account, BatchVerdict, Intent, Leg, Limit, Oracle, Resolve, Side, Verdict};
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};

use crate::R;
use crate::json::{Json, Out};

/// Runs `op` if it belongs to this chapter.
pub fn handle(op: &str, req: &Json, out: &mut Out) -> Option<R> {
    Some(match op {
        "projects.book" => book(req, out),
        "projects.policy" => policy(req, out),
        "projects.allocate" => allocate(req, out),
        "projects.deplete" => deplete(req, out),
        _ => return None,
    })
}

// ------------------------------------------------------------------ the project

const USD: u32 = 0;
/// The board's authorization, contingency included: 1,250,000,000.00 USD.
const AFE_TOTAL: i128 = 125_000_000_000;
/// The project finance facility's rate: 6.85% a year, actual/360.
const RATE_BP: i128 = 685;
/// Construction runs January 2025 to March 2027; the plant is placed in service on 1 April 2027.
const IN_SERVICE: u8 = 27;
const MONTHS: u8 = 36;

struct Wbs {
    code: &'static str,
    name: &'static str,
    afe: i128,
}

const WBS: [Wbs; 8] = [
    Wbs { code: "100", name: "Site preparation and earthworks", afe: 7_450_000_000 },
    Wbs { code: "200", name: "Crushing and overland conveyor", afe: 13_180_000_000 },
    Wbs { code: "300", name: "Grinding", afe: 29_640_000_000 },
    Wbs { code: "400", name: "Flotation and regrind", afe: 14_260_000_000 },
    Wbs { code: "500", name: "Tailings storage facility", afe: 11_890_000_000 },
    Wbs { code: "600", name: "Power and water", afe: 8_930_000_000 },
    Wbs { code: "700", name: "EPCM and owner's costs", afe: 15_620_000_000 },
    Wbs { code: "800", name: "Pre-strip and mine development", afe: 14_200_000_000 },
];
const GRINDING: usize = 2;
const SUPPLEMENT: &str = "1710-300S";
const IDC: &str = "1710-900";

fn cip(w: usize) -> String {
    format!("1710-{}", WBS[w].code)
}

enum Bill {
    /// (month, weight): one invoice per milestone.
    Milestones(&'static [(u8, u128)]),
    /// Monthly progress claims from the first month to the last, on an S-curve.
    Progress(u8, u8),
}

struct Pkg {
    id: &'static str,
    wbs: usize,
    name: &'static str,
    estimate: i128,
    award: u8,
    value: i128,
    bill: Bill,
    retention: bool,
    /// (billing event, certified share): an invoice certified below its commitment.
    certs: &'static [(usize, &'static str)],
    /// The month the package first appears in the forecast.
    known: u8,
}

const fn pkg(
    id: &'static str,
    wbs: usize,
    name: &'static str,
    estimate: i128,
    award: u8,
    value: i128,
    bill: Bill,
    retention: bool,
    certs: &'static [(usize, &'static str)],
) -> Pkg {
    Pkg { id, wbs, name, estimate, award, value, bill, retention, certs, known: 0 }
}

const CO: &str = "CO-17";

const PACKAGES: [Pkg; 24] = [
    pkg("P101", 0, "Bulk earthworks and haul roads", 4_820_000_000, 0, 4_687_341_250, Bill::Progress(1, 9), true, &[]),
    pkg("P102", 0, "Concrete batch plant and aggregates", 980_000_000, 1, 1_021_490_600, Bill::Progress(2, 14), true, &[]),
    pkg("P103", 0, "Construction camp, 1,200 beds", 1_540_000_000, 0, 1_596_230_000, Bill::Milestones(&[(1, 30), (3, 40), (5, 30)]), false, &[]),
    pkg("P201", 1, "Primary gyratory crusher, supply", 2_150_000_000, 2, 2_284_615_000, Bill::Milestones(&[(2, 10), (5, 20), (10, 50), (13, 20)]), false, &[]),
    pkg("P202", 1, "Overland conveyor, 6.8 km", 6_400_000_000, 4, 6_197_754_025, Bill::Progress(6, 20), true, &[(8, "0.924")]),
    pkg("P203", 1, "Crusher building and civil works", 2_630_000_000, 5, 2_741_398_075, Bill::Progress(7, 17), true, &[]),
    pkg("P204", 1, "Stockpile reclaim feeders", 1_360_000_000, 8, 1_295_871_000, Bill::Milestones(&[(8, 15), (12, 60), (17, 25)]), false, &[]),
    pkg("P301", 2, "SAG mill, 40 ft, 28 MW, supply", 7_900_000_000, 1, 7_845_260_000, Bill::Milestones(&[(1, 10), (4, 25), (11, 35), (15, 20), (24, 10)]), false, &[(3, "0.985")]),
    pkg("P302", 2, "Ball mills, two 26 ft, supply", 6_600_000_000, 2, 6_498_121_500, Bill::Milestones(&[(2, 10), (6, 25), (12, 35), (16, 20), (24, 10)]), false, &[]),
    pkg("P303", 2, "Grinding building and mill foundations", 5_200_000_000, 6, 5_473_644_280, Bill::Progress(7, 18), true, &[]),
    pkg("P304", 2, "Grinding mechanical and piping installation", 6_100_000_000, 10, 6_124_087_535, Bill::Progress(12, 25), true, &[]),
    pkg("P305", 2, "Cyclone clusters and slurry pumps", 2_400_000_000, 9, 2_368_490_000, Bill::Milestones(&[(9, 20), (14, 60), (19, 20)]), false, &[]),
    Pkg { id: CO, wbs: GRINDING, name: "Change order 17: mill foundation redesign", estimate: 2_175_000_000, award: 18, value: 2_175_000_000, bill: Bill::Progress(19, 24), retention: true, certs: &[], known: 15 },
    pkg("P401", 3, "Flotation cells, twelve 630 m³, supply", 3_850_000_000, 5, 3_791_532_000, Bill::Milestones(&[(5, 10), (10, 30), (16, 40), (22, 20)]), false, &[(2, "0.9725")]),
    pkg("P402", 3, "Regrind mills and concentrate thickener", 2_900_000_000, 7, 2_980_415_550, Bill::Milestones(&[(7, 10), (13, 40), (18, 35), (24, 15)]), false, &[]),
    pkg("P403", 3, "Flotation building, mechanical and electrical", 7_100_000_000, 11, 6_841_273_065, Bill::Progress(12, 25), true, &[]),
    pkg("P501", 4, "Tailings starter embankment", 8_600_000_000, 3, 8_326_710_940, Bill::Progress(4, 22), true, &[(11, "0.9612")]),
    pkg("P502", 4, "Tailings pipeline and return water", 2_750_000_000, 12, 2_684_533_000, Bill::Progress(14, 24), true, &[]),
    pkg("P601", 5, "220 kV transmission line, 48 km", 4_100_000_000, 2, 4_231_560_000, Bill::Progress(4, 16), true, &[]),
    pkg("P602", 5, "Main substation and switchgear", 2_800_000_000, 6, 2_719_048_000, Bill::Milestones(&[(6, 15), (12, 45), (18, 30), (23, 10)]), false, &[]),
    pkg("P603", 5, "Raw water pipeline and pump station", 1_750_000_000, 4, 1_688_294_535, Bill::Progress(6, 15), true, &[]),
    pkg("P701", 6, "EPCM services", 11_400_000_000, 0, 11_264_000_000, Bill::Progress(0, 26), false, &[]),
    pkg("P801", 7, "Pre-strip mining, 38 Mt of waste", 11_800_000_000, 8, 12_138_804_720, Bill::Progress(10, 26), true, &[]),
    pkg("P802", 7, "Haul road and dewatering bores", 2_100_000_000, 9, 2_041_289_060, Bill::Progress(10, 19), true, &[]),
];
/// Owner's team, insurance and permits (WBS 700): accrued monthly, never committed.
const OWNERS_COSTS: i128 = 4_118_462_037;

struct Comp {
    account: &'static str,
    name: &'static str,
    wbs: usize,
    /// Useful life in months, straight line; `None` is units of production.
    life: Option<u32>,
}

const COMPONENTS: [Comp; 7] = [
    Comp { account: "1811", name: "Crusher and overland conveyor", wbs: 1, life: Some(300) },
    Comp { account: "1812", name: "SAG and ball mills", wbs: 2, life: Some(300) },
    Comp { account: "1813", name: "Flotation and regrind", wbs: 3, life: Some(240) },
    Comp { account: "1814", name: "Tailings storage facility", wbs: 4, life: Some(264) },
    Comp { account: "1815", name: "Power line and water supply", wbs: 5, life: Some(360) },
    Comp { account: "1816", name: "Site infrastructure and camp", wbs: 0, life: Some(180) },
    Comp { account: "1660", name: "Mine development (pre-strip)", wbs: 7, life: None },
];
/// Proven and probable ore reserve the development is depleted over, in tonnes.
const RESERVE_T: u32 = 412_600_000;
/// Ore mined April to December 2027, in tonnes: the ramp-up.
const MINED_2027: [u32; 9] = [
    1_048_316, 1_213_870, 1_342_055, 1_388_214, 1_401_662, 1_356_908, 1_412_377, 1_374_521, 1_420_093,
];

/// Other accounts: code, name, type tag (1 asset, 2 liability, 3 equity, 5 expense).
const OTHER: [(&str, &str, u8); 11] = [
    ("1000", "Cash", 1),
    ("1659", "Accumulated depletion", 1),
    ("1819", "Accumulated depreciation", 1),
    ("2010", "Accounts payable", 2),
    ("2020", "Retention payable", 2),
    ("2400", "Project finance facility", 2),
    ("3100", "Sponsor equity", 3),
    ("5300", "Cost of sales: depletion", 5),
    ("6200", "Cost of sales: depreciation", 5),
    ("7100", "Interest expense", 5),
    (IDC, "CIP: capitalized borrowing costs", 1),
];

fn ym(m: u8) -> (i32, u8) {
    (2025 + i32::from(m / 12), m % 12 + 1)
}

fn date(m: u8, d: u8) -> Result<DateDay, String> {
    let (y, mo) = ym(m);
    DateDay::from_ymd(y, mo, d).map_err(|e| format!("{e:?}"))
}

fn month_end(m: u8) -> Result<DateDay, String> {
    let (y, mo) = ym(m + 1);
    Ok(DateDay(DateDay::from_ymd(y, mo, 1).map_err(|e| format!("{e:?}"))?.0 - 1))
}

fn days_in(m: u8) -> Result<i128, String> {
    Ok(i128::from(month_end(m)?.0 - date(m, 1)?.0 + 1))
}

const MONTH_NAMES: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn label(m: u8) -> String {
    let (y, mo) = ym(m);
    format!("{} {y}", MONTH_NAMES[usize::from(mo - 1)])
}

fn leg(side: Side, account: &str, m: i128) -> Leg {
    Leg { side, account: account.into(), unit: USD, entity: None, mantissa: m }
}

fn intent(class: &str, date: DateDay, key: String, legs: Vec<Leg>) -> Intent {
    Intent {
        class: class.into(),
        date,
        discriminator: None,
        legs,
        key: key.into_bytes(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    }
}

fn split(total: i128, weights: &[u128]) -> Result<Vec<i128>, String> {
    Ok(fa_money::largest_remainder(Amount::new(UnitId(USD), total), weights)
        .map_err(|e| format!("{e:?}"))?
        .into_iter()
        .map(|a| a.mantissa)
        .collect())
}

/// The billing events of a package: (month, amount), conserving its value exactly.
fn schedule(p: &Pkg, value: i128) -> Result<Vec<(u8, i128)>, String> {
    let (months, weights): (Vec<u8>, Vec<u128>) = match p.bill {
        Bill::Milestones(list) => list.iter().copied().unzip(),
        Bill::Progress(a, b) => {
            let n = u128::from(b - a) + 1;
            (a..=b).map(|m| (m, (u128::from(m - a) + 1) * (n - u128::from(m - a)))).unzip()
        }
    };
    Ok(months.into_iter().zip(split(value, &weights)?).collect())
}

/// Half-even rounding of `num / den` for nonnegative values, by fa-money's registered law.
fn half_even(num: i128, den: i128) -> Result<i128, String> {
    let (n, d) = (num.unsigned_abs(), den.unsigned_abs());
    RoundingLaw::HalfEven
        .apply_magnitude(n / d, n % d, d, false)
        .and_then(|v| i128::try_from(v).ok())
        .ok_or_else(|| "rounding overflow".to_string())
}

fn cumulative(cost: i128, elapsed: u32, life: u32, law: RoundingLaw) -> Result<i128, String> {
    let unit = UnitId(USD);
    fa_money::straight_line::cumulative(Amount::new(unit, cost), Amount::new(unit, 0), elapsed, life, law)
        .map(|a| a.mantissa)
        .map_err(|e| e.to_string())
}

struct Cert {
    pkg: usize,
    event: usize,
    rate: &'static str,
    /// The common target both sides share, rounded once from the held total.
    target: i128,
    /// (ordinal, held, floor, remainder numerator, +1 from the largest remainder, posted, released)
    legs: Vec<(u16, i128, i128, u128, u8, i128, i128)>,
}

struct Refusal {
    month: u8,
    key: String,
    member: Option<usize>,
    code: &'static str,
    account: String,
    admissible: i128,
    requested: i128,
}

struct Snapshot {
    entries: usize,
    eac: i128,
    contingency: i128,
    unfunded: i128,
    idc: i128,
}

struct PkgState {
    awarded: Option<u8>,
    account: String,
    holds: Vec<(u8, usize, i128)>,
    posted: i128,
    released: i128,
    refused: bool,
}

struct Book {
    o: Oracle,
    reasons: Vec<&'static str>,
    pkgs: Vec<PkgState>,
    certs: Vec<Cert>,
    refusals: Vec<Refusal>,
    months: Vec<Snapshot>,
    supplement: Option<(u8, i128)>,
    accounts: Vec<(String, String, u8)>,
    limits: Vec<(String, i128)>,
    co: i128,
    register: Vec<[i128; 5]>,
    transfer_index: usize,
    /// Retention held at practical completion, and the half released then.
    retention: (i128, i128),
}

impl Book {
    fn post(&mut self, i: Intent, reason: &'static str) -> Result<usize, String> {
        match self.o.post(&i) {
            Verdict::Posted { index, .. } => {
                self.reasons.push(reason);
                if self.reasons.len() != index + 1 {
                    return Err("journal index out of step".into());
                }
                Ok(index)
            }
            Verdict::Recorded { index } => Ok(index),
            Verdict::Refused { code } => Err(format!(
                "the oracle refused {} ({code})",
                String::from_utf8_lossy(&i.key)
            )),
        }
    }

    fn add_account(&mut self, code: &str, name: &str, ty: u8) {
        self.o.add_account(Account { code: code.into(), is_leaf: true, unit: Some(USD) });
        self.accounts.push((code.into(), name.into(), ty));
    }

    fn limit(&mut self, code: &str, upper: i128) {
        self.o.set_limit(code, Limit { normal: Side::Debit, lower: None, upper: Some(upper), per_period: false });
        self.limits.push((code.into(), upper));
    }

    /// Net posted and outstanding reserved debits on an account after the first `entries` entries.
    fn cell(&self, account: &str, entries: usize) -> (i128, i128) {
        let a = self.o.availability_known(account, None, self.o.known_after(entries));
        let v = |x: &fa_reference::Int| x.to_i128().unwrap_or(0);
        (v(&a.debits_posted) - v(&a.credits_posted), v(&a.debits_pending) - v(&a.credits_pending))
    }

    fn balance(&self, account: &str, day: DateDay) -> i128 {
        self.o
            .stock_known(day, self.o.known())
            .iter()
            .filter(|((a, _), _)| a == account)
            .map(|(_, c)| c.debits.to_i128().unwrap_or(0) - c.credits.to_i128().unwrap_or(0))
            .sum()
    }

    /// Commit a package: every billing event is a hold, and the holds post as one atomic batch.
    fn award(&mut self, p: usize, m: u8, account: &str) -> Result<Result<(), (Option<usize>, &'static str)>, String> {
        let pk = &PACKAGES[p];
        let value = if pk.id == CO { self.co } else { pk.value };
        let day = date(m, 8)?;
        let mut members = Vec::new();
        let events = schedule(pk, value)?;
        for (k, (_, amount)) in events.iter().enumerate() {
            let mut legs = vec![leg(Side::Debit, account, *amount)];
            if pk.retention {
                let parts = split(*amount, &[9, 1])?;
                legs.push(leg(Side::Credit, "2010", parts[0]));
                legs.push(leg(Side::Credit, "2020", parts[1]));
            } else {
                legs.push(leg(Side::Credit, "2010", *amount));
            }
            members.push(intent("Pending", day, format!("{}-{account}-hold-{}", pk.id, k + 1), legs));
        }
        let key = format!("{}-{account}-award", pk.id);
        match self.o.post_batch(key.as_bytes(), &members) {
            BatchVerdict::Posted { indices } => {
                let st = &mut self.pkgs[p];
                st.awarded = Some(m);
                st.account = account.into();
                st.holds = events.iter().zip(&indices).map(|((month, amount), i)| (*month, *i, *amount)).collect();
                for _ in &indices {
                    self.reasons.push("commitment");
                }
                Ok(Ok(()))
            }
            BatchVerdict::Recorded { .. } => Err("an award was recorded twice".into()),
            BatchVerdict::Refused { member, code } => Ok(Err((member, code))),
        }
    }

    /// The invoice for one billing event resolves its hold: in full, or for the certified share.
    fn invoice(&mut self, p: usize, event: usize, m: u8) -> Result<(), String> {
        let pk = &PACKAGES[p];
        let (_, target, _) = self.pkgs[p].holds[event];
        let held: Vec<Leg> = self.o.entries()[target].legs.clone();
        let cert = pk.certs.iter().find(|(e, _)| *e == event).map(|(_, r)| *r);
        let mut legs = Vec::new();
        let mut ordinals = Vec::new();
        let mut released = 0i128;
        match cert {
            None => {
                for (k, l) in held.iter().enumerate() {
                    legs.push(l.clone());
                    ordinals.push(k as u16);
                }
            }
            Some(rate_text) => {
                let cx = asupersync::Cx::detached_cancel_context();
                let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 8192);
                let rate = Rate::from_decimal(&mut budget, rate_text).map_err(|e| format!("{e:?}"))?;
                let request = ProportionalPostRequest {
                    law: ProportionalPostLaw::BalancedLargestRemainder,
                    rate,
                    legs: held
                        .iter()
                        .enumerate()
                        .map(|(k, l)| HeldLeg {
                            source_ordinal: k as u16,
                            amount: Amount::new(UnitId(USD), l.mantissa),
                            side: if l.side == Side::Debit { fa_money::Side::Debit } else { fa_money::Side::Credit },
                            legal_entity: None,
                        })
                        .collect(),
                };
                let outcome = request.execute(&mut budget).map_err(|e| e.to_string())?;
                let mut rows = Vec::new();
                for r in outcome.legs() {
                    let k = usize::from(r.source_ordinal);
                    rows.push((
                        r.source_ordinal,
                        held[k].mantissa,
                        r.floor.mantissa,
                        r.remainder_numerator,
                        r.rounding_increment,
                        r.posted.mantissa,
                        r.released.mantissa,
                    ));
                    if r.posted.mantissa > 0 {
                        legs.push(Leg { mantissa: r.posted.mantissa, ..held[k].clone() });
                        ordinals.push(r.source_ordinal);
                    }
                    if held[k].side == Side::Debit {
                        released += r.released.mantissa;
                    }
                }
                let target = rows.iter().filter(|r| held[usize::from(r.0)].side == Side::Debit).map(|r| r.5).sum();
                self.certs.push(Cert { pkg: p, event, rate: rate_text, target, legs: rows });
            }
        }
        let posted: i128 = legs.iter().filter(|l| l.side == Side::Debit).map(|l| l.mantissa).sum();
        let mut i = intent("Resolution", date(m, 25)?, format!("{}-invoice-{}", pk.id, event + 1), legs);
        i.resolves = Some(Resolve { target, posts: Some(ordinals) });
        let reason = if matches!(pk.bill, Bill::Milestones(_)) { "milestone invoice" } else { "progress claim" };
        self.post(i, reason)?;
        let st = &mut self.pkgs[p];
        st.posted += posted;
        st.released += released;
        Ok(())
    }
}

fn run_book(co: i128, allow_supplement: bool) -> Result<Book, String> {
    if co <= 0 || co > 4_000_000_000 {
        return Err("the change order must be between 0.01 and 40,000,000.00 USD".into());
    }
    let calendar = FiscalCalendar::monthly("cal", 1, 1).map_err(|e| format!("{e:?}"))?;
    let mut b = Book {
        o: Oracle::new(calendar.clone()),
        reasons: Vec::new(),
        pkgs: PACKAGES
            .iter()
            .map(|_| PkgState { awarded: None, account: String::new(), holds: Vec::new(), posted: 0, released: 0, refused: false })
            .collect(),
        certs: Vec::new(),
        refusals: Vec::new(),
        months: Vec::new(),
        supplement: None,
        accounts: Vec::new(),
        limits: Vec::new(),
        co,
        register: Vec::new(),
        transfer_index: 0,
        retention: (0, 0),
    };
    for (w, item) in WBS.iter().enumerate() {
        b.add_account(&cip(w), &format!("CIP: {} {}", item.code, item.name), 1);
        b.limit(&cip(w), item.afe);
    }
    for (code, name, ty) in OTHER {
        b.add_account(code, name, ty);
    }
    for c in &COMPONENTS {
        b.add_account(c.account, c.name, 1);
    }
    for fy in 2025..=2027 {
        b.o.create_periods(fy);
        for p in calendar.periods_for_year(fy).map_err(|e| format!("{e:?}"))? {
            if p.ordinal <= 12 {
                b.o.transition(&p.code, PeriodTransition::Open)
                    .map_err(|code| format!("opening {}: {code}", p.code))?;
            }
        }
    }
    let owners = split(OWNERS_COSTS, &(0..=26u128).map(|m| 30 + m * 2).collect::<Vec<_>>())?;
    let mut ap_by_month = vec![0i128; usize::from(MONTHS) + 1];
    let mut facility = 0i128;
    let mut idc = 0i128;
    let mut costs: Vec<i128> = Vec::new();
    let mut dep_done = [0i128; 7];
    let mut mined = 0u32;
    for m in 0..MONTHS {
        if m == IN_SERVICE {
            place_in_service(&mut b, m, &mut costs)?;
        }
        // Commitments.
        for p in 0..PACKAGES.len() {
            if PACKAGES[p].award != m {
                continue;
            }
            let wbs = PACKAGES[p].wbs;
            let account = cip(wbs);
            if let Err((member, code)) = b.award(p, m, &account)? {
                let (net, pending) = b.cell(&account, b.o.entries().len());
                b.refusals.push(Refusal {
                    month: m,
                    key: format!("{}-{account}-award", PACKAGES[p].id),
                    member,
                    code,
                    account: account.clone(),
                    admissible: WBS[wbs].afe - net - pending,
                    requested: if PACKAGES[p].id == CO { co } else { PACKAGES[p].value },
                });
                b.pkgs[p].refused = true;
                if PACKAGES[p].id == CO && allow_supplement {
                    // The controller opens a supplementary AFE line, funded from contingency.
                    b.add_account(SUPPLEMENT, "CIP: 300 Grinding, supplementary AFE 1", 1);
                    b.limit(SUPPLEMENT, co);
                    b.supplement = Some((m, co));
                    match b.award(p, m, SUPPLEMENT)? {
                        Ok(()) => b.pkgs[p].refused = false,
                        Err((_, code)) => return Err(format!("the supplementary AFE refused the change order ({code})")),
                    }
                }
            }
        }
        // Funding on the 14th and payment of last month's invoices on the 15th.
        let pay = if m > 0 { ap_by_month[usize::from(m - 1)] } else { 0 };
        if pay > 0 {
            let parts = split(pay, &[7, 3])?;
            b.post(
                intent("Original", date(m, 14)?, format!("funding-{m}"), vec![
                    leg(Side::Debit, "1000", pay),
                    leg(Side::Credit, "2400", parts[0]),
                    leg(Side::Credit, "3100", parts[1]),
                ]),
                "funding",
            )?;
            facility += parts[0];
            b.post(
                intent("Original", date(m, 15)?, format!("payment-{m}"), vec![
                    leg(Side::Debit, "2010", pay),
                    leg(Side::Credit, "1000", pay),
                ]),
                "payment",
            )?;
        }
        // Invoices on the 25th.
        for p in 0..PACKAGES.len() {
            let events: Vec<usize> = b.pkgs[p]
                .holds
                .iter()
                .enumerate()
                .filter(|(_, (month, _, _))| *month == m)
                .map(|(k, _)| k)
                .collect();
            for event in events {
                let before = b.o.entries().len();
                b.invoice(p, event, m)?;
                let ap: i128 = b.o.entries()[before]
                    .legs
                    .iter()
                    .filter(|l| l.account == "2010")
                    .map(|l| l.mantissa)
                    .sum();
                ap_by_month[usize::from(m)] += ap;
            }
        }
        // Practical completion releases half the retention to accounts payable, paid with next
        // month's run. The other half stays held through the 12-month defects liability period,
        // which ends in April 2028, after this book's last month.
        if m == IN_SERVICE {
            let held = -b.balance("2020", month_end(m)?);
            let half = split(held, &[1, 1])?[1];
            if half > 0 {
                b.post(
                    intent("Original", month_end(m)?, "retention-release-1".into(), vec![
                        leg(Side::Debit, "2020", half),
                        leg(Side::Credit, "2010", half),
                    ]),
                    "retention release",
                )?;
                ap_by_month[usize::from(m)] += half;
                b.retention = (held, half);
            }
        }
        // Owner's costs, accrued on the 28th until completion.
        if m < IN_SERVICE {
            let amount = owners[usize::from(m)];
            b.post(
                intent("Original", date(m, 28)?, format!("owners-{m}"), vec![
                    leg(Side::Debit, &cip(6), amount),
                    leg(Side::Credit, "2010", amount),
                ]),
                "owner's costs",
            )?;
            ap_by_month[usize::from(m)] += amount;
        }
        // Interest on the facility's opening balance, actual/360: capitalized while the plant is
        // being built (IAS 23, ASC 835-20), expensed once it is in service.
        let opening = facility;
        if opening > 0 {
            let interest = half_even(opening * RATE_BP * days_in(m)?, 10_000 * 360)?;
            let (account, reason) = if m < IN_SERVICE { (IDC, "borrowing costs") } else { ("7100", "interest") };
            b.post(
                intent("Original", month_end(m)?, format!("interest-{m}"), vec![
                    leg(Side::Debit, account, interest),
                    leg(Side::Credit, "2400", interest),
                ]),
                reason,
            )?;
            facility += interest;
            if m < IN_SERVICE {
                idc += interest;
            }
        }
        // Depreciation and depletion: each month's charge is the cumulative target less what is
        // already recognized, so the last charge lands on cost less salvage.
        if m >= IN_SERVICE {
            let n = u32::from(m - IN_SERVICE) + 1;
            mined += MINED_2027[usize::from(m - IN_SERVICE)];
            for (k, c) in COMPONENTS.iter().enumerate() {
                let target = match c.life {
                    Some(life) => cumulative(costs[k], n, life, RoundingLaw::HalfEven)?,
                    None => cumulative(costs[k], mined, RESERVE_T, RoundingLaw::HalfEven)?,
                };
                let charge = target - dep_done[k];
                dep_done[k] = target;
                let (expense, contra, reason) =
                    if c.life.is_some() { ("6200", "1819", "depreciation") } else { ("5300", "1659", "depletion") };
                b.post(
                    intent("Adjusting", month_end(m)?, format!("{}-{}-{m}", reason, c.account), vec![
                        leg(Side::Debit, expense, charge),
                        leg(Side::Credit, contra, charge),
                    ]),
                    reason,
                )?;
            }
        }
        // The month's forecast at completion, bottom up.
        let mut eac = OWNERS_COSTS;
        let mut unfunded = 0;
        for (p, pk) in PACKAGES.iter().enumerate() {
            let st = &b.pkgs[p];
            let value = if pk.id == CO { co } else { pk.value };
            match st.awarded {
                Some(a) if a <= m => eac += value - st.released,
                _ if pk.known <= m && !(st.refused && pk.award <= m) => eac += if pk.id == CO { co } else { pk.estimate },
                _ if st.refused && pk.award <= m => {
                    eac += value;
                    unfunded += value;
                }
                _ => {}
            }
        }
        let contingency = AFE_TOTAL - WBS.iter().map(|w| w.afe).sum::<i128>()
            - b.supplement.map_or(0, |(sm, v)| if sm <= m { v } else { 0 });
        b.months.push(Snapshot { entries: b.o.entries().len(), eac, contingency, unfunded, idc });
    }
    b.register.shrink_to_fit();
    Ok(b)
}

/// 1 April 2027: every CIP line moves to the register. Owner's costs and capitalized borrowing
/// costs are spread over the plant components by their direct cost, by largest remainder.
fn place_in_service(b: &mut Book, m: u8, costs: &mut Vec<i128>) -> Result<(), String> {
    let day = date(m, 1)?;
    let before = DateDay(day.0 - 1);
    let mut direct = Vec::new();
    for c in &COMPONENTS {
        let mut v = b.balance(&cip(c.wbs), before);
        if c.wbs == GRINDING && b.supplement.is_some() {
            v += b.balance(SUPPLEMENT, before);
        }
        direct.push(v);
    }
    let plant: Vec<u128> = direct[..6].iter().map(|v| *v as u128).collect();
    let owners = split(b.balance(&cip(6), before), &plant)?;
    let idc = split(b.balance(IDC, before), &plant)?;
    let mut legs = Vec::new();
    for (k, c) in COMPONENTS.iter().enumerate() {
        let (oh, ic) = if k < 6 { (owners[k], idc[k]) } else { (0, 0) };
        let cost = direct[k] + oh + ic;
        costs.push(cost);
        b.register.push([direct[k], oh, ic, cost, i128::from(c.life.unwrap_or(0))]);
        legs.push(leg(Side::Debit, c.account, cost));
    }
    let mut credit_codes: Vec<String> = (0..WBS.len()).map(cip).collect();
    if b.supplement.is_some() {
        credit_codes.push(SUPPLEMENT.into());
    }
    credit_codes.push(IDC.into());
    for code in credit_codes {
        let v = b.balance(&code, before);
        if v != 0 {
            legs.push(leg(Side::Credit, &code, v));
        }
    }
    b.transfer_index = b.post(intent("Original", day, "placed-in-service".into(), legs), "placed in service")?;
    Ok(())
}

fn account_id(code: &str) -> u128 {
    let d = fa_model::domain_digest(b"fa-web:projects:account", &[code.as_bytes()]);
    u128::from_le_bytes(d[..16].try_into().unwrap_or([0; 16]))
}

fn class_tag(class: &str) -> u16 {
    match class {
        "Original" => 1,
        "Resolution" => 3,
        "Adjusting" => 7,
        _ => 0,
    }
}

fn book(req: &Json, out: &mut Out) -> R {
    let co = req.i128("co").unwrap_or(2_175_000_000);
    let allow = req.bool("supplement").unwrap_or(true);
    let b = run_book(co, allow)?;
    let entries = b.o.entries();

    out.big("afe", AFE_TOTAL).big("co", co).b("supplement_allowed", allow);
    out.arr_at("wbs");
    for (w, item) in WBS.iter().enumerate() {
        out.obj().s("code", item.code).s("account", &cip(w)).s("name", item.name).big("afe", item.afe).end_obj();
    }
    if let Some((m, v)) = b.supplement {
        out.obj().s("code", "300S").s("account", SUPPLEMENT).s("name", "Grinding, supplementary AFE 1").big("afe", v).n("opened", i64::from(m)).end_obj();
    }
    out.end_arr();

    // Month-end state of every budget line, from the oracle's availability cells.
    let mut lines: Vec<String> = (0..WBS.len()).map(cip).collect();
    if b.supplement.is_some() {
        lines.push(SUPPLEMENT.into());
    }
    out.arr_at("months");
    for (m, s) in b.months.iter().enumerate() {
        let m8 = m as u8;
        out.obj().s("label", &label(m8)).s("end", &month_end(m8)?.render()).n("entries", s.entries as i64);
        let (mut actual, mut committed) = (Vec::new(), Vec::new());
        for code in &lines {
            let (net, pending) = b.cell(code, s.entries);
            actual.push(net);
            committed.push(pending);
        }
        // After transfer the CIP lines are empty: report the cost moved to the register instead.
        let spent: i128 = if m8 >= IN_SERVICE {
            b.register.iter().map(|r| r[0] + r[1]).sum::<i128>()
        } else {
            actual.iter().sum()
        };
        crate::amounts_i128(out, "actual", &actual);
        crate::amounts_i128(out, "committed", &committed);
        out.big("spent", spent)
            .big("open", committed.iter().sum())
            .big("eac", s.eac)
            .big("contingency", s.contingency)
            .big("unfunded", s.unfunded)
            .big("idc", s.idc)
            .end_obj();
    }
    out.end_arr();

    // A cross-check, not an assumption: the bottom-up forecast's committed part equals the ledger's.
    let last = b.months.len().min(usize::from(IN_SERVICE)) - 1;
    let ledger_total: i128 = lines.iter().map(|c| { let (n, p) = b.cell(c, b.months[last].entries); n + p }).sum();
    let by_package: i128 = PACKAGES
        .iter()
        .enumerate()
        .filter(|(p, _)| b.pkgs[*p].awarded.is_some())
        .map(|(p, pk)| (if pk.id == CO { co } else { pk.value }) - b.pkgs[p].released)
        .sum::<i128>()
        + OWNERS_COSTS;
    out.big("ledger_cost", ledger_total).big("package_cost", by_package).b("agrees", ledger_total == by_package);

    out.arr_at("packages");
    for (p, pk) in PACKAGES.iter().enumerate() {
        let st = &b.pkgs[p];
        out.obj()
            .s("id", pk.id)
            .s("name", pk.name)
            .s("wbs", WBS[pk.wbs].code)
            .s("account", &st.account)
            .big("estimate", if pk.id == CO { co } else { pk.estimate })
            .big("value", if pk.id == CO { co } else { pk.value })
            .n("award", i64::from(pk.award))
            .n("known", i64::from(pk.known))
            .b("retention", pk.retention)
            .b("refused", st.refused)
            .b("milestones", matches!(pk.bill, Bill::Milestones(_)))
            .big("posted", st.posted)
            .big("released", st.released);
        out.arr_at("events");
        for (month, _, amount) in &st.holds {
            out.arr().item_n(i64::from(*month)).item_big(*amount).end_arr();
        }
        out.end_arr().end_obj();
    }
    out.obj()
        .s("id", "P702")
        .s("name", "Owner's team, insurance and permits")
        .s("wbs", "700")
        .s("account", &cip(6))
        .big("estimate", OWNERS_COSTS)
        .big("value", OWNERS_COSTS)
        .n("award", 0)
        .n("known", 0)
        .b("retention", false)
        .b("refused", false)
        .b("milestones", false)
        .b("accrued", true)
        .big("posted", OWNERS_COSTS)
        .big("released", 0);
    out.arr_at("events").end_arr().end_obj();
    out.end_arr();

    out.arr_at("refusals");
    for r in &b.refusals {
        out.obj()
            .n("month", i64::from(r.month))
            .s("key", &r.key)
            .opt_n("member", r.member.map(|v| v as i64))
            .s("code", r.code)
            .s("account", &r.account)
            .big("admissible", r.admissible)
            .big("requested", r.requested)
            .end_obj();
    }
    out.end_arr();

    out.arr_at("certs");
    for c in &b.certs {
        let common: i128 = c.legs.iter().filter(|r| entries[b.pkgs[c.pkg].holds[c.event].1].legs[usize::from(r.0)].side == Side::Debit).map(|r| r.1).sum();
        out.obj()
            .s("pkg", PACKAGES[c.pkg].id)
            .s("name", PACKAGES[c.pkg].name)
            .n("event", c.event as i64 + 1)
            .n("month", i64::from(b.pkgs[c.pkg].holds[c.event].0))
            .s("rate", c.rate)
            .big("common", common)
            .big("target", c.target);
        out.arr_at("legs");
        for (ordinal, held, floor, remainder, inc, posted, released) in &c.legs {
            let l = &entries[b.pkgs[c.pkg].holds[c.event].1].legs[usize::from(*ordinal)];
            out.obj()
                .n("ordinal", i64::from(*ordinal))
                .s("side", if l.side == Side::Debit { "D" } else { "C" })
                .s("account", &l.account)
                .big("held", *held)
                .big("floor", *floor)
                .big("remainder", *remainder as i128)
                .big("posted", *posted)
                .big("released", *released)
                .n("increment", i64::from(*inc))
                .end_obj();
        }
        out.end_arr().end_obj();
    }
    out.end_arr();

    out.arr_at("register");
    for (k, c) in COMPONENTS.iter().enumerate() {
        let r = b.register.get(k).copied().unwrap_or([0; 5]);
        out.obj()
            .s("account", c.account)
            .s("name", c.name)
            .s("wbs", WBS[c.wbs].code)
            .big("direct", r[0])
            .big("owners", r[1])
            .big("idc", r[2])
            .big("cost", r[3])
            .opt_n("life", c.life.map(i64::from))
            .end_obj();
    }
    out.end_arr();
    out.n("reserve_t", i64::from(RESERVE_T));
    crate::amounts_i128(out, "mined_2027", &MINED_2027.map(i128::from));

    let counts = |class: &str| entries.iter().filter(|e| e.class == class).count() as i64;
    out.obj_at("stats")
        .n("entries", entries.len() as i64)
        .n("holds", counts("Pending"))
        .n("resolutions", counts("Resolution"))
        .n("originals", counts("Original"))
        .n("adjusting", counts("Adjusting"))
        .n("refused", b.refusals.len() as i64)
        .n("transfer", b.transfer_index as i64 + 1)
        .end_obj();
    out.obj_at("retention").big("held", b.retention.0).big("released", b.retention.1).end_obj();

    statements(&b, req, out)
}

/// The CIP and register lead schedules and the project company's balance sheets, by fa-statements.
fn statements(b: &Book, req: &Json, out: &mut Out) -> R {
    use fa_statements::roll_forward::{Bucket, Movement, RollForwardInput};
    use fa_statements::{AccountBalance, ColumnInput, StatementDefinition, StatementInput};
    let book_id = fa_model::Id128([7; 16]);
    let branch_id = fa_model::Id128([0; 16]);
    let accounts: Vec<fa_statements::Account> = b
        .accounts
        .iter()
        .map(|(code, name, ty)| fa_statements::Account {
            id: account_id(code),
            code: code.clone(),
            name: name.clone(),
            account_type: *ty,
            is_leaf: true,
        })
        .collect();
    let entries = b.o.entries();
    let known = entries.len() as u64;
    let year_end = |fy: i32| DateDay::from_ymd(fy, 12, 31).map_err(|e| format!("{e:?}"));
    let stock = |day: DateDay| -> Vec<AccountBalance> {
        b.o.stock_known(day, b.o.known())
            .iter()
            .map(|((a, u), c)| AccountBalance {
                account_id: account_id(a),
                unit_id: *u,
                debits: c.debits.to_i128().unwrap_or(0),
                credits: c.credits.to_i128().unwrap_or(0),
            })
            .collect()
    };
    let scope: Vec<fa_statements::Account> = accounts
        .iter()
        .filter(|a| a.code.starts_with("17") || a.code.starts_with("18") || a.code.starts_with("16"))
        .cloned()
        .collect();
    let in_scope = |code: &str| scope.iter().any(|a| a.code == code);
    let omit = req.str("omit");
    out.arr_at("rollforward");
    for fy in 2025..=2027 {
        let from = DateDay::from_ymd(fy, 1, 1).map_err(|e| format!("{e:?}"))?;
        let through = year_end(fy)?;
        let mut movements = Vec::new();
        for (i, e) in entries.iter().enumerate() {
            if e.class == "Pending" || e.date < from || e.date > through {
                continue;
            }
            let key = String::from_utf8_lossy(&e.key).to_string();
            if omit == Some(key.as_str()) {
                continue;
            }
            let digest = fa_model::domain_digest(b"fa-web:projects:entry", &[&e.key]);
            for (k, l) in e.legs.iter().enumerate() {
                if !in_scope(&l.account) {
                    continue;
                }
                let debit = l.side == Side::Debit;
                movements.push(Movement {
                    entry_digest: digest,
                    leg_index: k as u32,
                    recorded_seq: i as u64 + 1,
                    effective_day: e.date,
                    account_id: account_id(&l.account),
                    unit_id: USD,
                    bucket: Bucket {
                        class: fa_model::EntryClass(class_tag(&e.class)),
                        reason_code: b.reasons[i].into(),
                        rule_digest: None,
                    },
                    debits: if debit { l.mantissa } else { 0 },
                    credits: if debit { 0 } else { l.mantissa },
                });
            }
        }
        let keep = |list: Vec<AccountBalance>| -> Vec<AccountBalance> {
            list.into_iter().filter(|x| scope.iter().any(|a| a.id == x.account_id)).collect()
        };
        let input = RollForwardInput {
            book_id,
            branch_id,
            known_at: known,
            label: format!("Brenmarra CIP and register, FY{fy}"),
            effective_from: from,
            effective_through: through,
            accounts: scope.clone(),
            units: vec![USD],
            opening: keep(stock(DateDay(from.0 - 1))),
            closing: keep(stock(through)),
            movements,
        };
        out.obj().n("fy", i64::from(fy));
        match fa_statements::roll_forward::evaluate(&input) {
            Ok(rf) => {
                let bytes = rf.canonical_bytes().map_err(|e| e.to_string())?;
                out.b("ok", true)
                    .s("digest", &crate::hex(&fa_model::domain_digest(b"fa:roll-forward:v1", &[&bytes])))
                    .n("bytes", bytes.len() as i64)
                    .n("movements", rf.movements.len() as i64);
                out.arr_at("buckets");
                for bk in &rf.buckets {
                    out.obj().n("class", i64::from(bk.class.0)).s("reason", &bk.reason_code).end_obj();
                }
                out.end_arr();
                out.arr_at("rows");
                for row in &rf.rows {
                    let a = rf.accounts.iter().find(|a| a.id == row.account_id);
                    out.obj()
                        .s("account", a.map_or("", |a| a.code.as_str()))
                        .s("name", a.map_or("", |a| a.name.as_str()))
                        .big("opening", row.opening)
                        .big("closing", row.closing)
                        .big("net", row.net_change);
                    crate::amounts_i128(out, "activity", &row.activity);
                    out.end_obj();
                }
                out.end_arr();
            }
            Err(e) => {
                out.b("ok", false).s("error", &e.to_string());
            }
        }
        out.end_obj();
    }
    out.end_arr();

    let def = StatementDefinition::embedded("balance-sheet").map_err(|e| e.to_string())?;
    let columns = (2025..=2027)
        .map(|fy| {
            Ok(ColumnInput {
                label: format!("31 Dec {fy}"),
                periods: vec![format!("FY{fy}-P12")],
                effective_from: None,
                effective_through: year_end(fy)?,
                balances: stock(year_end(fy)?),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let input = StatementInput { book_id, branch_id, known_at: known, accounts, units: vec![USD], columns };
    let st = fa_statements::evaluate(&def, &input).map_err(|e| e.to_string())?;
    out.obj_at("balance_sheet").s("definition", &st.definition_name).s("digest", &crate::hex(&st.definition_digest));
    out.arr_at("lines");
    for l in &st.lines {
        out.obj().s("code", &l.code).s("label", &l.label);
        crate::amounts_i128(out, "amounts", &l.amounts);
        out.end_obj();
    }
    out.end_arr();
    // Asset lines, by account, for the stacked view.
    out.arr_at("assets");
    for (code, name, ty) in &b.accounts {
        if *ty != 1 {
            continue;
        }
        let v: Vec<i128> = (2025..=2027).map(|fy| year_end(fy).map(|d| b.balance(code, d))).collect::<Result<_, _>>()?;
        if v.iter().all(|x| *x == 0) {
            continue;
        }
        out.obj().s("account", code).s("name", name);
        crate::amounts_i128(out, "amounts", &v);
        out.end_obj();
    }
    out.end_arr().end_obj();
    Ok(())
}

// ------------------------------------------------------------------ policy

/// A capitalization policy as a Canon rule, evaluated over a batch of invoices. Each invoice is a
/// recorded Purchase event whose resources are its invoice lines.
fn policy(req: &Json, out: &mut Out) -> R {
    use fa_canon::{Inputs, InputValue};
    use fa_model::{Erasable, EventKind, EventResource, EventSpec, EvidenceRef, Oid, SealKey};
    let reg = crate::units();
    let source = req.str("source").ok_or("policy without source")?;
    let rule = match fa_canon::compile(source, &reg) {
        Ok(rule) => rule,
        Err(e) => {
            out.b("compiled", false).n("line", i64::from(e.line)).n("column", i64::from(e.column)).s("message", &e.message);
            return Ok(());
        }
    };
    out.b("compiled", true).s("name", rule.name()).s("ir_digest", &crate::hex(&rule.ir_digest()));
    let key = SealKey([9u8; 32]);
    out.arr_at("invoices");
    for inv in req.arr("invoices") {
        let mut resources = Vec::new();
        for r in inv.arr("resources") {
            let amount = Amount::parse(r.str("amount").ok_or("line amount")?, &reg).map_err(|e| format!("line amount: {e:?}"))?;
            resources.push(EventResource { label: r.str("label").unwrap_or("").into(), amount, instrument: None });
        }
        let code = inv.str("code").unwrap_or("INV");
        let spec = EventSpec {
            code: code.into(),
            kind: EventKind::Purchase,
            occurred_on: crate::day(inv.str("date").unwrap_or("2026-03-20"))?,
            description: Erasable::seal(&"a supplier invoice".to_string(), None, &key, [1u8; 32], [2u8; 24]),
            participants: Vec::new(),
            resources,
            evidence: vec![EvidenceRef { document_oid: Oid([11u8; 32]), doc_commit: [12u8; 32], role: 1 }],
            external_ids: Vec::new(),
        };
        let mut inputs = Inputs::new();
        if let Some(Json::Obj(fields)) = req.get("inputs") {
            for (name, v) in fields {
                let text = v.as_str().ok_or("input values are strings")?;
                let value = if text.contains(' ') {
                    InputValue::Amount(Amount::parse(text, &reg).map_err(|e| format!("input {name}: {e:?}"))?)
                } else {
                    InputValue::Date(crate::day(text)?)
                };
                inputs.set(name.clone(), value);
            }
        }
        out.obj().s("code", code);
        match fa_canon::evaluate(&rule, &spec, &inputs) {
            Ok(d) => {
                out.b("ok", true).s("effective", &d.effective.render()).s("event_digest", &crate::hex(&d.event_digest));
                out.arr_at("legs");
                let (mut dr, mut cr) = (0i128, 0i128);
                for l in &d.legs {
                    let debit = l.side == fa_money::Side::Debit;
                    if debit {
                        dr += l.amount.mantissa;
                    } else {
                        cr += l.amount.mantissa;
                    }
                    out.obj().s("side", if debit { "D" } else { "C" }).s("account", &l.account).big("m", l.amount.mantissa);
                    out.arr_at("dims");
                    for (k, v) in &l.dims {
                        out.item_s(&format!("{k}={v}"));
                    }
                    out.end_arr().end_obj();
                }
                out.end_arr();
                out.b("balanced", dr == cr).big("debits", dr);
            }
            Err(e) => {
                out.b("ok", false).s("error", &e.to_string());
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

// ------------------------------------------------------------------ allocate

/// Deterministic direct costs for `n` tagged assets, between 40,000.00 and about 31,000,000.00.
fn tags(n: usize, seed: u64) -> Vec<u128> {
    let mut x = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let a = (x >> 33) % 9_973;
            let bucket = (x >> 20) % 7;
            let scale = [1u64, 3, 9, 27, 81, 243, 729][bucket as usize];
            u128::from(4_000_000 + a * scale * 4_271 + (x >> 50) % 100)
        })
        .collect()
}

/// One overhead pool over tagged assets: every law, each law's leak, the remainders that decide
/// who receives the odd cents, and a portable receipt that a changed share cannot pass.
fn allocate(req: &Json, out: &mut Out) -> R {
    use fa_money::allocation::{AllocationMethod, AllocationOutcome, AllocationRequest, AllocationTarget, pro_rata_residual_to_named};
    let pool = req.i128("pool").ok_or("allocate without pool")?;
    let n = req.int("n").unwrap_or(64).clamp(1, 4096) as usize;
    let weights = match req.get("weights") {
        Some(Json::Arr(list)) if !list.is_empty() => crate::list_u128(req, "weights")?,
        _ => tags(n, req.int("seed").unwrap_or(2027) as u64),
    };
    let total = Amount::new(UnitId(USD), pool);
    let sum: u128 = weights.iter().sum();
    crate::amounts_i128(out, "weights", &weights.iter().map(|w| *w as i128).collect::<Vec<_>>());
    out.big("weight_sum", sum as i128);
    let lr = fa_money::largest_remainder(total, &weights).map_err(|e| format!("{e:?}"))?;
    crate::amounts(out, "shares", &lr);
    // Each target's exact share is floor + r / sum; the residual cents go to the largest r.
    let mag = pool.unsigned_abs();
    out.arr_at("remainders");
    for w in &weights {
        let r = (mag * w) % sum;
        out.item_n(((r * 1_000_000) / sum) as i64);
    }
    out.end_arr();
    let floor_total: i128 = weights.iter().map(|w| ((mag * w) / sum) as i128).sum();
    out.big("residual_units", pool.abs() - floor_total);
    out.arr_at("laws");
    for law in RoundingLaw::ALL {
        let p = pro_rata_residual_to_named(total, &weights, 0, law).map_err(|e| format!("{e:?}"))?;
        let moved = lr.iter().zip(&p.rounded_shares).filter(|(a, b)| a.mantissa != b.mantissa).count();
        out.obj().s("law", law.name()).big("residual", p.residual.mantissa).n("differs", moved as i64).end_obj();
    }
    out.end_arr();
    // The receipt: the canonical request, every share, and a replay against an independent request.
    let request = AllocationRequest {
        total,
        method: AllocationMethod::LargestRemainder,
        targets: weights.iter().enumerate().map(|(i, w)| AllocationTarget { id: i as u128 + 1, basis: *w }).collect(),
    };
    let outcome = request.execute().map_err(|e| e.to_string())?;
    let receipt = outcome.receipt_bytes().map_err(|e| e.to_string())?;
    let request_bytes = request.canonical_bytes().map_err(|e| e.to_string())?;
    out.obj_at("receipt")
        .n("request_bytes", request_bytes.len() as i64)
        .n("bytes", receipt.len() as i64)
        .s("digest", &crate::hex(&fa_model::domain_digest(b"FA-ALLOC-RECEIPT", &[&receipt])))
        .b("replays", AllocationOutcome::replay_receipt_for(&receipt, &request).is_ok());
    // Move one cent from one asset to another: the total still conserves, and replay refuses.
    if let (Some(from), Some(to)) = (req.int("tamper_from"), req.int("tamper_to")) {
        let (from, to) = (from as usize, to as usize);
        if from < n && to < n && from != to {
            let mut bad = receipt.clone();
            let base = 17 + 4 + 4 + request_bytes.len() + 4;
            let nudge = |bytes: &mut Vec<u8>, k: usize, delta: i128| {
                let at = base + 16 * k;
                let mut v = [0u8; 16];
                v.copy_from_slice(&bytes[at..at + 16]);
                let x = i128::from_le_bytes(v) + delta;
                bytes[at..at + 16].copy_from_slice(&x.to_le_bytes());
            };
            nudge(&mut bad, from, -1);
            nudge(&mut bad, to, 1);
            out.n("tamper_from", from as i64).n("tamper_to", to as i64);
            match AllocationOutcome::replay_receipt_for(&bad, &request) {
                Ok(_) => {
                    out.b("tamper_replays", true);
                }
                Err(e) => {
                    out.b("tamper_replays", false).s("tamper_error", &e.to_string());
                }
            }
        }
    }
    out.end_obj();
    Ok(())
}

// ------------------------------------------------------------------ deplete

/// Life-of-mine ore tonnes by year, 2027 to 2051: the 2027 ramp-up the book mines month by month,
/// a plateau, and a tail. The plan mines exactly the reserve.
const LOM: [u32; 25] = [
    11_958_016, 16_840_000, 17_310_000, 17_520_000, 17_490_000, 17_650_000, 17_720_000, 17_580_000, 17_800_000,
    17_750_000, 17_680_000, 17_540_000, 17_610_000, 17_470_000, 17_320_000, 17_250_000, 17_080_000, 16_900_000,
    16_720_000, 16_440_000, 16_110_000, 15_630_000, 14_860_000, 13_480_000, 10_891_984,
];

/// Units-of-production over the life-of-mine plan, with an optional reserve revision at the start
/// of one year. The cumulative law telescopes to the carrying amount exactly; a rate per tonne
/// rounded to 1/100 of a cent does not.
fn deplete(req: &Json, out: &mut Out) -> R {
    let cost = req.i128("cost").ok_or("deplete without cost")?;
    let law_name = req.str("law").unwrap_or("HalfEven");
    let law = RoundingLaw::from_name(law_name).ok_or_else(|| format!("unknown rounding law `{law_name}`"))?;
    let revise_year = req.int("revise_year").unwrap_or(-1);
    let revision_bp = req.int("revision_bp").unwrap_or(0).clamp(-5000, 5000) as i128;
    let reserve: u32 = req.int("reserve").map_or(RESERVE_T, |v| v as u32);
    let plan_total: u64 = LOM.iter().map(|t| u64::from(*t)).sum();
    out.n("reserve", i64::from(reserve)).n("plan_total", plan_total as i64);

    // The cumulative law, segment by segment.
    let mut seg_cost = cost;
    let mut seg_reserve = reserve;
    let mut seg_mined = 0u32;
    let mut seg_done = 0i128;
    let mut done = 0i128;
    // Rate per tonne, rounded to 1/10,000 of a dollar (a hundredth of a cent).
    let rate4 = |c: i128, r: u32| half_even(c * 100, i128::from(r));
    let mut naive_rate = rate4(cost, reserve)?;
    let mut naive_done = 0i128;
    let mut remaining = reserve;
    let mut year = 0usize;
    out.arr_at("years");
    while remaining > 0 && year < 60 {
        if revise_year >= 0 && year == revise_year as usize && revision_bp != 0 {
            let revised = (i128::from(remaining) * (10_000 + revision_bp) / 10_000).max(1);
            remaining = u32::try_from(revised).map_err(|_| "revised reserve out of range")?;
            seg_cost -= seg_done;
            seg_reserve = remaining;
            seg_mined = 0;
            seg_done = 0;
            naive_rate = rate4(cost - naive_done, remaining)?;
        }
        let planned = LOM.get(year).copied().unwrap_or(LOM[LOM.len() - 1]);
        let t = planned.min(remaining);
        seg_mined += t;
        remaining -= t;
        let target = cumulative(seg_cost, seg_mined, seg_reserve, law)?;
        let charge = target - seg_done;
        seg_done = target;
        done += charge;
        let naive = half_even(i128::from(t) * naive_rate, 100)?;
        naive_done += naive;
        out.obj()
            .n("year", 2027 + year as i64)
            .n("tonnes", i64::from(t))
            .big("charge", charge)
            .big("cumulative", done)
            .big("naive", naive)
            .big("naive_cumulative", naive_done)
            .big("naive_rate", naive_rate)
            .end_obj();
        year += 1;
    }
    out.end_arr();
    out.big("total", done).big("naive_total", naive_done).big("naive_gap", cost - naive_done).big("gap", cost - done);

    // One straight-line schedule as the native kernel computes it: monthly, cumulative target less
    // recognized. A catch-up for several periods posts the same cumulative amount.
    if let (Some(sl_cost), Some(life)) = (req.i128("sl_cost"), req.int("sl_life")) {
        let life = life.clamp(1, 1200) as u32;
        let mut prev = 0i128;
        let mut charges: BTreeMap<i128, i64> = BTreeMap::new();
        let mut monthly = Vec::with_capacity(life as usize);
        for n in 1..=life {
            let t = cumulative(sl_cost, n, life, law)?;
            let c = t - prev;
            prev = t;
            *charges.entry(c).or_default() += 1;
            monthly.push(c);
        }
        out.obj_at("straight_line").big("cost", sl_cost).n("life", i64::from(life)).big("final", prev);
        crate::amounts_i128(out, "monthly", &monthly);
        out.arr_at("distinct");
        for (c, count) in &charges {
            out.arr().item_big(*c).item_n(*count).end_arr();
        }
        out.end_arr();
        // Per-month rounding of cost / life, the spreadsheet way, and its gap at the end of life.
        let each = half_even(sl_cost, i128::from(life))?;
        out.big("naive_each", each).big("naive_gap", sl_cost - each * i128::from(life)).end_obj();
    }
    Ok(())
}
