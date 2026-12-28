//! Ops for chapter 08, Banks, each named `banks.<op>`: a synthetic regional
//! bank's first-quarter Call Report, from its journal through the production
//! schedule definitions and edits, to an examiner's scoped capability and the
//! proofs that let the examiner check a sample without the whole book.
//!
//! What is production code here and what is the page's own:
//! - The bank (its chart detail, balances and about 2,400 entries) is generated
//!   in this module from fixed numbers and a fixed seed. It is synthetic.
//! - Folding entries into per-account debits and credits is a plain sum in this
//!   module: the production fold (fa-journal, fa-registers) needs fgdb's
//!   storage layer, which has no wasm32 build.
//! - Schedules RC, RI and HC, the edits registries, the edit report and the
//!   presentation rounding are fa-statements.
//! - The examiner's capability and every admission decision are fa-policy.
//! - Entry records are fa-model's `fa:entry:v1` encoder; envelopes and the
//!   inclusion, consistency and scope verifiers are fa-verify.
//! - The period law on the May adjustment is fa-reference, the oracle.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use fa_model::Id128;
use fa_statements::custom::{
    AccountSetExpr, CustomLineSource, PresentationRoundingSpec, apply_presentation_rounding,
};
use fa_statements::regulatory::{
    EditSource, FfiecEditTerm, RegulatoryScheduleDefinition, edits_for_schedule,
    evaluate_regulatory_edits,
};
use fa_statements::{Account, AccountBalance, ColumnInput, Statement, StatementInput};
use fa_time::DateDay;

use crate::R;
use crate::json::{Json, Out};

/// Runs `op` if it belongs to this chapter.
pub fn handle(op: &str, req: &Json, out: &mut Out) -> Option<R> {
    Some(match op {
        "banks.book" => book(req, out),
        "banks.schedule" => schedule_op(req, out),
        "banks.drill" => drill(req, out),
        "banks.edits" => edits(req, out),
        "banks.known" => known(req, out),
        "banks.token" => token(req, out),
        "banks.proof" => proof(req, out),
        _ => return None,
    })
}

// ------------------------------------------------------------------ the bank

/// The shipped chart (`fa chart templates`): leaves named by their RC or RI line.
const TEMPLATE: &str = include_str!("../../../templates/charts/us-bank-call-report.json");

/// The synthetic bank's own detail under six of the template's leaves.
const DETAIL: &[(&str, &str, &str)] = &[
    ("1211", "1210", "Agency mortgage-backed securities, held to maturity"),
    ("1212", "1210", "State and municipal securities, held to maturity"),
    ("1221", "1220", "U.S. Treasury securities, available for sale"),
    ("1222", "1220", "Agency mortgage-backed securities, available for sale"),
    ("1223", "1220", "State and municipal securities, available for sale"),
    ("1421", "1420", "Commercial and industrial loans"),
    ("1422", "1420", "Construction and land development loans"),
    ("1423", "1420", "Nonfarm nonresidential real estate loans"),
    ("1424", "1420", "Multifamily residential real estate loans"),
    ("1425", "1420", "1-4 family residential mortgages"),
    ("1426", "1420", "Home equity lines of credit"),
    ("1427", "1420", "Credit card loans"),
    ("1428", "1420", "Automobile and other consumer loans"),
    ("1951", "1950", "Accrued interest receivable"),
    ("1952", "1950", "Net deferred tax assets"),
    ("1953", "1950", "Bank-owned life insurance and other assets"),
    ("2121", "2120", "Interest-bearing transaction accounts"),
    ("2122", "2120", "Savings and money market deposit accounts"),
    ("2123", "2120", "Time deposits of $250,000 or less"),
    ("2124", "2120", "Time deposits of more than $250,000"),
    ("2601", "2600", "Accrued interest payable"),
    ("2602", "2600", "Accrued income taxes"),
    ("2603", "2600", "Other liabilities"),
];

/// 2025 year-end balances in whole dollars (credit-normal accounts negative).
/// Retained earnings (3400) is whatever makes the opening entry balance.
const OPENING: &[(&str, i128)] = &[
    ("1110", 612_418_305),
    ("1120", 2_945_220_118),
    ("1211", 3_410_552_904),
    ("1212", 1_180_334_417),
    ("1221", 2_250_118_032),
    ("1222", 4_870_663_219),
    ("1223", 640_201_556),
    ("1230", 18_477_120),
    ("1310", 150_000_000),
    ("1320", 75_000_000),
    ("1410", 214_386_441),
    ("1421", 7_850_771_903),
    ("1422", 1_640_219_874),
    ("1423", 6_920_448_265),
    ("1424", 2_310_093_118),
    ("1425", 8_460_385_542),
    ("1426", 1_120_604_377),
    ("1427", 890_512_689),
    ("1428", 1_730_284_016),
    ("1430", -389_042_771),
    ("1500", 42_118_200),
    ("1600", 486_330_915),
    ("1700", 9_214_300),
    ("1900", 1_215_408_660),
    ("1951", 168_224_093),
    ("1952", 212_516_738),
    ("1953", 905_119_402),
    ("2110", -11_420_337_218),
    ("2121", -6_310_402_119),
    ("2122", -15_280_513_604),
    ("2123", -4_960_227_351),
    ("2124", -1_840_116_490),
    ("2210", -120_000_000),
    ("2220", -640_000_000),
    ("2300", -11_024_660),
    ("2400", -3_150_000_000),
    ("2500", -450_000_000),
    ("2601", -96_338_120),
    ("2602", -38_114_502),
    ("2603", -410_227_891),
    ("3200", -48_000_000),
    ("3300", -3_320_000_000),
    ("3500", 412_806_330),
];

/// Loan categories: account, name, annual yield in basis points, monthly
/// originations in dollars, monthly principal collected as a share of the
/// balance in basis points, and whether loans book one by one.
const LOANS: &[(&str, &str, i128, i128, i128, bool)] = &[
    ("1421", "C&I loan", 690, 520_000_000, 620, true),
    ("1422", "Construction loan", 780, 140_000_000, 750, true),
    ("1423", "Nonfarm nonresidential loan", 610, 210_000_000, 260, true),
    ("1424", "Multifamily loan", 560, 70_000_000, 240, true),
    ("1425", "Residential mortgage fundings", 455, 230_000_000, 210, false),
    ("1426", "Home equity line draws", 820, 45_000_000, 380, false),
    ("1427", "Card purchases posted", 1990, 310_000_000, 3300, false),
    ("1428", "Auto and consumer loan fundings", 760, 120_000_000, 510, false),
];

/// Interest-bearing deposits: account, short name, annual rate in basis points.
const DEPOSIT_RATES: &[(&str, &str, i128)] = &[
    ("2121", "interest-bearing transaction accounts", 90),
    ("2122", "savings and money market", 260),
    ("2123", "time deposits of $250,000 or less", 390),
    ("2124", "time deposits of more than $250,000", 420),
];

/// Daily deposit drift and volatility, in millionths of the balance.
const DEPOSIT_FLOWS: &[(&str, &str, i128, i128)] = &[
    ("2110", "noninterest-bearing", -400, 12_000),
    ("2121", "interest-bearing transaction", 0, 10_000),
    ("2122", "savings and money market", 300, 6_000),
    ("2123", "time, $250,000 or less", 600, 4_000),
    ("2124", "time, more than $250,000", 500, 8_000),
];

/// Securities: account, coupon in basis points, monthly paydown in basis points.
const SECURITIES: &[(&str, &str, i128, i128)] = &[
    ("1211", "agency MBS held to maturity", 310, 110),
    ("1212", "municipal securities held to maturity", 340, 0),
    ("1221", "Treasury securities available for sale", 390, 0),
    ("1222", "agency MBS available for sale", 430, 120),
    ("1223", "municipal securities available for sale", 360, 0),
];

const BOOK: Id128 = Id128(*b"ninefold-bank-26");
const USD: u32 = 0;
const ORIGINAL: u16 = 1;
const ADJUSTING: u16 = 7;

struct Acct {
    code: String,
    name: String,
    ty: u8,
    leaf: bool,
}

#[derive(Clone)]
struct Leg {
    debit: bool,
    a: usize,
    m: i128,
}

#[derive(Clone)]
struct Entry {
    seq: u64,
    rec: i32,
    eff: i32,
    class: u16,
    kind: &'static str,
    text: String,
    legs: Vec<Leg>,
}

struct Mark {
    day: i32,
    key: &'static str,
    label: &'static str,
}

struct Bank {
    accts: Vec<Acct>,
    by_code: BTreeMap<String, usize>,
    entries: Vec<Entry>,
    marks: Vec<Mark>,
}

impl Bank {
    fn at(&self, code: &str) -> Result<usize, String> {
        self.by_code
            .get(code)
            .copied()
            .ok_or_else(|| format!("no account {code}"))
    }

    /// The last sequence recorded on or before `day`.
    fn seq_at(&self, day: i32) -> u64 {
        self.entries
            .iter()
            .take_while(|e| e.rec <= day)
            .last()
            .map_or(0, |e| e.seq)
    }

    fn head(&self) -> u64 {
        self.entries.last().map_or(0, |e| e.seq)
    }
}

fn ymd(y: i32, m: u8, d: u8) -> i32 {
    DateDay::from_ymd(y, m, d).map_or(0, |x| x.0)
}

fn render(day: i32) -> String {
    DateDay(day).render()
}

fn acct_id(code: &str) -> u128 {
    // A stable vertex-like id per code; unique because codes are numeric.
    0x4e46_0000_0000_0000_0000_0000_0000_0000u128 | code.parse::<u128>().unwrap_or(0)
}

/// SplitMix64: the page's deterministic draws (never money arithmetic).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    /// A uniform draw in [0, 1_000_000).
    fn ppm(&mut self) -> i128 {
        i128::from(self.below(1_000_000) as u32)
    }
    fn cents(&mut self) -> i128 {
        i128::from(self.below(100) as u32)
    }
}

struct Gen {
    rng: Rng,
    idx: BTreeMap<String, usize>,
    bal: Vec<i128>,
    out: Vec<(i32, u32, Entry)>,
    ord: u32,
}

impl Gen {
    fn a(&self, code: &str) -> usize {
        self.idx.get(code).copied().unwrap_or(usize::MAX)
    }

    fn post(
        &mut self,
        rec: i32,
        eff: i32,
        class: u16,
        kind: &'static str,
        text: String,
        legs: &[(bool, &str, i128)],
    ) {
        let legs: Vec<Leg> = legs
            .iter()
            .filter(|l| l.2 != 0)
            .map(|&(debit, code, m)| Leg {
                debit,
                a: self.a(code),
                m,
            })
            .collect();
        if legs.len() < 2 {
            return;
        }
        for l in &legs {
            if let Some(b) = self.bal.get_mut(l.a) {
                *b += if l.debit { l.m } else { -l.m };
            }
        }
        self.out.push((
            rec,
            self.ord,
            Entry {
                seq: 0,
                rec,
                eff,
                class,
                kind,
                text,
                legs,
            },
        ));
        self.ord += 1;
    }

    fn two(&mut self, day: i32, kind: &'static str, text: String, dr: &str, cr: &str, m: i128) {
        if m > 0 {
            self.post(day, day, ORIGINAL, kind, text, &[(true, dr, m), (false, cr, m)]);
        } else if m < 0 {
            self.post(day, day, ORIGINAL, kind, text, &[(true, cr, -m), (false, dr, -m)]);
        }
    }

    fn bal(&self, code: &str) -> i128 {
        self.bal.get(self.a(code)).copied().unwrap_or(0)
    }

    /// `share` (in millionths) of `base`, rounded to cents, plus a few cents
    /// of noise so the figures do not look manufactured.
    fn part(&mut self, base: i128, share_ppm: i128) -> i128 {
        base * share_ppm / 1_000_000 + self.rng.cents()
    }

    /// `base` scaled by a uniform draw in [lo, lo + span) millionths.
    fn vary(&mut self, base: i128, lo: i128, span: i128) -> i128 {
        let u = self.rng.ppm();
        self.part(base, lo + u * span / 1_000_000)
    }

    /// `lo` plus a uniform draw of up to `span` cents.
    fn between(&mut self, lo: i128, span: i128) -> i128 {
        let u = self.rng.ppm();
        lo + u * span / 1_000_000
    }

    fn loan_no(&mut self) -> String {
        let a = 1000 + self.rng.below(9000);
        let b = self.rng.below(10_000);
        format!("{a:04}-{b:04}")
    }
}

fn chart() -> Result<Vec<Acct>, String> {
    let doc = crate::json::parse(TEMPLATE)?;
    let mut accts = Vec::new();
    for a in doc.arr("accounts") {
        let ty = match a.str("type") {
            Some("Asset") => 1,
            Some("Liability") => 2,
            Some("Equity") => 3,
            Some("Revenue") => 4,
            Some("Expense") => 5,
            other => return Err(format!("template account type {other:?}")),
        };
        accts.push(Acct {
            code: a.str("code").ok_or("template account without code")?.into(),
            name: a.str("name").unwrap_or("").into(),
            ty,
            leaf: a.bool("leaf").unwrap_or(true),
        });
    }
    for (code, parent, name) in DETAIL {
        let p = accts
            .iter_mut()
            .find(|a| a.code == *parent)
            .ok_or("detail parent missing")?;
        p.leaf = false;
        let ty = p.ty;
        accts.push(Acct {
            code: (*code).into(),
            name: (*name).into(),
            ty,
            leaf: true,
        });
    }
    accts.sort_by(|a, b| a.code.cmp(&b.code));
    Ok(accts)
}

const MONTHS: [&str; 7] = ["", "January", "February", "March", "April", "May", "June"];

/// The whole book, deterministic: the opening entry, the first quarter's
/// postings, the quarter-end and later adjustments to March 31, and a lighter
/// daily stream from April to mid-July.
fn bank() -> Result<Bank, String> {
    let accts = chart()?;
    let by_code: BTreeMap<String, usize> = accts
        .iter()
        .enumerate()
        .map(|(i, a)| (a.code.clone(), i))
        .collect();
    let mut g = Gen {
        rng: Rng(0x5eed_0008_ba4c_2026),
        idx: by_code.clone(),
        bal: vec![0; accts.len()],
        out: Vec::new(),
        ord: 0,
    };

    let year_end = ymd(2025, 12, 31);
    let q1_end = ymd(2026, 3, 31);
    let head = ymd(2026, 7, 15);
    let holidays = [
        ymd(2026, 1, 1),
        ymd(2026, 1, 19),
        ymd(2026, 2, 16),
        ymd(2026, 5, 25),
        ymd(2026, 6, 19),
        ymd(2026, 7, 3),
    ];
    let business = |d: i32| {
        let w = (d + 4).rem_euclid(7);
        w != 0 && w != 6 && !holidays.contains(&d)
    };

    // The opening entry: 2025 year-end balances, retained earnings by difference.
    let mut legs: Vec<(bool, &str, i128)> = Vec::new();
    let mut net = 0i128;
    for (code, dollars) in OPENING {
        let m = dollars.abs() * 100;
        legs.push((*dollars > 0, code, m));
        net += dollars * 100;
    }
    legs.push((net < 0, "3400", net.abs()));
    g.post(
        ymd(2026, 1, 1),
        year_end,
        ORIGINAL,
        "opening",
        "Balances carried forward from December 31, 2025".into(),
        &legs,
    );

    let mut month_pnl_mark: BTreeMap<usize, i128> = BTreeMap::new();
    let mut d = ymd(2026, 1, 2);
    while d <= head {
        let (_, month, dom) = DateDay(d).ymd();
        let in_q1 = d <= q1_end;
        if !business(d) {
            d += 1;
            continue;
        }
        // Last business day of the month?
        let mut next = d + 1;
        while !business(next) {
            next += 1;
        }
        let month_end = DateDay(next).ymd().1 != month;
        let month_name = MONTHS.get(usize::from(month)).copied().unwrap_or("");

        if in_q1 {
            // Commercial loans book one by one; retail loans post as a daily batch.
            for &(code, label, _, monthly, _, single) in LOANS {
                let daily = g.vary(monthly * 100 / 21, 600_000, 800_000);
                if single {
                    // Commercial loans: a handful a day, sized with a long tail,
                    // each rounded to $100,000.
                    let n = 1 + g.rng.below(if code == "1421" { 10 } else { 3 });
                    let weights: Vec<i128> = (0..n)
                        .map(|_| {
                            let u = g.rng.ppm();
                            60_000 + u * u / 1_000_000
                        })
                        .collect();
                    let total: i128 = weights.iter().sum();
                    for w in weights {
                        if code != "1421" && g.rng.below(4) == 0 {
                            continue;
                        }
                        let m = daily * w / total / 10_000_000 * 10_000_000;
                        if m == 0 {
                            continue;
                        }
                        let no = g.loan_no();
                        g.post(d, d, ORIGINAL, "loan", format!("{label} {no} funded"), &[(true, code, m), (false, "1120", m)]);
                    }
                } else {
                    g.post(d, d, ORIGINAL, "loan", format!("{label} (daily batch)"), &[(true, code, daily), (false, "1120", daily)]);
                }
            }
            for &(code, _, _, _, paydown, _) in LOANS {
                let bal = g.bal(code);
                let m = g.vary(bal * paydown / 10_000 / 21, 750_000, 500_000);
                g.post(d, d, ORIGINAL, "collection", format!("Principal collected: {}", category(code)), &[(true, "1120", m), (false, code, m)]);
            }
        } else {
            // April onward: the loan and deposit systems post daily batches.
            let mut fund: Vec<(bool, &str, i128)> = Vec::new();
            let mut collect: Vec<(bool, &str, i128)> = Vec::new();
            let (mut tf, mut tc) = (0i128, 0i128);
            for &(code, _, _, monthly, paydown, _) in LOANS {
                let f = g.vary(monthly * 100 / 21, 600_000, 800_000);
                let bal = g.bal(code);
                let c = g.vary(bal * paydown / 10_000 / 21, 750_000, 500_000);
                fund.push((true, code, f));
                collect.push((false, code, c));
                tf += f;
                tc += c;
            }
            fund.push((false, "1120", tf));
            collect.push((true, "1120", tc));
            g.post(d, d, ORIGINAL, "loan", "Loan fundings, all categories (daily batch)".into(), &fund);
            g.post(d, d, ORIGINAL, "collection", "Principal collected, all categories (daily batch)".into(), &collect);
        }

        // Deposits: one net movement per product a day (one batch after March).
        let mut batch: Vec<(bool, &str, i128)> = Vec::new();
        let mut cash = 0i128;
        for &(code, name, drift, vol) in DEPOSIT_FLOWS {
            let bal = -g.bal(code);
            let u = g.rng.ppm() - 500_000;
            let change = bal * (drift + vol * u / 500_000) / 1_000_000 + g.rng.cents();
            if in_q1 {
                g.two(d, "deposit", format!("Net deposit activity: {name}"), "1120", code, change);
            } else {
                batch.push((change < 0, code, change.abs()));
                cash += change;
            }
        }
        if !in_q1 {
            batch.push((cash > 0, "1120", cash.abs()));
            g.post(d, d, ORIGINAL, "deposit", "Net deposit activity, all products (daily batch)".into(), &batch);
        }

        // Fees, interest received and card income.
        let fees = g.between(41_000_000, 15_000_000);
        g.two(d, "fee", "Service charges on deposit accounts".into(), "2110", "4520", fees);
        if in_q1 {
            let card = g.between(22_000_000, 17_000_000);
            g.two(d, "fee", "Card interchange and other fees".into(), "1120", "4590", card);
        }
        let loans_total: i128 = LOANS.iter().map(|l| g.bal(l.0)).sum();
        let received = g.vary(loans_total * 630 / 10_000 / 12 / 21, 850_000, 300_000);
        g.two(d, "interest", "Loan interest received".into(), "1120", "1951", received);

        if in_q1 {
            // Weekly: securities purchases on Wednesdays, other expense and trading on Fridays.
            let weekday = (d + 4).rem_euclid(7);
            if weekday == 3 {
                let (code, what) = if g.rng.below(3) == 0 { ("1221", "Treasury notes") } else { ("1222", "agency MBS") };
                let m = g.between(4_000_000_000, 10_000_000_000) / 100_000_000 * 100_000_000;
                g.two(d, "securities", format!("Purchase of {what}, available for sale"), code, "1120", m);
            }
            if weekday == 5 {
                let m = g.between(420_000_000, 370_000_000);
                g.two(d, "expense", "Technology, professional fees and other expense".into(), "5790", "1120", m);
                let t = g.between(-40_000_000, 160_000_000);
                g.two(d, "trading", "Trading revenue, week".into(), "1500", "4530", t);
            }
            if dom == 15 || (dom == 14 && weekday == 5) || (dom == 13 && weekday == 5) {
                let m = g.between(2_460_000_000, 250_000_000);
                g.two(d, "payroll", "Salaries, mid-month payroll".into(), "5710", "1120", m);
            }
        }

        // One-off events of the quarter.
        let today = (month, dom);
        match today {
            (1, 15) => g.two(d, "borrowing", "Repay FHLB advance".into(), "2400", "1120", 400_000_000_00),
            (2, 12) => g.two(d, "borrowing", "Draw FHLB advance, 2.5 years".into(), "1120", "2400", 250_000_000_00),
            (2, 13) => g.two(d, "securities", "Treasury note matured".into(), "1120", "1221", 250_000_000_00),
            (2, 24) => g.post(d, d, ORIGINAL, "other", "Sale of other real estate owned, 1180 Quarry Road".into(),
                &[(true, "1120", 3_104_500_00), (false, "1700", 2_912_800_00), (false, "4590", 191_700_00)]),
            (3, 12) => g.post(d, d, ORIGINAL, "securities", "Sale of agency MBS available for sale, realized loss".into(),
                &[(true, "1120", 148_204_117_62), (true, "4620", 1_826_340_11), (false, "1222", 150_030_457_73)]),
            (3, 16) => g.two(d, "borrowing", "Interest paid on subordinated notes, quarterly".into(), "2601", "1120", 5_906_250_00),
            (3, 18) => g.two(d, "borrowing", "Draw FHLB advance, 1 year".into(), "1120", "2400", 300_000_000_00),
            (3, 20) => g.two(d, "equity", "Dividend paid to the holding company".into(), "3400", "1120", 85_000_000_00),
            _ => {}
        }
        // Interest credited to depositors on the first business day of a month.
        if dom <= 3 && !credited_this_month(&g, month) {
            for &(code, name, rate) in DEPOSIT_RATES {
                let m = (-g.bal(code)) * rate / 10_000 / 12;
                g.two(d, "deposit-interest", format!("Interest credited to depositors: {name}"), "2601", code, m);
            }
        }

        if month_end && d <= ymd(2026, 6, 30) {
            for &(code, _, yield_bps, _, _, _) in LOANS {
                let base = g.bal(code) * yield_bps / 10_000 / 12;
                let m = g.part(base, 1_000_000);
                g.two(d, "accrual", format!("Interest accrued: {}, {month_name}", category(code)), "1951", "4110", m);
            }
            for &(code, name, rate) in DEPOSIT_RATES {
                let base = (-g.bal(code)) * rate / 10_000 / 12;
                let m = g.part(base, 1_000_000);
                g.two(d, "deposit-interest", format!("Interest accrued on deposits: {name}, {month_name}"), "5210", "2601", m);
            }
            let payroll = g.between(2_510_000_000, 230_000_000);
            g.two(d, "payroll", format!("Salaries, month-end payroll, {month_name}"), "5710", "1120", payroll);
            let provision = [0, 1_960_000_000, 1_720_000_000, 2_280_000_000, 1_840_000_000, 2_030_000_000, 1_910_000_000][usize::from(month)];
            g.two(d, "provision", format!("Provision for credit losses, CECL model, {month_name}"), "5400", "1430", provision);
            let occupancy = g.between(980_000_000, 40_000_000);
            g.two(d, "expense", format!("Occupancy and equipment, {month_name}"), "5720", "1120", occupancy);
            g.two(d, "expense", format!("Depreciation of premises and equipment, {month_name}"), "5720", "1600", 431_000_000);
            g.two(d, "expense", format!("Amortization of core deposit intangibles, {month_name}"), "5740", "1900", 318_000_000);
            if in_q1 {
                for &(code, name, coupon, paydown) in SECURITIES {
                    let bal = g.bal(code);
                    let m = g.part(bal * coupon / 10_000 / 12, 1_000_000);
                    g.two(d, "accrual", format!("Interest accrued: {name}, {month_name}"), "1951", "4150", m);
                    g.two(d, "interest", format!("Interest received: {name}, {month_name}"), "1120", "1951", m * 98 / 100);
                    if paydown > 0 {
                        let p = g.part(bal * paydown / 10_000, 1_000_000);
                        g.two(d, "securities", format!("Principal paydowns: {name}"), "1120", code, p);
                    }
                }
                let base = g.bal("1120") * 415 / 10_000 / 12;
                let fed = g.part(base, 1_000_000);
                g.two(d, "interest", format!("Interest on reserve balances, {month_name}"), "1120", "4140", fed);
                let base = (g.bal("1310") + g.bal("1320")) * 420 / 10_000 / 12;
                let ff = g.part(base, 1_000_000);
                g.two(d, "interest", format!("Interest on federal funds sold and reverse repos, {month_name}"), "1120", "4170", ff);
                let base = (-g.bal("2400")) * 460 / 10_000 / 12;
                let fhlb = g.part(base, 1_000_000);
                g.post(d, d, ORIGINAL, "borrowing", format!("Interest on FHLB advances, {month_name}"), &[(true, "5230", fhlb), (false, "1120", fhlb)]);
                let base = (-g.bal("2210") - g.bal("2220")) * 410 / 10_000 / 12;
                let repo = g.part(base, 1_000_000);
                g.post(d, d, ORIGINAL, "borrowing", format!("Interest on federal funds purchased and repos, {month_name}"), &[(true, "5220", repo), (false, "1120", repo)]);
                g.two(d, "borrowing", format!("Interest accrued on subordinated notes, {month_name}"), "5240", "2601", 196_875_000);
                let trust = g.between(680_000_000, 30_000_000);
                g.two(d, "fee", format!("Trust and fiduciary fees, {month_name}"), "1120", "4510", trust);
                g.two(d, "fee", format!("Bank-owned life insurance income, {month_name}"), "1953", "4590", 212_000_000);
                g.two(d, "expense", format!("Deposit insurance assessment, {month_name}"), "5790", "2603", 762_000_000);
                let benefits = g.between(940_000_000, 20_000_000);
                g.two(d, "expense", format!("Payroll taxes and benefits, {month_name}"), "5710", "2603", benefits);
                let hfs = g.between(7_200_000_000, 500_000_000);
                g.two(d, "loan", format!("Residential mortgages moved to held for sale, {month_name}"), "1410", "1425", hfs);
                let sold = hfs + 180_000_000;
                g.post(d, d, ORIGINAL, "loan", format!("Residential mortgages sold, {month_name}"), &[(true, "1120", sold + 9_300_000), (false, "1410", sold), (false, "4590", 9_300_000)]);
                let mark = g.between(-12_000_000, 30_000_000);
                g.two(d, "securities", format!("Equity securities, change in fair value, {month_name}"), "1230", "4590", mark);
                // Charge-offs: commercial loans one by one, retail in aggregate.
                for &(code, n, lo, span) in &[("1421", 3u64, 80_000_000i128, 570_000_000i128), ("1423", 2, 120_000_000, 820_000_000), ("1422", 1, 60_000_000, 300_000_000)] {
                    let k = g.rng.below(n + 1);
                    for _ in 0..k {
                        let m = g.between(lo, span) / 10_000_000 * 10_000_000;
                        let no = g.loan_no();
                        g.two(d, "charge-off", format!("Charge-off: {} {no}", category(code).trim_end_matches('s')), "1430", code, m);
                    }
                }
                for &(code, bps) in &[("1427", 420i128), ("1428", 90), ("1426", 9), ("1425", 2)] {
                    let base = g.bal(code) * bps / 10_000 / 12;
                    let m = g.part(base, 1_000_000);
                    g.two(d, "charge-off", format!("Charge-offs: {}, {month_name}", category(code)), "1430", code, m);
                }
                let rec = g.between(90_000_000, 70_000_000);
                g.two(d, "recovery", format!("Recoveries on loans previously charged off, {month_name}"), "1120", "1430", rec);
            }
            // Taxes on the month's pretax income, at 21 percent.
            let pnl: i128 = g
                .bal
                .iter()
                .enumerate()
                .filter(|(i, _)| accts[*i].ty == 4 || (accts[*i].ty == 5 && accts[*i].code != "5900"))
                .map(|(i, b)| b - month_pnl_mark.get(&i).copied().unwrap_or(0))
                .sum();
            let tax = (-pnl) * 21 / 100;
            g.two(d, "tax", format!("Income tax expense, {month_name}"), "5900", "2602", tax);
            for (i, b) in g.bal.iter().enumerate() {
                if accts[i].ty >= 4 {
                    month_pnl_mark.insert(i, *b);
                }
            }
        }
        d += 1;
    }

    // Adjustments to March 31 recorded after the quarter ended.
    let adj: &[(i32, &str, &[(bool, &str, i128)])] = &[
        (ymd(2026, 4, 2), "Deposit interest true-up, March", &[(true, "5210", 1_184_322_17), (false, "2601", 1_184_322_17)]),
        (ymd(2026, 4, 8), "Quarter-end CECL model run: provision true-up", &[(true, "5400", 14_260_000_00), (false, "1430", 14_260_000_00)]),
        (ymd(2026, 4, 13), "Available-for-sale securities marked to fair value at quarter end, net of deferred tax at 21%",
            &[(true, "3500", 30_344_078_92), (true, "1952", 8_066_147_56), (false, "1222", 38_410_226_48)]),
        (ymd(2026, 4, 15), "Income tax provision true-up, first quarter", &[(true, "5900", 2_915_400_00), (false, "2602", 2_915_400_00)]),
        (ymd(2026, 5, 14), "Additional allowance on nonfarm nonresidential loan 7716-2045, with its tax effect (auditor's proposed adjustment)",
            &[(true, "5400", 23_600_000_00), (false, "1430", 23_600_000_00), (true, "2602", 4_956_000_00), (false, "5900", 4_956_000_00)]),
        (ymd(2026, 7, 9), "Reverse interest accrued on two nonaccrual C&I loans", &[(true, "4110", 3_870_512_40), (false, "1951", 3_870_512_40)]),
    ];
    for (rec, text, legs) in adj {
        // Recorded first thing in the morning, before the day's batches.
        let before = g.out.len();
        g.post(*rec, q1_end, ADJUSTING, "adjustment", (*text).into(), legs);
        if let Some(last) = g.out.get_mut(before) {
            last.1 = 0;
        }
    }

    let mut rows = g.out;
    rows.sort_by_key(|r| (r.0, r.1));
    let mut entries: Vec<Entry> = rows.into_iter().map(|r| r.2).collect();
    for (i, e) in entries.iter_mut().enumerate() {
        e.seq = i as u64 + 1;
        let (dr, cr) = e.legs.iter().fold((0i128, 0i128), |(dr, cr), l| {
            if l.debit { (dr + l.m, cr) } else { (dr, cr + l.m) }
        });
        if dr != cr || e.legs.iter().any(|l| l.m <= 0 || l.a == usize::MAX) {
            return Err(format!("generated entry {} does not balance: {}", e.seq, e.text));
        }
    }
    let marks = vec![
        Mark { day: ymd(2026, 2, 9), key: "p01", label: "FY2026-P01 closed" },
        Mark { day: ymd(2026, 3, 9), key: "p02", label: "FY2026-P02 closed" },
        Mark { day: q1_end, key: "qe", label: "Quarter ends" },
        Mark { day: ymd(2026, 4, 6), key: "soft", label: "FY2026-P03 soft-closed" },
        Mark { day: ymd(2026, 4, 21), key: "closed", label: "FY2026-P03 closed" },
        Mark { day: ymd(2026, 4, 28), key: "filed", label: "Call Report filed" },
        Mark { day: ymd(2026, 5, 14), key: "late", label: "Adjustment into closed March" },
        Mark { day: ymd(2026, 5, 19), key: "amended", label: "Amended Call Report filed" },
        Mark { day: ymd(2026, 6, 8), key: "exam", label: "Examination starts" },
        Mark { day: ymd(2026, 7, 9), key: "reversal", label: "Accrual reversed" },
        Mark { day: head, key: "now", label: "Today" },
    ];
    Ok(Bank {
        accts,
        by_code,
        entries,
        marks,
    })
}

fn credited_this_month(g: &Gen, month: u8) -> bool {
    g.out.iter().rev().take(400).any(|(rec, _, e)| {
        e.kind == "deposit-interest"
            && e.text.starts_with("Interest credited")
            && DateDay(*rec).ymd().1 == month
    })
}

fn category(code: &str) -> &'static str {
    match code {
        "1421" => "C&I loans",
        "1422" => "construction loans",
        "1423" => "nonfarm nonresidential loans",
        "1424" => "multifamily loans",
        "1425" => "residential mortgages",
        "1426" => "home equity lines",
        "1427" => "credit cards",
        "1428" => "auto and consumer loans",
        _ => "loans",
    }
}

// ------------------------------------------------------------------- folding

/// Per-account (debits, credits) over entries effective in `[from, through]`
/// and recorded at or before `known`.
fn fold(bank: &Bank, from: Option<i32>, through: i32, known: u64) -> Vec<(i128, i128)> {
    let mut cells = vec![(0i128, 0i128); bank.accts.len()];
    for e in &bank.entries {
        if e.seq > known || e.eff > through || from.is_some_and(|f| e.eff < f) {
            continue;
        }
        for l in &e.legs {
            let c = &mut cells[l.a];
            if l.debit {
                c.0 += l.m;
            } else {
                c.1 += l.m;
            }
        }
    }
    cells
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Rc,
    Ri,
    Hc,
}

impl Form {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "RC" => Ok(Self::Rc),
            "RI" => Ok(Self::Ri),
            "HC" => Ok(Self::Hc),
            other => Err(format!("unknown schedule `{other}` (RC, RI or HC)")),
        }
    }
    fn definition(self) -> RegulatoryScheduleDefinition {
        match self {
            Self::Rc => RegulatoryScheduleDefinition::ffiec_041_schedule_rc_2026q1(),
            Self::Ri => RegulatoryScheduleDefinition::ffiec_041_schedule_ri_2026q1(),
            Self::Hc => RegulatoryScheduleDefinition::fr_y9c_schedule_hc_2026q1(),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Rc => "RC",
            Self::Ri => "RI",
            Self::Hc => "HC",
        }
    }
}

/// What goes wrong, for the edits figure.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Break {
    None,
    /// A preparer types the loan system's net loans (which leave out loans held
    /// for sale) over the evaluated cell.
    Override,
    /// The trial balance export lost its last row (2603 Other liabilities, and
    /// 5900 income taxes for the income schedule).
    Dropped,
    /// A new account, 1435 Recoveries, set up under the allowance's code range
    /// but typed as Revenue, takes the quarter's recoveries.
    Mistyped,
    /// No Instrument snapshot names each loan's Call Report category.
    MissingAttribute,
}

impl Break {
    fn parse(s: &str) -> Self {
        match s {
            "override" => Self::Override,
            "dropped" => Self::Dropped,
            "mistyped" => Self::Mistyped,
            "attribute" => Self::MissingAttribute,
            _ => Self::None,
        }
    }
}

fn input_of(bank: &Bank, form: Form, known: u64, brk: Break) -> StatementInput {
    let q1 = ymd(2026, 1, 1);
    let q1_end = ymd(2026, 3, 31);
    let from = (form == Form::Ri).then_some(q1);
    let cells = fold(bank, from, q1_end, known);
    let dropped: &[&str] = if brk == Break::Dropped { &["2603", "5900"] } else { &[] };
    let accounts = bank
        .accts
        .iter()
        .map(|a| Account {
            id: acct_id(&a.code),
            code: a.code.clone(),
            name: a.name.clone(),
            account_type: a.ty,
            is_leaf: a.leaf,
        })
        .collect();
    let balances = bank
        .accts
        .iter()
        .zip(&cells)
        .filter(|(a, c)| a.leaf && (c.0 != 0 || c.1 != 0) && !dropped.contains(&a.code.as_str()))
        .map(|(a, c)| AccountBalance {
            account_id: acct_id(&a.code),
            unit_id: USD,
            debits: c.0,
            credits: c.1,
        })
        .collect();
    StatementInput {
        book_id: BOOK,
        branch_id: Id128::TRUNK,
        known_at: known,
        accounts,
        units: vec![USD],
        columns: vec![ColumnInput {
            label: if form == Form::Ri { "2026Q1 year to date".into() } else { "2026-03-31".into() },
            periods: vec!["FY2026-P01".into(), "FY2026-P02".into(), "FY2026-P03".into()],
            effective_from: from.map(DateDay),
            effective_through: DateDay(q1_end),
            balances,
        }],
    }
}

/// The bank as a scenario leaves it: the mis-typed recoveries account moves
/// the quarter's recoveries out of the allowance.
fn scenario_bank(brk: Break) -> Result<Bank, String> {
    let mut b = bank()?;
    if brk == Break::Mistyped {
        let at = b.accts.iter().position(|a| a.code.as_str() > "1435").unwrap_or(b.accts.len());
        b.accts.insert(at, Acct {
            code: "1435".into(),
            name: "Recoveries on loans previously charged off".into(),
            ty: 4,
            leaf: true,
        });
        // Re-index legs past the insertion point.
        for e in &mut b.entries {
            for l in &mut e.legs {
                if l.a >= at {
                    l.a += 1;
                }
            }
        }
        b.by_code = b.accts.iter().enumerate().map(|(i, a)| (a.code.clone(), i)).collect();
        let allowance = b.at("1430")?;
        for e in &mut b.entries {
            if e.kind == "recovery" {
                for l in &mut e.legs {
                    if l.a == allowance {
                        l.a = at;
                    }
                }
            }
        }
    }
    Ok(b)
}

struct Evaluated {
    def: RegulatoryScheduleDefinition,
    stmt: Statement,
}

/// Evaluate one schedule the production way, with the declared Instrument
/// attributes the page supplies (all of them unless the scenario withholds
/// the loan category).
fn evaluate(bank: &Bank, form: Form, known: u64, brk: Break) -> Result<Evaluated, String> {
    let def = form.definition();
    let input = input_of(bank, form, known, brk);
    let mut provided: BTreeSet<(String, String)> = BTreeSet::new();
    for spec in &def.declared_instrument_inputs {
        if brk == Break::MissingAttribute && spec.instrument_kind == "Loan" {
            continue;
        }
        provided.insert((spec.instrument_kind.clone(), spec.attribute_name.clone()));
    }
    let mut stmt = def
        .evaluate_with_instrument_attributes(&input, &provided)
        .map_err(|e| e.to_string())?;
    if brk == Break::Override {
        // The typed-over cell: the allowance keyed from the CECL model's run
        // before the April 8 true-up, or net interest income from the ALM
        // system. Each is lower than the book by a fixed amount.
        let (target, delta) = match form {
            Form::Rc => ("RCON3123", 14_260_000_00),
            Form::Hc => ("BHCK3123", 14_260_000_00),
            Form::Ri => ("RIAD4074", 1_250_000_00),
        };
        if let Some(line) = stmt.lines.iter_mut().find(|l| l.code == target) {
            for a in &mut line.amounts {
                *a -= delta;
            }
        }
    }
    Ok(Evaluated { def, stmt })
}

fn amount(stmt: &Statement, code: &str) -> i128 {
    stmt.lines
        .iter()
        .find(|l| l.code == code)
        .and_then(|l| l.amounts.first().copied())
        .unwrap_or(0)
}

fn known_of(bank: &Bank, req: &Json) -> u64 {
    match req.str("known") {
        Some("filed") => bank.seq_at(ymd(2026, 4, 28)),
        Some("amended") => bank.seq_at(ymd(2026, 5, 19)),
        Some("exam") => bank.seq_at(ymd(2026, 6, 8)),
        Some("qe") => bank.seq_at(ymd(2026, 3, 31)),
        Some(day) if day.len() == 10 => DateDay::parse(day).map_or(bank.head(), |d| bank.seq_at(d.0)),
        _ => req.int("seq").map_or(bank.head(), |s| (s.max(0) as u64).min(bank.head())),
    }
}

fn describe_expr(expr: &AccountSetExpr) -> String {
    match expr {
        AccountSetExpr::AccountCodePrefixes(p) => format!("codes {}", p.iter().map(|c| format!("{c}*")).collect::<Vec<_>>().join(", ")),
        AccountSetExpr::AccountTypes(t) => {
            let names: Vec<&str> = t
                .iter()
                .map(|t| match t {
                    1 => "assets",
                    2 => "liabilities",
                    3 => "equity",
                    4 => "revenue",
                    5 => "expense",
                    _ => "?",
                })
                .collect();
            format!("every {} account", names.join(", "))
        }
        AccountSetExpr::Difference { include, exclude } => {
            format!("{} except {}", describe_expr(include), describe_expr(exclude))
        }
        #[allow(unreachable_patterns)]
        other => format!("{other:?}"),
    }
}

fn terms(out: &mut Out, key: &str, terms: &[FfiecEditTerm]) {
    out.arr_at(key);
    for t in terms {
        out.obj().s("line", &t.line_code).n("w", i64::from(t.weight)).end_obj();
    }
    out.end_arr();
}

/// One schedule, everything about it.
fn schedule_full(bank: &Bank, form: Form, known: u64, brk: Break, thousands: bool, out: &mut Out) -> R {
    let ev = match evaluate(bank, form, known, brk) {
        Ok(ev) => ev,
        Err(e) => {
            out.s("refused", &e);
            return Ok(());
        }
    };
    let def = &ev.def;
    out.s("form", def.form.as_str())
        .s("schedule", &def.schedule_code)
        .s("instruction_version", &def.instruction_version)
        .s("title", &def.statement_definition.title)
        .s("definition_digest", &crate::hex(&ev.stmt.definition_digest))
        .n("known", ev.stmt.known_at as i64);
    out.arr_at("declared");
    for spec in &def.declared_instrument_inputs {
        out.obj()
            .s("line", &spec.line_code)
            .s("kind", &spec.instrument_kind)
            .s("attribute", &spec.attribute_name)
            .end_obj();
    }
    out.end_arr();
    out.arr_at("lines");
    for (line, d) in ev.stmt.lines.iter().zip(&def.statement_definition.lines) {
        out.obj()
            .s("code", &line.code)
            .s("label", &line.label)
            .big("amount", line.amounts.first().copied().unwrap_or(0))
            .b("check", def.statement_definition.check_lines.contains(&line.code));
        match &d.source {
            CustomLineSource::AccountSet { expr, sign } => {
                out.s("kind", "accounts")
                    .s("src", &describe_expr(expr))
                    .s("sign", &format!("{sign:?}").to_lowercase());
            }
            CustomLineSource::Formula { add, subtract } => {
                out.s("kind", "formula");
                out.arr_at("add");
                for a in add {
                    out.item_s(a);
                }
                out.end_arr().arr_at("sub");
                for a in subtract {
                    out.item_s(a);
                }
                out.end_arr();
            }
            #[allow(unreachable_patterns)]
            _ => {
                out.s("kind", "other");
            }
        }
        out.end_obj();
    }
    out.end_arr();
    // Every leaf the statement covered and the line it landed on.
    let q1 = ymd(2026, 1, 1);
    let from = (form == Form::Ri).then_some(q1);
    let cells = fold(bank, from, ymd(2026, 3, 31), known);
    out.arr_at("mappings");
    for m in &ev.stmt.mappings {
        let i = bank.by_code.get(&m.account.code).copied();
        let (dr, cr) = i.map_or((0, 0), |i| cells[i]);
        out.obj()
            .s("code", &m.account.code)
            .s("name", &m.account.name)
            .n("type", i64::from(m.account.account_type))
            .s("line", &m.line_code)
            .big("net", dr - cr)
            .end_obj();
    }
    out.end_arr();

    let set = edits_for_schedule(def).map_err(|e| e.to_string())?;
    out.obj_at("edits")
        .s("form_at_quarter", &set.form_at_quarter)
        .s(
            "source",
            match &set.source {
                EditSource::Illustrative => "illustrative",
                EditSource::Published { .. } => "published",
            },
        );
    out.arr_at("rules");
    for e in &set.edits {
        out.obj()
            .s("id", &e.edit_id)
            .s("kind", e.kind.as_str())
            .s("description", &e.description)
            .s("op", e.operator.as_str());
        terms(out, "lhs", &e.lhs_terms);
        terms(out, "rhs", &e.rhs_terms);
        out.end_obj();
    }
    out.end_arr();
    let report = evaluate_regulatory_edits(&ev.stmt, &set.form_at_quarter, &set.edits)
        .map_err(|e| e.to_string())?;
    out.n("validity_passed", report.validity_passed as i64)
        .n("validity_failed", report.validity_failed as i64)
        .n("quality_passed", report.quality_passed as i64)
        .n("quality_failed", report.quality_failed as i64)
        .s("schedule_digest", &crate::hex(&report.schedule_digest.0))
        .s(
            "certificate",
            &report.certificate_digest().map(|d| crate::hex(&d.0)).unwrap_or_default(),
        );
    out.arr_at("rows");
    for r in &report.rows {
        out.obj()
            .s("id", &r.edit_id)
            .s("kind", r.kind.as_str())
            .big("lhs", r.lhs_mantissa)
            .s("op", r.operator.as_str())
            .big("rhs", r.rhs_mantissa)
            .big("delta", r.delta_mantissa)
            .b("passed", r.passed)
            .end_obj();
    }
    out.end_arr().end_obj();

    if thousands {
        let spec = PresentationRoundingSpec {
            rounding_law: fa_money::RoundingLaw::HalfUp,
            scale_reduction_digits: 5,
            residual_line_code: "rounding".into(),
            residual_line_label: "Presentation rounding".into(),
        };
        let presented = apply_presentation_rounding(&ev.stmt, &def.statement_definition, &spec)
            .map_err(|e| e.to_string())?;
        out.arr_at("thousands");
        for l in &presented.lines {
            out.obj()
                .s("code", &l.code)
                .s("label", &l.label)
                .big("amount", l.presented_amounts.first().copied().unwrap_or(0))
                .big("error", l.rounding_errors.first().copied().unwrap_or(0))
                .b("residual", l.is_residual_line)
                .end_obj();
        }
        out.end_arr();
        // The same edits over the figures rounded line by line, as a filer
        // keying thousands would have them.
        let mut rounded = ev.stmt.clone();
        for line in &mut rounded.lines {
            if let Some(p) = presented.lines.iter().find(|p| !p.is_residual_line && p.code == line.code) {
                line.amounts.clone_from(&p.presented_amounts);
            }
        }
        let report = evaluate_regulatory_edits(&rounded, &set.form_at_quarter, &set.edits)
            .map_err(|e| e.to_string())?;
        out.arr_at("thousands_edits");
        for r in &report.rows {
            out.obj()
                .s("id", &r.edit_id)
                .big("lhs", r.lhs_mantissa)
                .s("op", r.operator.as_str())
                .big("rhs", r.rhs_mantissa)
                .big("delta", r.delta_mantissa)
                .b("passed", r.passed)
                .end_obj();
        }
        out.end_arr();
    }
    Ok(())
}

fn schedule_op(req: &Json, out: &mut Out) -> R {
    let form = Form::parse(req.str("form").unwrap_or("RC"))?;
    let brk = Break::parse(req.str("break").unwrap_or(""));
    let bank = scenario_bank(brk)?;
    let known = known_of(&bank, req);
    schedule_full(&bank, form, known, brk, req.bool("thousands") == Some(true), out)
}

// -------------------------------------------------------------------- book

fn book(req: &Json, out: &mut Out) -> R {
    let bank = bank()?;
    let known = known_of(&bank, req);
    let q1_end = ymd(2026, 3, 31);
    let stock = fold(&bank, None, q1_end, known);
    let flow = fold(&bank, Some(ymd(2026, 1, 1)), q1_end, known);
    out.n("entries", bank.entries.len() as i64)
        .n("known", known as i64)
        .n("legs", bank.entries.iter().map(|e| e.legs.len()).sum::<usize>() as i64)
        .n("q1_entries", bank.entries.iter().filter(|e| e.eff <= q1_end && e.eff >= ymd(2026, 1, 1)).count() as i64)
        .s("book_id", &crate::hex(&BOOK.0));
    out.arr_at("accounts");
    for (i, a) in bank.accts.iter().enumerate() {
        out.obj()
            .s("code", &a.code)
            .s("name", &a.name)
            .n("type", i64::from(a.ty))
            .b("leaf", a.leaf)
            .big("stock", stock[i].0 - stock[i].1)
            .big("flow", flow[i].0 - flow[i].1)
            .n("entries", bank.entries.iter().filter(|e| e.legs.iter().any(|l| l.a == i)).count() as i64)
            .end_obj();
    }
    out.end_arr();
    // Entries by recorded day and kind, for the activity strip.
    let mut by_day: BTreeMap<(i32, &str), (i64, i128)> = BTreeMap::new();
    for e in &bank.entries {
        let gross: i128 = e.legs.iter().filter(|l| l.debit).map(|l| l.m).sum();
        let c = by_day.entry((e.rec, e.kind)).or_insert((0, 0));
        c.0 += 1;
        c.1 += gross;
    }
    out.arr_at("days");
    for ((day, kind), (n, gross)) in &by_day {
        out.obj().s("day", &render(*day)).s("kind", kind).n("n", *n).big("gross", *gross).end_obj();
    }
    out.end_arr();
    out.arr_at("marks");
    for m in &bank.marks {
        out.obj().s("day", &render(m.day)).s("key", m.key).s("label", m.label).n("seq", bank.seq_at(m.day) as i64).end_obj();
    }
    out.end_arr();
    Ok(())
}

// ------------------------------------------------------------------- drill

/// From one schedule line to the accounts that feed it and the entries behind
/// each account, as known at the requested frontier.
fn drill(req: &Json, out: &mut Out) -> R {
    let form = Form::parse(req.str("form").unwrap_or("RC"))?;
    let bank = bank()?;
    let known = known_of(&bank, req);
    let line = req.str("line").ok_or("drill needs a line")?;
    let ev = evaluate(&bank, form, known, Break::None)?;
    let q1 = ymd(2026, 1, 1);
    let q1_end = ymd(2026, 3, 31);
    let from = (form == Form::Ri).then_some(q1);
    // A formula line drills through its operands to their accounts.
    let mut lines = vec![line.to_string()];
    let mut i = 0;
    while i < lines.len() {
        if let Some(d) = ev.def.statement_definition.lines.iter().find(|d| d.code == lines[i])
            && let CustomLineSource::Formula { add, subtract } = &d.source
        {
            for op in add.iter().chain(subtract) {
                if !lines.contains(op) {
                    lines.push(op.clone());
                }
            }
        }
        i += 1;
    }
    let target: BTreeSet<&str> = lines.iter().map(String::as_str).collect();
    let accounts: Vec<(usize, String)> = ev
        .stmt
        .mappings
        .iter()
        .filter(|m| target.contains(m.line_code.as_str()))
        .filter_map(|m| bank.by_code.get(&m.account.code).map(|i| (*i, m.line_code.clone())))
        .collect();
    out.s("line", line).big("amount", amount(&ev.stmt, line)).n("known", known as i64);
    out.arr_at("through");
    for l in &lines {
        out.obj().s("code", l).big("amount", amount(&ev.stmt, l)).end_obj();
    }
    out.end_arr();
    let set: BTreeSet<usize> = accounts.iter().map(|a| a.0).collect();
    let mut total_entries = 0usize;
    out.arr_at("accounts");
    for (a, via) in &accounts {
        let acct = &bank.accts[*a];
        let mut dr = 0i128;
        let mut cr = 0i128;
        let mut hits: Vec<(&Entry, i128)> = Vec::new();
        for e in &bank.entries {
            if e.seq > known || e.eff > q1_end || from.is_some_and(|f| e.eff < f) {
                continue;
            }
            let mut net = 0i128;
            for l in e.legs.iter().filter(|l| l.a == *a) {
                if l.debit {
                    dr += l.m;
                    net += l.m;
                } else {
                    cr += l.m;
                    net -= l.m;
                }
            }
            if e.legs.iter().any(|l| l.a == *a) {
                hits.push((e, net));
            }
        }
        total_entries += hits.len();
        out.obj()
            .s("code", &acct.code)
            .s("name", &acct.name)
            .s("line", via)
            .big("debits", dr)
            .big("credits", cr)
            .n("count", hits.len() as i64);
        // The largest movements, then the ones recorded after the quarter.
        let mut top: Vec<&(&Entry, i128)> = hits.iter().collect();
        top.sort_by(|x, y| y.1.abs().cmp(&x.1.abs()).then(x.0.seq.cmp(&y.0.seq)));
        let late: Vec<&(&Entry, i128)> = hits.iter().filter(|h| h.0.rec > q1_end).collect();
        let mut shown: Vec<&(&Entry, i128)> = top.into_iter().take(8).collect();
        for l in late {
            if !shown.iter().any(|s| s.0.seq == l.0.seq) {
                shown.push(l);
            }
        }
        out.arr_at("entries");
        for (e, net) in shown {
            out.obj()
                .n("seq", e.seq as i64)
                .s("eff", &render(e.eff))
                .s("rec", &render(e.rec))
                .s("text", &e.text)
                .s("class", if e.class == ADJUSTING { "Adjusting" } else { "Original" })
                .big("net", *net);
            out.arr_at("legs");
            for l in &e.legs {
                out.obj()
                    .s("side", if l.debit { "D" } else { "C" })
                    .s("code", &bank.accts[l.a].code)
                    .b("here", set.contains(&l.a))
                    .big("m", l.m)
                    .end_obj();
            }
            out.end_arr().end_obj();
        }
        out.end_arr();
        // Net movement by effective week, for a sparkline.
        let mut weeks = [0i128; 14];
        for (e, net) in &hits {
            if e.eff >= q1 {
                let w = ((e.eff - q1) / 7).clamp(0, 13) as usize;
                weeks[w] += net;
            }
        }
        let opening: i128 = hits.iter().filter(|h| h.0.eff < q1).map(|h| h.1).sum();
        out.big("opening", opening);
        out.arr_at("weeks");
        for w in weeks {
            out.item_big(w);
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    out.n("entries", total_entries as i64);
    Ok(())
}

// ------------------------------------------------------------------- edits

/// All three schedules under one scenario: which refuse, which edits fail.
fn edits(req: &Json, out: &mut Out) -> R {
    let brk = Break::parse(req.str("break").unwrap_or(""));
    let bank = scenario_bank(brk)?;
    let known = known_of(&bank, req);
    out.arr_at("schedules");
    for form in [Form::Rc, Form::Ri, Form::Hc] {
        out.obj().s("schedule", form.name());
        match evaluate(&bank, form, known, brk) {
            Err(e) => {
                out.s("refused", &e);
            }
            Ok(ev) => {
                let set = edits_for_schedule(&ev.def).map_err(|e| e.to_string())?;
                let report = evaluate_regulatory_edits(&ev.stmt, &set.form_at_quarter, &set.edits)
                    .map_err(|e| e.to_string())?;
                out.s("form", ev.def.form.as_str())
                    .s("form_at_quarter", &set.form_at_quarter)
                    .s("certificate", &report.certificate_digest().map(|d| crate::hex(&d.0)).unwrap_or_default());
                out.arr_at("rows");
                for (r, e) in report.rows.iter().zip(&set.edits) {
                    out.obj()
                        .s("id", &r.edit_id)
                        .s("kind", r.kind.as_str())
                        .s("description", &e.description)
                        .big("lhs", r.lhs_mantissa)
                        .s("op", r.operator.as_str())
                        .big("rhs", r.rhs_mantissa)
                        .big("delta", r.delta_mantissa)
                        .b("passed", r.passed);
                    terms(out, "lhs_terms", &e.lhs_terms);
                    terms(out, "rhs_terms", &e.rhs_terms);
                    out.end_obj();
                }
                out.end_arr();
                out.arr_at("lines");
                for l in &ev.stmt.lines {
                    out.obj().s("code", &l.code).big("amount", l.amounts.first().copied().unwrap_or(0)).end_obj();
                }
                out.end_arr();
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

// ------------------------------------------------------------------- known

const WATCH_RC: &[&str] = &["RCON2170", "RCON2122", "RCON3123", "RCONB529", "RCON1773", "RCON2145", "RCON2948", "RCON3210"];
const WATCH_RI: &[&str] = &["RIAD4107", "RIAD4073", "RIAD4074", "RIADJJ33", "RIAD4302", "RIAD4340"];

/// The quarter's schedules as known on each recorded day from March 31 to
/// today, the examiner's token on each of those days, and the period law on
/// the May adjustment.
fn known(_req: &Json, out: &mut Out) -> R {
    use fa_policy::admit::{Observes, Reach, current, reach};

    let bank = bank()?;
    let start = ymd(2026, 3, 31);
    let end = ymd(2026, 7, 15);
    let exam_seq = bank.seq_at(ymd(2026, 6, 8));
    let cap = examiner_token(&bank, exam_seq)?;
    let zero = cap.expires_at().ok_or("no expiry")?;
    let at = |n: u64| {
        let mut s = zero;
        s.0 = n;
        s
    };
    out.n("exam_seq", exam_seq as i64).n("head", bank.head() as i64);
    out.arr_at("days");
    // The quarter's schedules change only when an entry effective in it is
    // recorded, so evaluate once per such entry.
    let q1_end = ymd(2026, 3, 31);
    let mut last: Option<(usize, Vec<i128>)> = None;
    for day in start..=end {
        let seq = bank.seq_at(day);
        let q1_known = bank.entries.iter().filter(|e| e.seq <= seq && e.eff <= q1_end).count();
        let values = match &last {
            Some((k, v)) if *k == q1_known => v.clone(),
            _ => {
                let rc = evaluate(&bank, Form::Rc, seq, Break::None)?;
                let ri = evaluate(&bank, Form::Ri, seq, Break::None)?;
                let mut v: Vec<i128> = WATCH_RC.iter().map(|c| amount(&rc.stmt, c)).collect();
                v.extend(WATCH_RI.iter().map(|c| amount(&ri.stmt, c)));
                v
            }
        };
        let r = Reach {
            branch: Some(Id128::TRUNK),
            observes: Observes::At(at(seq)),
            periods: None,
            through: None,
            accounts: None,
        };
        let verdict = current(&cap, at(bank.seq_at(day)))
            .and_then(|()| reach(&cap, &r, None));
        out.obj().s("day", &render(day)).n("seq", seq as i64);
        out.arr_at("v");
        for x in &values {
            out.item_big(*x);
        }
        out.end_arr();
        match verdict {
            Ok(()) => {
                out.b("admitted", true);
            }
            Err(d) => {
                out.b("admitted", false).s("denial", &d.message()).s("code", d.code());
            }
        }
        out.end_obj();
        last = Some((q1_known, values));
    }
    out.end_arr();
    out.arr_at("watch_rc");
    for c in WATCH_RC {
        out.item_s(c);
    }
    out.end_arr().arr_at("watch_ri");
    for c in WATCH_RI {
        out.item_s(c);
    }
    out.end_arr();
    out.arr_at("marks");
    for m in &bank.marks {
        out.obj().s("day", &render(m.day)).s("key", m.key).s("label", m.label).n("seq", bank.seq_at(m.day) as i64).end_obj();
    }
    out.end_arr();
    // The adjustments to March 31 recorded after it.
    out.arr_at("late");
    for e in bank.entries.iter().filter(|e| e.class == ADJUSTING) {
        out.obj().n("seq", e.seq as i64).s("rec", &render(e.rec)).s("eff", &render(e.eff)).s("text", &e.text);
        out.arr_at("legs");
        for l in &e.legs {
            out.obj().s("side", if l.debit { "D" } else { "C" }).s("code", &bank.accts[l.a].code).big("m", l.m).end_obj();
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    // Full RC and RI at each named frontier.
    out.arr_at("frontiers");
    for (key, label, day) in [
        ("filed", "As filed, April 28", ymd(2026, 4, 28)),
        ("amended", "As amended, May 19", ymd(2026, 5, 19)),
        ("exam", "As known on the exam date, June 8", ymd(2026, 6, 8)),
        ("now", "As stated today, July 15", end),
    ] {
        let seq = bank.seq_at(day);
        out.obj().s("key", key).s("label", label).s("day", &render(day)).n("seq", seq as i64);
        for (name, form) in [("rc", Form::Rc), ("ri", Form::Ri)] {
            let ev = evaluate(&bank, form, seq, Break::None)?;
            out.arr_at(name);
            for l in &ev.stmt.lines {
                out.obj().s("code", &l.code).s("label", &l.label).big("amount", l.amounts.first().copied().unwrap_or(0)).end_obj();
            }
            out.end_arr();
        }
        out.end_obj();
    }
    out.end_arr();
    period_law(&bank, out)
}

/// The oracle's period law on the May 14 adjustment: refused under `post`
/// alone once March is closed, accepted under `post_closed` with an approval.
fn period_law(bank: &Bank, out: &mut Out) -> R {
    use fa_reference::{Account as OAccount, Intent, Leg as OLeg, Oracle, Side, Verdict};
    use fa_time::{FiscalCalendar, PeriodTransition};
    let calendar = FiscalCalendar::monthly("cal", 1, 1).map_err(|e| format!("{e:?}"))?;
    let mut o = Oracle::new(calendar);
    let late = bank
        .entries
        .iter()
        .find(|e| e.class == ADJUSTING && e.rec == ymd(2026, 5, 14))
        .ok_or("no May adjustment")?;
    for l in &late.legs {
        o.add_account(OAccount { code: bank.accts[l.a].code.clone(), is_leaf: true, unit: Some(USD) });
    }
    o.create_periods(2026);
    out.arr_at("period_law");
    for code in ["FY2026-P01", "FY2026-P02", "FY2026-P03"] {
        for (name, t) in [("open", PeriodTransition::Open), ("soft_close", PeriodTransition::SoftClose), ("close", PeriodTransition::Close)] {
            let r = o.transition(code, t);
            out.obj().s("period", code).s("t", name);
            match r {
                Ok((from, to)) => {
                    out.s("verdict", "transitioned").s("from", crate::state_name(from)).s("to", crate::state_name(to));
                }
                Err(c) => {
                    out.s("verdict", "refused").s("code", c);
                }
            }
            out.end_obj();
        }
    }
    let legs: Vec<OLeg> = late
        .legs
        .iter()
        .map(|l| OLeg {
            side: if l.debit { Side::Debit } else { Side::Credit },
            account: bank.accts[l.a].code.clone(),
            unit: USD,
            entity: None,
            mantissa: l.m,
        })
        .collect();
    for (ops, approvals) in [(vec!["post"], 0usize), (vec!["post", "post_closed"], 0), (vec!["post", "post_closed"], 1), (vec!["post", "post_closed"], 2)] {
        let intent = Intent {
            class: "Adjusting".into(),
            date: DateDay(late.eff),
            discriminator: None,
            legs: legs.clone(),
            key: format!("may-adjustment-{}", ops.len() + approvals).into_bytes(),
            ops: ops.iter().map(|s| (*s).to_string()).collect(),
            approvals,
            reverses: None,
            supersession_reason: 1,
            resolves: None,
            settles: Vec::new(),
        };
        out.obj().s("ops", &ops.join(" + ")).n("approvals", approvals as i64);
        let verdict = o.post(&intent);
        let posted = matches!(verdict, Verdict::Posted { .. });
        match verdict {
            Verdict::Posted { index, period } => {
                out.s("verdict", "posted").n("index", index as i64).s("period", &period);
            }
            Verdict::Recorded { index } => {
                out.s("verdict", "recorded").n("index", index as i64);
            }
            Verdict::Refused { code } => {
                out.s("verdict", "refused").s("code", code);
            }
        }
        out.end_obj();
        if posted {
            break;
        }
    }
    out.end_arr();
    Ok(())
}

// ------------------------------------------------------------------- token

/// The examiner-in-charge's capability under the Regulator template: this
/// bank's book only, the read-side ops, the bank-statement redaction contract,
/// an expiry, and pinned to what the book knew when the examination started.
///
/// Commit sequences are `fgdb_types::CommitSeq`, which this crate does not
/// depend on directly; each function that needs one takes the type from a
/// value fa-policy hands back (`expires_at`) and sets its public field.
fn examiner_token(bank: &Bank, exam_seq: u64) -> Result<fa_policy::Capability, String> {
    use fa_policy::{Capability, Op, ProfileTemplate};
    let examiner = fa_model::ids::entry_vid(BOOK, b"principal", b"examiner-in-charge");
    let issuer = fa_model::ids::entry_vid(BOOK, b"principal", b"chief-financial-officer");
    let proto = Capability::from_template(examiner, ProfileTemplate::Regulator, None, issuer)
        .map_err(|e| e.to_string())?
        .expiring_at(Default::default());
    let zero = proto.expires_at().ok_or("no expiry")?;
    let seq = |n: u64| {
        let mut s = zero;
        s.0 = n;
        s
    };
    let cap = Capability::from_template(
        examiner,
        ProfileTemplate::Regulator,
        Some(&[Op::Read, Op::Verify, Op::Produce, Op::PartialView]),
        issuer,
    )
    .map_err(|e| e.to_string())?
    .for_books(&[BOOK])
    .map_err(|e| e.to_string())?
    .expiring_at(seq(expiry(bank)))
    .with_redaction(1)
    .map_err(|e| e.to_string())?
    .known_at_most(seq(exam_seq));
    cap.validate_template(ProfileTemplate::Regulator)
        .map_err(|e| e.to_string())?;
    Ok(cap)
}

/// The token's expiry: a sequence some way past today's head, so it is live
/// for the whole examination and refuses once the book passes it.
fn expiry(bank: &Bank) -> u64 {
    bank.head() + 500
}

fn token(_req: &Json, out: &mut Out) -> R {
    use fa_policy::admit::{Intent, Observes, Reach, admit, admit_read, current, reach, require};
    use fa_policy::{Capability, Op, OperatorKind, ProfileTemplate};

    let bank = bank()?;
    let exam_seq = bank.seq_at(ymd(2026, 6, 8));
    let filed_seq = bank.seq_at(ymd(2026, 4, 28));
    let token = examiner_token(&bank, exam_seq)?;
    let cap = &token;
    let examiner = cap.holder();
    let issuer = cap.issuer();
    let zero = cap.expires_at().ok_or("no expiry")?;
    let expires = zero.0;
    let seq = |n: u64| {
        let mut s = zero;
        s.0 = n;
        s
    };

    // The registry: every template's ceiling, default grant and required caveats.
    out.arr_at("ops");
    for op in Op::ALL {
        out.item_s(op.name());
    }
    out.end_arr();
    out.arr_at("templates");
    for t in ProfileTemplate::ALL {
        out.obj().s("name", t.name()).b("external", t.is_external());
        out.arr_at("ceiling");
        for op in t.ops_ceiling() {
            out.item_s(op.name());
        }
        out.end_arr().arr_at("default");
        for op in t.default_ops() {
            out.item_s(op.name());
        }
        out.end_arr().arr_at("caveats");
        for c in t.required_caveats() {
            out.item_s(c);
        }
        out.end_arr().end_obj();
    }
    out.end_arr();

    out.obj_at("token")
        .s("template", "Regulator")
        .s("holder", &format!("{:032x}", examiner.0))
        .s("issuer", &format!("{:032x}", issuer.0))
        .s("book", &crate::hex(&BOOK.0))
        .n("known_at_most", exam_seq as i64)
        .n("expires_at", expires as i64)
        .n("redaction", i64::from(cap.redaction().unwrap_or(0)))
        .s("commitment", &cap.commitment().map(|c| crate::hex(&c)).unwrap_or_default())
        .n("bytes", cap.canonical_bytes().map_or(0, |b| b.len() as i64));
    out.arr_at("held");
    for op in cap.ops() {
        out.item_s(op.name());
    }
    out.end_arr().end_obj();

    // Acts the examiner tries, each decided by fa-policy before anything is read.
    let other_book = Id128(*b"another-bank-001");
    let stranger = fa_model::ids::entry_vid(BOOK, b"principal", b"someone-else");
    let at = |n: u64| Reach {
        branch: Some(Id128::TRUNK),
        observes: Observes::At(seq(n)),
        periods: None,
        through: None,
        accounts: None,
    };
    let head_reach = Reach {
        branch: Some(Id128::TRUNK),
        observes: Observes::Head,
        periods: None,
        through: None,
        accounts: None,
    };
    let write = |op: Op| Intent {
        principal: examiner,
        trunk: true,
        op,
        book: BOOK,
        legs: &[],
    };
    let now = seq(bank.head());
    let acts: Vec<(&str, &str, Result<(), fa_policy::Denial>)> = vec![
        ("read", "Read the book as known on the exam date",
            admit_read(cap, examiner, BOOK).and_then(|()| current(cap, now)).and_then(|()| reach(cap, &at(exam_seq), None))),
        ("read", "Read it as known when the Call Report was filed",
            admit_read(cap, examiner, BOOK).and_then(|()| current(cap, now)).and_then(|()| reach(cap, &at(filed_seq), None))),
        ("read", "Read it as known today",
            admit_read(cap, examiner, BOOK).and_then(|()| current(cap, now)).and_then(|()| reach(cap, &head_reach, None))),
        ("verify", "Recompute a balance from the journal", require(cap, Op::Verify, "verifying this book")),
        ("produce", "Take a bundle of evidence away", require(cap, Op::Produce, "producing a bundle")),
        ("partial_view", "Check entries against a checkpoint without the rest of the book", require(cap, Op::PartialView, "a partial view")),
        ("post", "Post an entry", admit(cap, &write(Op::Post))),
        ("approve", "Approve the bank's adjustment", admit(cap, &write(Op::Approve))),
        ("close", "Close or reopen a period", admit(cap, &write(Op::Close))),
        ("witness", "Sign the bank's checkpoint as a witness", admit(cap, &write(Op::Witness))),
        ("hold", "Place a legal hold", admit(cap, &write(Op::Hold))),
        ("privileged", "Open a bank statement's account-holder page", require(cap, Op::Privileged, "opening privileged document bytes")),
        ("books", "Read another bank's book with this token", admit_read(cap, examiner, other_book)),
        ("holder", "Lend the token to someone else", admit_read(cap, stranger, BOOK)),
        ("expires_at", "Use it after it expires", current(cap, seq(expires))),
    ];
    out.arr_at("acts");
    for (op, what, verdict) in acts {
        out.obj().s("op", op).s("what", what);
        match verdict {
            Ok(()) => {
                out.b("admitted", true);
            }
            Err(d) => {
                out.b("admitted", false)
                    .s("kind", d.kind())
                    .s("code", d.code())
                    .n("exit", i64::from(d.exit()))
                    .s("message", &d.message())
                    .s("fix", &d.fix());
            }
        }
        out.end_obj();
    }
    out.end_arr();
    out.b("reveals_statement_page", cap.reveals_contract(1));

    // Tokens the bank cannot issue under the Regulator template.
    let base = || Capability::from_template(examiner, ProfileTemplate::Regulator, None, issuer);
    let complete = |c: Capability| -> Result<Capability, fa_policy::CapabilityError> {
        c.for_books(&[BOOK])?.with_redaction(1)
    };
    let issuance: Vec<(&str, Result<(), fa_policy::CapabilityError>)> = vec![
        ("With no expiry", base().and_then(|c| complete(c)).and_then(|c| c.validate_template(ProfileTemplate::Regulator))),
        ("With no redaction contract", base().and_then(|c| c.for_books(&[BOOK])).map(|c| c.expiring_at(seq(expires)))
            .and_then(|c| c.validate_template(ProfileTemplate::Regulator))),
        ("With no books caveat", base().and_then(|c| c.with_redaction(1)).map(|c| c.expiring_at(seq(expires)))
            .and_then(|c| c.validate_template(ProfileTemplate::Regulator))),
        ("Granting hold", Capability::from_template(examiner, ProfileTemplate::Regulator, Some(&[Op::Read, Op::Hold]), issuer).map(|_| ())),
        ("Granting witness", Capability::from_template(examiner, ProfileTemplate::Regulator, Some(&[Op::Read, Op::Witness]), issuer).map(|_| ())),
        ("Granting post", Capability::from_template(examiner, ProfileTemplate::Regulator, Some(&[Op::Read, Op::Post]), issuer).map(|_| ())),
        ("Held by an agent", base().and_then(|c| complete(c)).map(|c| c.expiring_at(seq(expires)))
            .and_then(|c| c.with_operator_kind(OperatorKind::Agent))
            .and_then(|c| c.validate_template(ProfileTemplate::Regulator))),
    ];
    out.arr_at("issuance");
    for (what, r) in issuance {
        out.obj().s("what", what);
        match r {
            Ok(()) => {
                out.b("issued", true);
            }
            Err(e) => {
                out.b("issued", false).s("error", &e.to_string());
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

// ------------------------------------------------------------------- proofs

/// RFC 9162 subtree roots over `leaves`, memoised by (start, len), so every
/// inclusion path costs log n lookups.
struct Tree {
    node: fn(&[u8; 32], &[u8; 32]) -> [u8; 32],
    leaves: Vec<[u8; 32]>,
    memo: HashMap<(usize, usize), [u8; 32]>,
}

fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

impl Tree {
    fn new(node: fn(&[u8; 32], &[u8; 32]) -> [u8; 32], leaves: Vec<[u8; 32]>) -> Self {
        let mut t = Self { node, leaves, memo: HashMap::new() };
        let n = t.leaves.len();
        if n > 0 {
            t.build(0, n);
        }
        t
    }
    fn build(&mut self, s: usize, n: usize) -> [u8; 32] {
        if n == 1 {
            return self.leaves[s];
        }
        let k = split(n);
        let l = self.build(s, k);
        let r = self.build(s + k, n - k);
        let h = (self.node)(&l, &r);
        self.memo.insert((s, n), h);
        h
    }
    fn root_at(&self, s: usize, n: usize) -> [u8; 32] {
        if n == 1 { self.leaves[s] } else { self.memo.get(&(s, n)).copied().unwrap_or([0; 32]) }
    }
    fn root(&self) -> [u8; 32] {
        if self.leaves.is_empty() { fa_verify::tree::empty_root() } else { self.root_at(0, self.leaves.len()) }
    }
    fn path(&self, m: usize) -> Vec<[u8; 32]> {
        let mut p = Vec::new();
        self.path_in(m, 0, self.leaves.len(), &mut p);
        p
    }
    fn path_in(&self, m: usize, s: usize, n: usize, p: &mut Vec<[u8; 32]>) {
        if n <= 1 {
            return;
        }
        let k = split(n);
        if m < k {
            self.path_in(m, s, k, p);
            p.push(self.root_at(s + k, n - k));
        } else {
            self.path_in(m - k, s + k, n - k, p);
            p.push(self.root_at(s, k));
        }
    }
}

fn scope_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    fa_verify::blake3::hash_parts(fa_verify::scope::SCOPE_NODE_DOMAIN, &[l, r])
}

fn tuple_leaf(cp: &fa_verify::Checkpoint, account: u128, day: i32, leaf_index: u64) -> [u8; 32] {
    fa_verify::blake3::hash_parts(
        fa_verify::scope::SCOPE_LEAF_DOMAIN,
        &[&cp.book_id, &cp.branch_id, &account.to_le_bytes(), &day.to_le_bytes(), &leaf_index.to_le_bytes()],
    )
}

/// One sealed `fa:entry:v1` record per entry, built by fa-model's encoder,
/// with the envelope fa-verify derives from it.
struct Sealed {
    payload: Vec<u8>,
    proposal_len: usize,
    envelope: Vec<u8>,
    leaf: [u8; 32],
}

fn seal_entry(bank: &Bank, e: &Entry, bump: i128) -> Result<Sealed, String> {
    use fa_model::entry::{EntryClass, EntryOrigin, EntryPayload, LegPayload, SCHEMA_MINOR};
    use fa_model::erasable::{Erasable, SealKey};
    use fa_money::{Amount, Side, UnitId};
    let key = SealKey([0x42; 32]);
    let mut salt = [0u8; 32];
    salt[..8].copy_from_slice(&e.seq.to_le_bytes());
    let mut nonce = [0u8; 24];
    nonce[..8].copy_from_slice(&e.seq.to_le_bytes());
    let principal = fa_model::ids::entry_vid(BOOK, b"principal", b"regulatory-reporting");
    let mut proto = principal;
    let legs: Vec<LegPayload> = e
        .legs
        .iter()
        .map(|l| {
            let mut v = proto;
            v.0 = acct_id(&bank.accts[l.a].code);
            proto = v;
            LegPayload::simple(
                if l.debit { Side::Debit } else { Side::Credit },
                v,
                Amount::new(UnitId(USD), l.m + bump),
            )
        })
        .collect();
    let unit_totals = EntryPayload::fold_unit_totals(&legs).map_err(|e| format!("{e:?}"))?;
    let payload = EntryPayload {
        schema_minor: SCHEMA_MINOR,
        book_id: BOOK,
        branch_id: Id128::TRUNK,
        class: EntryClass(e.class),
        effective_date: DateDay(e.eff),
        document_date: None,
        description: Erasable::seal(&e.text, None, &key, salt, nonce),
        effective_period: None,
        legs,
        control: None,
        unit_totals,
        base_totals: None,
        idempotency_key: format!("ninefold-{}", e.seq).into_bytes(),
        origin: EntryOrigin::Intent { intent_oid: fa_model::Oid([7; 32]), intent_kind: 1 },
        principal_ref: principal,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        tags: Vec::new(),
        extensions: Vec::new(),
    };
    let proposal_len = payload.canonical_bytes().map_err(|e| format!("{e:?}"))?.len();
    let entry = payload.seal(Vec::new(), None).map_err(|e| format!("{e:?}"))?;
    let bytes = entry.encode().map_err(|e| format!("{e:?}"))?;
    let env = fa_verify::envelope::envelope_of_entry(&bytes, proposal_len, e.seq, 0)
        .map_err(|e| format!("{e:?}"))?;
    let envelope = env.encode();
    let leaf = fa_verify::tree::leaf_hash(&envelope);
    Ok(Sealed { payload: bytes, proposal_len, envelope, leaf })
}

fn checkpoint_of(tree: &Tree, through_seq: u64) -> fa_verify::Checkpoint {
    fa_verify::Checkpoint {
        book_id: BOOK.0,
        branch_id: Id128::TRUNK.0,
        through_seq,
        leaf_count: tree.leaves.len() as u64,
        root: tree.root(),
    }
}

fn path_bytes(w: &mut fa_verify::codec::Writer, path: &[[u8; 32]]) {
    w.count(path.len());
    for h in path {
        w.fixed(h);
    }
}

fn inclusion_proof(cp: &fa_verify::Checkpoint, index: usize, s: &Sealed, path: &[[u8; 32]]) -> Vec<u8> {
    let mut w = fa_verify::codec::Writer::default();
    w.bytes(fa_verify::proof::INCLUSION_FORMAT).fixed(&cp.encode()).u64(index as u64).bytes(&s.envelope);
    w.u8(1).u32(s.proposal_len as u32).bytes(&s.payload);
    path_bytes(&mut w, path);
    w.buf
}

fn proof(req: &Json, out: &mut Out) -> R {
    use fa_verify::proof::{RecordCheck, verify_consistency, verify_inclusion};
    use fa_verify::scope::{ScopeClaim, verify_scope};

    let bank = bank()?;
    let tamper = req.str("tamper").unwrap_or("none");
    let n_sample = req.int("sample").unwrap_or(24).clamp(1, 64) as usize;
    let seed = req.int("seed").unwrap_or(2026) as u64;
    let scope_code = req.str("account").unwrap_or("1430");

    let sealed: Vec<Sealed> = bank
        .entries
        .iter()
        .map(|e| seal_entry(&bank, e, 0))
        .collect::<Result<_, _>>()?;
    let book_bytes: usize = sealed.iter().map(|s| s.payload.len()).sum();
    let filed_seq = bank.seq_at(ymd(2026, 4, 28));
    let exam_seq = bank.seq_at(ymd(2026, 6, 8));
    let leaves: Vec<[u8; 32]> = sealed.iter().map(|s| s.leaf).collect();
    let exam_tree = Tree::new(fa_verify::tree::node_hash, leaves[..exam_seq as usize].to_vec());
    let exam_cp = checkpoint_of(&exam_tree, exam_seq);
    let filed_tree = Tree::new(fa_verify::tree::node_hash, leaves[..filed_seq as usize].to_vec());
    let filed_cp = checkpoint_of(&filed_tree, filed_seq);

    out.n("entries", bank.entries.len() as i64).n("book_bytes", book_bytes as i64);
    for (name, cp) in [("filed", &filed_cp), ("exam", &exam_cp)] {
        out.obj_at(name)
            .n("through_seq", cp.through_seq as i64)
            .n("leaf_count", cp.leaf_count as i64)
            .s("root", &crate::hex(&cp.root))
            .s("bytes", &crate::hex(&cp.encode()))
            .end_obj();
    }

    // Consistency: the exam-date tree extends the one the bank filed against.
    let mut w = fa_verify::codec::Writer::default();
    w.bytes(fa_verify::proof::CONSISTENCY_FORMAT).fixed(&filed_cp.encode()).fixed(&exam_cp.encode());
    let cpath = crate::subproof(filed_seq as usize, &exam_tree.leaves, true);
    path_bytes(&mut w, &cpath);
    let consistency = verify_consistency(&w.buf, &filed_cp, &exam_cp);
    out.obj_at("consistency")
        .n("path", cpath.len() as i64)
        .n("bytes", w.buf.len() as i64)
        .b("verified", consistency.is_ok())
        .s("error", &consistency.err().map(|e| e.to_string()).unwrap_or_default())
        .end_obj();

    // The sample: a seeded draw among entries effective in the quarter and
    // recorded by the exam date.
    let q1 = ymd(2026, 1, 1);
    let q1_end = ymd(2026, 3, 31);
    let pool: Vec<usize> = bank
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.seq <= exam_seq && e.eff >= q1 && e.eff <= q1_end)
        .map(|(i, _)| i)
        .collect();
    let mut rng = Rng(seed ^ 0x00ba_c0ff_ee00);
    let mut picks: Vec<usize> = Vec::new();
    while picks.len() < n_sample.min(pool.len()) {
        let p = pool[rng.below(pool.len() as u64) as usize];
        if !picks.contains(&p) {
            picks.push(p);
        }
    }
    picks.sort_unstable();
    let late_index = bank.entries.iter().position(|e| e.rec == ymd(2026, 7, 9) && e.class == ADJUSTING);
    let mut proof_bytes = 0usize;
    let mut verified = 0usize;
    out.n("pool", pool.len() as i64).n("seed", seed as i64);
    out.arr_at("sample");
    for (k, &i) in picks.iter().enumerate() {
        let e = &bank.entries[i];
        let tampered = tamper == "amount" && k == 0;
        let s_owned;
        let s = if tampered {
            s_owned = seal_entry(&bank, e, 100)?;
            &s_owned
        } else {
            &sealed[i]
        };
        let path = exam_tree.path(i);
        let bytes = inclusion_proof(&exam_cp, i, s, &path);
        proof_bytes += bytes.len();
        let r = verify_inclusion(&bytes, &exam_cp);
        if r.is_ok() {
            verified += 1;
        }
        out.obj()
            .n("seq", e.seq as i64)
            .n("index", i as i64)
            .s("eff", &render(e.eff))
            .s("rec", &render(e.rec))
            .s("text", &e.text)
            .n("path", path.len() as i64)
            .n("bytes", bytes.len() as i64)
            .b("tampered", tampered);
        match &r {
            Ok(inc) => {
                out.b("verified", true).s(
                    "record",
                    match inc.record {
                        RecordCheck::Recomputed => "recomputed",
                        RecordCheck::NotSupplied => "not supplied",
                    },
                );
                let legs = fa_model::entry::Entry::decode(&s.payload).map_err(|e| format!("{e:?}"))?.proposal.legs;
                out.arr_at("legs");
                for l in legs {
                    let code = bank
                        .accts
                        .iter()
                        .find(|a| acct_id(&a.code) == l.account_ref.0)
                        .map_or("?", |a| a.code.as_str());
                    out.obj()
                        .s("side", if l.side == fa_money::Side::Debit { "D" } else { "C" })
                        .s("code", code)
                        .big("m", l.amount.mantissa)
                        .end_obj();
                }
                out.end_arr();
            }
            Err(err) => {
                out.b("verified", false).s("error", &err.to_string());
            }
        }
        out.end_obj();
    }
    out.end_arr();
    out.n("verified", verified as i64).n("proof_bytes", proof_bytes as i64);

    // An entry recorded after the exam checkpoint, offered against it.
    if let Some(li) = late_index {
        let s = &sealed[li];
        let path = Tree::new(fa_verify::tree::node_hash, leaves.clone()).path(li);
        let bytes = inclusion_proof(&exam_cp, li, s, &path);
        let r = verify_inclusion(&bytes, &exam_cp);
        let e = &bank.entries[li];
        out.obj_at("after")
            .n("seq", e.seq as i64)
            .s("rec", &render(e.rec))
            .s("text", &e.text)
            .b("verified", r.is_ok())
            .s("error", &r.err().map(|e| e.to_string()).unwrap_or_default())
            .end_obj();
    }

    // The scope: every entry on one account, effective from the opening day
    // through March 31, proved complete against the exam-date checkpoint.
    let account = acct_id(scope_code);
    let from = ymd(2025, 12, 31);
    let mut tuples: Vec<(u128, i32, u64)> = Vec::new();
    for (i, s) in sealed.iter().take(exam_seq as usize).enumerate() {
        let env = fa_verify::LeafEnvelope::decode(&s.envelope).map_err(|e| e.to_string())?;
        if let Some(day) = env.effective_day {
            for a in &env.account_vids {
                tuples.push((*a, day, i as u64));
            }
        }
    }
    tuples.sort_unstable();
    let tleaves: Vec<[u8; 32]> = tuples.iter().map(|(a, d, i)| tuple_leaf(&exam_cp, *a, *d, *i)).collect();
    let stree = Tree::new(scope_node, tleaves);
    let count = tuples.len() as u64;
    let tree_root = if tuples.is_empty() { [0; 32] } else { stree.root() };
    let scope_root = fa_verify::blake3::hash_parts(fa_verify::scope::SCOPE_ROOT_DOMAIN, &[&count.to_le_bytes(), &tree_root]);
    let lo = tuples.partition_point(|t| (t.0, t.1) < (account, from));
    let hi = tuples.partition_point(|t| (t.0, t.1) <= (account, q1_end));
    let mut run: Vec<usize> = (lo..hi).collect();
    if tamper == "omit" && run.len() > 2 {
        // The producer leaves one entry out of the middle of the run.
        run.remove(run.len() / 2);
    }
    let mut w = fa_verify::codec::Writer::default();
    w.bytes(fa_verify::scope::SCOPE_FORMAT)
        .fixed(&exam_cp.encode())
        .u64(count)
        .u128(account)
        .i32(from)
        .i32(q1_end)
        .u64(lo as u64);
    w.count(run.len());
    let mut sum_dr = 0i128;
    let mut sum_cr = 0i128;
    let mut listed = Vec::new();
    for &p in &run {
        let (_, day, li) = tuples[p];
        w.i32(day).u64(li);
        path_bytes(&mut w, &stree.path(p));
        let s = &sealed[li as usize];
        w.bytes(&s.envelope);
        path_bytes(&mut w, &exam_tree.path(li as usize));
        let e = &bank.entries[li as usize];
        let mut net = 0i128;
        for l in e.legs.iter().filter(|l| acct_id(&bank.accts[l.a].code) == account) {
            if l.debit {
                sum_dr += l.m;
                net += l.m;
            } else {
                sum_cr += l.m;
                net -= l.m;
            }
        }
        listed.push((e.seq, e.eff, net, e.text.clone()));
    }
    for (present, at) in [(lo > 0, lo.wrapping_sub(1)), (hi < tuples.len(), hi)] {
        if present {
            let (a, d, i) = tuples[at];
            w.u8(1).u128(a).i32(d).u64(i);
            path_bytes(&mut w, &stree.path(at));
        } else {
            w.u8(0);
        }
    }
    let signed = fa_verify::SignedCheckpoint {
        checkpoint: exam_cp.clone(),
        state_oid: [0; 32],
        scope_index_root: scope_root,
        substrate_chain_commitment: [0; 32],
        witness_policy_oid: None,
        time_evidence_oid: None,
        // A minor-0 checkpoint: the page builds no per-account totals index.
        totals_index_root: None,
        body_digest: [0; 32],
        oid: [0; 32],
        signed_by: Vec::new(),
        not_judged: Vec::new(),
    };
    let claim = ScopeClaim { account, from, to: q1_end };
    let report = verify_scope(&w.buf, &signed, &claim, None);
    let rc = evaluate(&bank, Form::Rc, exam_seq, Break::None)?;
    out.obj_at("scope")
        .s("account", scope_code)
        .s("name", bank.by_code.get(scope_code).map_or("", |i| bank.accts[*i].name.as_str()))
        .s("from", &render(from))
        .s("to", &render(q1_end))
        .n("index_tuples", count as i64)
        .n("listed", run.len() as i64)
        .n("bytes", w.buf.len() as i64)
        .b("left", lo > 0)
        .b("right", hi < tuples.len())
        .big("debits", sum_dr)
        .big("credits", sum_cr)
        .big("rc_allowance", amount(&rc.stmt, "RCON3123"))
        .s("scope_root", &crate::hex(&scope_root));
    match report {
        Ok(rep) => {
            out.b("verified", true).n("leaves", rep.leaves.len() as i64).s(
                "premise",
                match rep.index_derivation {
                    fa_verify::IndexDerivation::Signed { .. } => "signed",
                    fa_verify::IndexDerivation::Recomputed => "recomputed",
                },
            );
        }
        Err(e) => {
            out.b("verified", false).s("error", &e.to_string());
        }
    }
    out.arr_at("entries");
    for (seq, eff, net, text) in &listed {
        out.obj().n("seq", *seq as i64).s("eff", &render(*eff)).big("net", *net).s("text", text).end_obj();
    }
    out.end_arr().end_obj();
    Ok(())
}
