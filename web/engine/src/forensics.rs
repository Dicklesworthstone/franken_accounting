//! Ops for chapter 06 Forensics, each named `forensics.<op>`. Only this chapter's
//! figures call them.
//!
//! - `forensics.blmis`: one published BLMIS customer account, decoded cell by
//!   cell from its printed literals by fa-money's parser, folded under the net
//!   investment method, its printed running balances and two-year column
//!   checked, and fa-reference's Lantern oracle run over its monetary entries.
//! - `forensics.audit`: the oracle's digit, round-amount, duplicate,
//!   relative-size and weekend procedures over a public disbursement extract.
//! - `forensics.split`: the oracle's `structuring` (sub-threshold chains between
//!   one payer and one payee) as a split-purchase test at a chosen threshold.
//! - `forensics.trace`: one deposit through a commingled account under the four
//!   registered tracing laws. LIBR, FIFO and LIFO are the oracle's; pro rata
//!   follows production's law (fa-lantern's `trace.rs`: each withdrawal split
//!   across the tainted and clean pools by fa-money's `largest_remainder`),
//!   because the oracle floors the tainted share and can differ by a cent.
//!
//! Production fa-lantern needs fgdb's storage layer and has no wasm32 build, so
//! the procedures here are the oracle's: the independent implementations the
//! production procedures are differentially tested against.

use std::collections::BTreeMap;

use fa_reference::lantern::{self, Leg, Row};
use fa_time::DateDay;

use crate::json::{Json, Out};
use crate::{R, day, units};

/// Runs `op` if it belongs to this chapter.
pub fn handle(op: &str, req: &Json, out: &mut Out) -> Option<R> {
    Some(match op {
        "forensics.blmis" => blmis(req, out),
        "forensics.audit" => audit(req, out),
        "forensics.split" => split(req, out),
        "forensics.trace" => trace(req, out),
        _ => return None,
    })
}

/// Benford second-digit proportions at 10^9 scale: a copy of
/// `fa_lantern::digits::BENFORD_SECOND_1E9`, which cannot be linked here.
const SECOND_1E9: [i128; 10] = [
    119_679_269,
    113_890_104,
    108_821_499,
    104_329_561,
    100_308_203,
    96_677_237,
    93_374_735,
    90_351_990,
    87_570_054,
    84_997_348,
];

/// Benford first-two-digit proportions (10..=99) at 10^9 scale: a copy of
/// `fa_lantern::digits::BENFORD_FIRST_TWO_1E9`.
const FIRST_TWO_1E9: [i128; 90] = [
    41_392_685, 37_788_561, 34_762_106, 32_184_683, 29_963_223, 28_028_724, 26_328_939, 24_823_584,
    23_481_096, 22_276_395, 21_189_299, 20_203_386, 19_305_155, 18_483_406, 17_728_767, 17_033_339,
    16_390_416, 15_794_267, 15_239_967, 14_723_257, 14_240_439, 13_788_284, 13_363_962, 12_964_977,
    12_589_127, 12_234_456, 11_899_223, 11_581_873, 11_281_010, 10_995_386, 10_723_865, 10_465_434,
    10_219_165, 9_984_221, 9_759_837, 9_545_318, 9_340_026, 9_143_379, 8_954_843, 8_773_925,
    8_600_172, 8_433_168, 8_272_526, 8_117_890, 7_968_930, 7_825_338, 7_686_829, 7_553_138,
    7_424_018, 7_299_237, 7_178_585, 7_061_854, 6_948_860, 6_839_425, 6_733_383, 6_630_579,
    6_530_867, 6_434_110, 6_340_178, 6_248_949, 6_160_309, 6_074_148, 5_990_364, 5_908_860,
    5_829_544, 5_752_329, 5_677_133, 5_603_878, 5_532_489, 5_462_893, 5_395_032, 5_328_834,
    5_264_240, 5_201_194, 5_139_640, 5_079_526, 5_020_801, 4_963_420, 4_907_334, 4_852_501,
    4_798_883, 4_746_435, 4_695_121, 4_644_905, 4_595_752, 4_547_628, 4_500_501, 4_454_341,
    4_409_119, 4_364_805,
];

/// Benford first-digit proportions at 10^9 scale, as `fa_lantern::digits::BENFORD_1E9`
/// (the oracle's `benford_mad_1e9` writes the same table out literally).
const FIRST_1E9: [i128; 9] = [
    301_029_996,
    176_091_259,
    124_938_737,
    96_910_013,
    79_181_246,
    66_946_790,
    57_991_947,
    51_152_522,
    45_757_490,
];

fn leg(account: &str, debit: bool, cents: i128) -> Leg {
    Leg {
        account: account.into(),
        debit,
        unit: 0,
        scale: 2,
        mantissa: cents.abs(),
    }
}

/// A two-leg row: `cents` moves from the credited account to the debited one.
fn row(index: usize, date: DateDay, debit: &str, credit: &str, cents: i128) -> Row {
    Row {
        index,
        date,
        document_date: None,
        period: "P".into(),
        period_start: None,
        period_end: DateDay(date.0 + 36_500),
        legs: vec![leg(debit, true, cents), leg(credit, false, cents)],
        preparer: "source".into(),
        approvers: Vec::new(),
        description_chars: None,
        external_ids: Vec::new(),
        recorded_after_close: false,
        reverses: None,
        replaces: None,
    }
}

fn items(out: &mut Out, key: &str, list: impl IntoIterator<Item = usize>) {
    out.arr_at(key);
    for i in list {
        out.item_n(i as i64);
    }
    out.end_arr();
}

fn counts(out: &mut Out, key: &str, list: &[u64]) {
    out.arr_at(key);
    for c in list {
        out.item_n(*c as i64);
    }
    out.end_arr();
}

// ---------------------------------------------------------------- BLMIS

/// One printed cell: `-` is no movement, `(1,234)` is negative, a trailing
/// `[n]` is a footnote marker that stays with the cell.
struct Cell {
    cents: Option<i128>,
    note: Option<String>,
}

/// Decodes a printed whole-dollar literal through fa-money's own parser.
fn cell(text: &str, reg: &fa_money::UnitRegistry) -> Result<Cell, String> {
    let t = text.trim();
    let (body, note) = match t.find('[') {
        Some(i) => (t[..i].trim(), Some(t[i..].trim().to_string())),
        None => (t, None),
    };
    if body == "-" {
        return Ok(Cell { cents: None, note });
    }
    let (neg, inner) = match body.strip_prefix('(').and_then(|b| b.strip_suffix(')')) {
        Some(b) => (true, b),
        None => (false, body),
    };
    let grouped = inner.split(',').collect::<Vec<_>>();
    let well_grouped = grouped.iter().enumerate().all(|(i, g)| {
        !g.is_empty()
            && g.chars().all(|c| c.is_ascii_digit())
            && (i == 0 && g.len() <= 3 || i > 0 && g.len() == 3)
    });
    if !well_grouped {
        return Err(format!("the printed cell `{text}` is not a whole-dollar literal"));
    }
    let text = format!("{}{} USD", if neg { "-" } else { "" }, grouped.concat());
    let amount = fa_money::Amount::parse(&text, reg).map_err(|e| format!("{text}: {e:?}"))?;
    Ok(Cell {
        cents: Some(amount.mantissa),
        note,
    })
}

/// `12/7/1992` as a civil date.
fn us_date(text: &str) -> Result<DateDay, String> {
    let parts: Vec<&str> = text.trim().split('/').collect();
    let [m, d, y] = parts.as_slice() else {
        return Err(format!("bad date `{text}`"));
    };
    let n = |s: &str| s.parse::<u32>().map_err(|_| format!("bad date `{text}`"));
    day(&format!("{:04}-{:02}-{:02}", n(y)?, n(m)?, n(d)?))
}

struct Obs {
    id: String,
    date: DateDay,
    desc: String,
    reported: Cell,
    deposit: i128,
    withdrawal: i128,
    transfer_in: i128,
    transfer_out: i128,
    printed: i128,
    two_year: Option<i128>,
}

impl Obs {
    fn credited(&self) -> i128 {
        self.deposit + self.withdrawal + self.transfer_in + self.transfer_out
    }
    fn cash(&self) -> i128 {
        self.deposit + self.withdrawal
    }
    fn is_transfer(&self) -> bool {
        self.desc.starts_with("TRANS ")
    }
    /// The statement's own amount for a transfer, the cash for anything else.
    fn reported(&self) -> i128 {
        if self.is_transfer() {
            self.reported.cents.unwrap_or(0)
        } else {
            self.cash()
        }
    }
}

fn blmis(req: &Json, out: &mut Out) -> R {
    let reg = units();
    let mut obs = Vec::new();
    for r in req.arr("rows") {
        let text = |k: &str| r.str(k).ok_or_else(|| format!("row without `{k}`"));
        let money = |k: &str| -> Result<Option<i128>, String> { Ok(cell(text(k)?, &reg)?.cents) };
        obs.push(Obs {
            id: text("id")?.to_string(),
            date: us_date(text("date")?)?,
            desc: text("desc")?.to_string(),
            reported: cell(text("reported")?, &reg)?,
            deposit: money("deposits")?.unwrap_or(0),
            withdrawal: money("withdrawals")?.unwrap_or(0),
            transfer_in: money("transfers_in")?.unwrap_or(0),
            transfer_out: money("transfers_out")?.unwrap_or(0),
            printed: money("balance")?.ok_or("a row without a printed balance")?,
            two_year: money("two_year")?,
        });
    }
    if obs.is_empty() {
        return Err("no rows".into());
    }
    let footer = req.get("footer").ok_or("no footer")?;
    let foot = |k: &str| -> Result<i128, String> {
        cell(footer.str(k).ok_or_else(|| format!("footer without `{k}`"))?, &reg)?
            .cents
            .ok_or_else(|| format!("footer `{k}` is a dash"))
    };
    let filing = day(req.str("filing").unwrap_or("2008-12-11"))?;
    let years = req.int("years").unwrap_or(2);
    let (fy, rest) = req
        .str("filing")
        .unwrap_or("2008-12-11")
        .split_once('-')
        .ok_or("bad filing date")?;
    let lookback = day(&format!("{:04}-{rest}", fy.parse::<i64>().map_err(|_| "bad filing year")? - years))?;

    // The fold, row by row, under all three readings of a transfer.
    let (mut credited, mut reported, mut cash) = (0i128, 0i128, 0i128);
    let mut equal = 0usize;
    let mut exhausted: Option<usize> = None;
    let mut lookback_rows = Vec::new();
    let mut outgoing = Vec::new();
    out.arr_at("rows");
    for (i, o) in obs.iter().enumerate() {
        let before = credited;
        credited += o.credited();
        reported += o.reported();
        cash += o.cash();
        if credited == o.printed {
            equal += 1;
        }
        if exhausted.is_none() && credited < 0 {
            exhausted = Some(i);
        }
        // Two-year column: a withdrawal inside the window is fictitious profit to
        // the extent no principal remains to cover it.
        // A transfer out of this account: the trustee's rule credits the recipient
        // with no more principal than this account still held.
        if o.is_transfer() && o.reported() < 0 {
            let recomputed = -(-o.reported()).min(before.max(0));
            outgoing.push((i, o.reported(), before, recomputed, o.transfer_out));
        }
        let mut fictitious = None;
        if o.date >= lookback && o.date < filing && o.withdrawal < 0 {
            let w = -o.withdrawal;
            let f = if before <= 0 { w } else { (w - before).max(0) };
            fictitious = Some(-f);
            lookback_rows.push((i, -f, o.two_year));
        }
        out.obj()
            .s("id", &o.id)
            .s("date", &o.date.render())
            .s("desc", &o.desc)
            .opt_s("note", o.reported.note.as_deref())
            .big("reported", o.reported.cents.unwrap_or(0))
            .big("deposit", o.deposit)
            .big("withdrawal", o.withdrawal)
            .big("transfer_in", o.transfer_in)
            .big("transfer_out", o.transfer_out)
            .big("printed", o.printed)
            .big("credited", credited)
            .big("as_reported", reported)
            .big("cash_only", cash)
            .b("equal", credited == o.printed);
        match o.two_year {
            Some(v) => out.big("two_year", v),
            None => out.null("two_year"),
        };
        match fictitious {
            Some(v) => out.big("fictitious", v),
            None => out.null("fictitious"),
        };
        out.end_obj();
    }
    out.end_arr();

    let sum = |f: &dyn Fn(&Obs) -> i128| obs.iter().map(f).sum::<i128>();
    let deposits = sum(&|o| o.deposit);
    let withdrawals = sum(&|o| o.withdrawal);
    let transfers_in = sum(&|o| o.transfer_in);
    let transfers_out = sum(&|o| o.transfer_out);
    let printed_two_year: i128 = obs.iter().filter_map(|o| o.two_year).sum();
    let computed_two_year: i128 = lookback_rows.iter().map(|r| r.1).sum();
    out.obj_at("totals")
        .big("deposits", deposits)
        .big("withdrawals", withdrawals)
        .big("transfers_in", transfers_in)
        .big("transfers_out", transfers_out)
        .big("net_investment", credited)
        .big("as_reported", reported)
        .big("cash_only", cash)
        .big("reported_transfers_in", sum(&|o| if o.is_transfer() { o.reported().max(0) } else { 0 }))
        .big("reported_transfers_out", sum(&|o| if o.is_transfer() { o.reported().min(0) } else { 0 }))
        .big("two_year_printed", printed_two_year)
        .big("two_year_computed", computed_two_year)
        .n("rows", obs.len() as i64)
        .n("deposit_rows", obs.iter().filter(|o| o.deposit != 0).count() as i64)
        .n("withdrawal_rows", obs.iter().filter(|o| o.withdrawal != 0).count() as i64)
        .n("transfer_rows", obs.iter().filter(|o| o.is_transfer()).count() as i64)
        .n("balances_equal", equal as i64)
        .end_obj();
    out.obj_at("footer")
        .big("deposits", foot("deposits")?)
        .big("withdrawals", foot("withdrawals")?)
        .big("transfers_in", foot("transfers_in")?)
        .big("transfers_out", foot("transfers_out")?)
        .big("balance", foot("printed_balance")?)
        .big("two_year", foot("two_year")?)
        .end_obj();
    match exhausted {
        Some(i) => out.n("exhausted", i as i64),
        None => out.null("exhausted"),
    };
    out.s("lookback_from", &lookback.render())
        .s("filing", &filing.render());
    out.arr_at("transfers_out");
    for (i, statement, before, recomputed, credited) in &outgoing {
        out.obj()
            .n("row", *i as i64)
            .big("statement", *statement)
            .big("principal_before", *before)
            .big("recomputed", *recomputed)
            .big("credited", *credited)
            .b("equal", recomputed == credited)
            .end_obj();
    }
    out.end_arr();
    out.arr_at("lookback");
    for (i, computed, printed) in &lookback_rows {
        out.obj().n("row", *i as i64).big("computed", *computed);
        match printed {
            Some(p) => out.big("printed", *p),
            None => out.null("printed"),
        };
        out.b("equal", Some(*computed) == *printed || (*computed == 0 && printed.is_none()))
            .end_obj();
    }
    out.end_arr();

    // The book the production replay posts: cash, principal (credit-normal) and a
    // transfer clearing account, one entry per row that moves credited principal.
    let mut rows = Vec::new();
    let mut source = Vec::new();
    for (i, o) in obs.iter().enumerate() {
        let (debit, credit, cents) = if o.deposit != 0 {
            ("cash", "principal", o.deposit)
        } else if o.withdrawal != 0 {
            ("principal", "cash", o.withdrawal)
        } else if o.transfer_in != 0 {
            ("clearing", "principal", o.transfer_in)
        } else if o.transfer_out != 0 {
            ("principal", "clearing", o.transfer_out)
        } else {
            continue;
        };
        // A STOP PAYMENT prints a positive withdrawal: cash comes back.
        let (debit, credit) = if o.withdrawal > 0 { (credit, debit) } else { (debit, credit) };
        rows.push(row(rows.len(), o.date, debit, credit, cents));
        source.push(i);
    }
    let src = |ix: Vec<usize>| ix.into_iter().map(|e| source[e]).collect::<Vec<_>>();
    out.obj_at("lantern").n("entries", rows.len() as i64);
    items(out, "round_amounts", src(lantern::round_amounts(&rows, 3).into_iter().map(|(i, _)| i).collect()));
    items(out, "weekend", src(lantern::weekend(&rows)));
    items(out, "same_same_same", src(lantern::same_same_same(&rows).into_iter().flatten().collect()));
    items(
        out,
        "same_same_different",
        src(lantern::same_same_different(&rows, 30).into_iter().flat_map(|(a, b)| [a, b]).collect()),
    );
    let rsf = lantern::relative_size_factor_by_account(&rows, 3, 50_000);
    out.arr_at("relative_size_factor");
    for (account, _, bps) in &rsf {
        out.obj().s("account", account).big("rsf_bps", *bps).end_obj();
    }
    out.end_arr();
    let first = lantern::first_digit_counts_for(&rows, 0, true);
    counts(out, "first_digit", &first);
    out.big("mad_1e9", lantern::benford_mad_1e9(&first))
        .n("population", first.iter().sum::<u64>() as i64)
        .end_obj();
    Ok(())
}

// ---------------------------------------------------------------- disbursements

/// A public disbursement extract as two-leg analysis rows: a payment debits its
/// payee (`p<n>`) and credits one offset account; a negative record reverses
/// the sides. No cash account, accrual or approval is inferred.
fn disbursements(req: &Json) -> Result<(Vec<Row>, Vec<i128>), String> {
    let mut rows = Vec::new();
    let mut cents = Vec::new();
    for (i, r) in req.arr("rows").iter().enumerate() {
        let Json::Arr(f) = r else {
            return Err(format!("row {i} is not an array"));
        };
        let date = day(f.get(1).and_then(Json::as_str).ok_or("row without a date")?)?;
        let m = f.get(2).and_then(Json::as_i128).ok_or("row without cents")?;
        let payee = f.get(3).and_then(Json::as_i128).ok_or("row without a payee")?;
        if m == 0 {
            return Err(format!("row {i} moves nothing"));
        }
        let p = format!("p{payee}");
        rows.push(if m > 0 {
            row(i, date, &p, "offset", m)
        } else {
            row(i, date, "offset", &p, m)
        });
        cents.push(m);
    }
    if rows.is_empty() {
        return Err("no rows".into());
    }
    Ok((rows, cents))
}

fn digits(out: &mut Out, key: &str, observed: &[u64], expected: &[i128]) {
    out.obj_at(key);
    counts(out, "counts", observed);
    out.arr_at("expected_1e9");
    for e in expected {
        out.item_big(*e);
    }
    out.end_arr();
    out.n("population", observed.iter().sum::<u64>() as i64)
        .big("mad_1e9", lantern::naive_mad_table_1e9(observed, expected))
        .big("chi_square_1e6", lantern::naive_chi_square_table_1e6(observed, expected))
        .end_obj();
}

fn audit(req: &Json, out: &mut Out) -> R {
    let (rows, _) = disbursements(req)?;
    let window = req.int("window").unwrap_or(30) as i32;
    out.n("records", rows.len() as i64);
    let first = lantern::first_digit_counts_for(&rows, 0, true);
    digits(out, "first_digit", &first, &FIRST_1E9);
    out.big("first_digit_mad_literal_1e9", lantern::benford_mad_1e9(&first));
    digits(out, "second_digit", &lantern::second_digit_counts_for(&rows, Some(0), true), &SECOND_1E9);
    digits(out, "first_two", &lantern::first_two_digits_counts_for(&rows, Some(0), true), &FIRST_TWO_1E9);
    items(out, "round_thousands", lantern::round_amounts(&rows, 3).into_iter().map(|(i, _)| i));
    items(out, "round_hundreds", lantern::round_amounts(&rows, 2).into_iter().map(|(i, _)| i));
    items(out, "weekend", lantern::weekend(&rows));
    out.arr_at("same_same_same");
    for group in lantern::same_same_same(&rows) {
        out.arr();
        for i in group {
            out.item_n(i as i64);
        }
        out.end_arr();
    }
    out.end_arr();
    out.arr_at("same_same_different");
    for (a, b) in lantern::same_same_different(&rows, window) {
        out.arr().item_n(a as i64).item_n(b as i64).end_arr();
    }
    out.end_arr();
    // Relative size factor per payee: the largest payment over the next largest.
    let mut sizes: BTreeMap<&str, Vec<i128>> = BTreeMap::new();
    for r in &rows {
        sizes.entry(r.legs[0].account.as_str()).or_default().push(r.legs[0].mantissa);
    }
    out.arr_at("relative_size_factor");
    for (account, _, bps) in lantern::relative_size_factor_by_account(&rows, 3, 50_000) {
        let mut v = sizes.get(account.as_str()).cloned().unwrap_or_default();
        v.sort_unstable_by(|a, b| b.cmp(a));
        out.obj()
            .s("account", &account)
            .big("rsf_bps", bps)
            .big("largest", v.first().copied().unwrap_or(0))
            .big("second", v.get(1).copied().unwrap_or(0))
            .n("payments", v.len() as i64)
            .end_obj();
    }
    out.end_arr();
    Ok(())
}

fn split(req: &Json, out: &mut Out) -> R {
    let (rows, cents) = disbursements(req)?;
    let threshold = req.i128("threshold").ok_or("split without threshold")?;
    let floor = req.i128("floor").ok_or("split without floor")?;
    let window = req.int("window").unwrap_or(7) as i32;
    let min_count = req.int("min_count").unwrap_or(2).max(2) as usize;
    if floor <= 0 || floor >= threshold {
        return Err("the floor must be positive and below the threshold".into());
    }
    let groups = lantern::structuring(&rows, threshold, floor, window, min_count);
    out.arr_at("groups");
    for (from, to, ix) in groups {
        let total: i128 = ix.iter().map(|&i| cents[i].abs()).sum();
        out.obj().s("from", &from).s("to", &to).big("total", total);
        items(out, "rows", ix);
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

/// The pro-rata law as production runs it (fa-lantern `trace.rs`, `Law::ProRata`):
/// money held before the deposit is clean, an inflow adds only what it lifts the
/// balance above zero to the clean pool, and each withdrawal draws from the
/// tainted and clean pools in proportion, split to the cent by fa-money's
/// `largest_remainder` (Hamilton's method, ties to the tainted pool).
/// `moves` are `(date, same-day rank, row, signed cents)` in statement order.
fn pro_rata(moves: &[(i32, u8, usize, i128)], at: usize) -> Result<(i128, Vec<usize>), String> {
    let opening: i128 = moves[..at].iter().map(|m| m.3).sum();
    let deposit = moves[at].3;
    let mut balance = opening + deposit;
    let mut tainted = deposit.min(balance.max(0));
    let mut clean = opening.max(0);
    let mut carriers = Vec::new();
    for m in &moves[at + 1..] {
        if m.3 > 0 {
            let before = balance.max(0);
            balance += m.3;
            clean += balance.max(0) - before;
            continue;
        }
        balance += m.3;
        let drawn = (-m.3).min((tainted + clean).max(0));
        if drawn == 0 {
            continue;
        }
        let shares = fa_money::largest_remainder(
            fa_money::Amount::new(fa_money::UnitId(0), drawn),
            &[tainted.unsigned_abs(), clean.unsigned_abs()],
        )
        .map_err(|e| format!("pro-rata split: {e}"))?;
        let (t, c) = (shares[0].mantissa, shares[1].mantissa);
        if t > 0 {
            carriers.push(m.2);
        }
        tainted -= t;
        clean -= c;
    }
    Ok((tainted, carriers))
}

/// The trace figure: `moves[{date, m}]` (signed cents on the traced account),
/// `source` (a deposit's index), `claim` and `order`.
fn trace(req: &Json, out: &mut Out) -> R {
    use lantern::{IntradayOrder, TraceLaw};
    let claim = day(req.str("claim").ok_or("trace without claim day")?)?;
    let order = match req.str("order").unwrap_or("statement") {
        "withdrawals_first" => IntradayOrder::WithdrawalsFirst,
        "deposits_first" => IntradayOrder::DepositsFirst,
        _ => IntradayOrder::StatementOrdinal,
    };
    let mut rows = Vec::new();
    for (i, m) in req.arr("moves").iter().enumerate() {
        let amount = m.i128("m").ok_or("move without mantissa")?;
        if amount == 0 {
            return Err("a move of zero moves nothing".into());
        }
        let date = day(m.str("date").ok_or("move without date")?)?;
        let (debit, credit) = if amount > 0 { ("1010", "9000") } else { ("9000", "1010") };
        rows.push(row(i, date, debit, credit, amount));
    }
    let source = req.int("source").ok_or("trace without source")? as usize;
    let src = rows.get(source).ok_or("source out of range")?;
    if src.legs[0].account != "1010" || src.date > claim {
        return Err("the source must be a deposit on or before the claim day".into());
    }
    // The statement as the oracle orders it: date, same-day rank, then row.
    let mut moves: Vec<(i32, u8, usize, i128)> = rows
        .iter()
        .filter(|r| r.date <= claim)
        .map(|r| {
            let net = if r.legs[0].account == "1010" { r.legs[0].mantissa } else { -r.legs[0].mantissa };
            let rank = match order {
                IntradayOrder::StatementOrdinal => 0,
                IntradayOrder::WithdrawalsFirst => u8::from(net > 0),
                IntradayOrder::DepositsFirst => u8::from(net < 0),
            };
            (r.date.0, rank, r.index, net)
        })
        .collect();
    moves.sort_unstable();
    let at = moves.iter().position(|m| m.2 == source).ok_or("the source row moves the account")?;
    out.arr_at("laws");
    for (name, law) in [("LIBR", TraceLaw::Libr), ("FIFO", TraceLaw::Fifo), ("LIFO", TraceLaw::Lifo)] {
        let (traced, carriers) = lantern::trace_with_order(&rows, "1010", source, claim, law, order);
        out.obj().s("law", name).s("engine", "oracle").big("traced", traced);
        items(out, "carriers", carriers);
        out.end_obj();
    }
    let (traced, carriers) = pro_rata(&moves, at)?;
    let (floored, _) = lantern::trace_with_order(&rows, "1010", source, claim, TraceLaw::ProRata, order);
    out.obj()
        .s("law", "ProRata")
        .s("engine", "fa-money")
        .big("traced", traced)
        .big("oracle", floored);
    items(out, "carriers", carriers);
    out.end_obj();
    out.end_arr();
    out.arr_at("balance");
    let mut running = 0i128;
    let mut ordered: Vec<&Row> = rows.iter().collect();
    ordered.sort_by_key(|r| (r.date.0, r.index));
    for r in ordered {
        running += if r.legs[0].account == "1010" { r.legs[0].mantissa } else { -r.legs[0].mantissa };
        out.obj()
            .n("index", r.index as i64)
            .s("date", &r.date.render())
            .big("balance", running)
            .end_obj();
    }
    out.end_arr();
    Ok(())
}
