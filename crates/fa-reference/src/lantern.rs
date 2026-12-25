//! Naive Lantern procedures (plan §11; bead fa-nlu): the literal definitions
//! fa-lantern's folds must agree with, over a flat row model the
//! differential test builds from the same intents it posts to the kernel.
//! Deliberately simple, single pass where possible, own arithmetic.

use std::collections::{BTreeMap, BTreeSet};

use fa_time::{DateDay, Weekday};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leg {
    pub account: String,
    pub debit: bool,
    pub unit: u32,
    /// Decimal places of the unit.
    pub scale: u32,
    pub mantissa: i128,
}

/// One posting entry as the naive procedures see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub index: usize,
    pub date: DateDay,
    pub document_date: Option<DateDay>,
    pub period: String,
    /// Optional inclusive start of the entry's resolved period (used when an
    /// entry names a special/adjustment period discriminator).
    pub period_start: Option<DateDay>,
    /// The period's exclusive end (fa-time `PeriodDef::end`); its last day
    /// is one before.
    pub period_end: DateDay,
    pub legs: Vec<Leg>,
    pub preparer: String,
    pub approvers: Vec<String>,
    /// `None` when the description is unreadable.
    pub description_chars: Option<usize>,
    pub external_ids: Vec<(String, String)>,
    /// Whether the entry was recorded after its period's first close-side
    /// transition.
    pub recorded_after_close: bool,
    /// Target row index when this row is a `Reversal` (`SupersessionKind::Reverses`).
    pub reverses: Option<usize>,
    /// Target row index when this row is a `Replacement` (`SupersessionKind::Replaces`).
    pub replaces: Option<usize>,
}

fn live_rows_through(rows: &[Row], through: Option<DateDay>) -> Vec<&Row> {
    let window: Vec<&Row> = rows
        .iter()
        .filter(|r| through.is_none_or(|d| r.date <= d))
        .collect();
    fn unreversed(idx: usize, window: &[&Row]) -> bool {
        match window.iter().find(|r| r.reverses == Some(idx)) {
            None => true,
            Some(rev) => !unreversed(rev.index, window),
        }
    }
    window
        .iter()
        .copied()
        .filter(|r| {
            r.reverses.is_none()
                && unreversed(r.index, &window)
                && !window.iter().any(|other| {
                    other.replaces == Some(r.index) && unreversed(other.index, &window)
                })
        })
        .collect()
}

fn live_rows(rows: &[Row]) -> Vec<&Row> {
    live_rows_through(rows, None)
}

fn linked_supersession(rows: &[Row], a: usize, b: usize) -> bool {
    fn reaches(rows: &[Row], cur: usize, goal: usize) -> bool {
        if cur == goal {
            return true;
        }
        let Some(r) = rows.iter().find(|r| r.index == cur) else {
            return false;
        };
        r.reverses.is_some_and(|t| reaches(rows, t, goal))
            || r.replaces.is_some_and(|t| reaches(rows, t, goal))
    }
    reaches(rows, a, b) || reaches(rows, b, a)
}

/// `(row index, round legs)` for rows with at least one round leg.
pub fn round_amounts(rows: &[Row], round_power: u32) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for r in live_rows(rows) {
        let mut round = 0;
        for l in &r.legs {
            let Some(base) = l
                .scale
                .checked_add(round_power)
                .and_then(|exp| 10i128.checked_pow(exp))
            else {
                continue;
            };
            if l.mantissa != 0 && l.mantissa % base == 0 {
                round += 1;
            }
        }
        if round > 0 {
            out.push((r.index, round));
        }
    }
    out
}

pub fn period_end_timing(rows: &[Row], window: i32) -> Vec<usize> {
    live_rows(rows)
        .into_iter()
        .filter(|r| {
            let d = i64::from(r.period_end.0) - 1 - i64::from(r.date.0);
            d >= 0 && d < i64::from(window)
        })
        .map(|r| r.index)
        .collect()
}

pub fn post_closing(rows: &[Row]) -> Vec<usize> {
    live_rows(rows)
        .into_iter()
        .filter(|r| r.recorded_after_close)
        .map(|r| r.index)
        .collect()
}

pub fn weekend(rows: &[Row]) -> Vec<usize> {
    live_rows(rows)
        .into_iter()
        .filter(|r| {
            matches!(
                r.document_date.unwrap_or(r.date).weekday(),
                Weekday::Saturday | Weekday::Sunday
            )
        })
        .map(|r| r.index)
        .collect()
}

pub fn self_approved(rows: &[Row]) -> Vec<usize> {
    live_rows(rows)
        .into_iter()
        .filter(|r| r.approvers.contains(&r.preparer))
        .map(|r| r.index)
        .collect()
}

pub fn thin_descriptions(rows: &[Row], min_chars: usize) -> Vec<usize> {
    live_rows(rows)
        .into_iter()
        .filter(|r| r.description_chars.is_some_and(|c| c < min_chars))
        .map(|r| r.index)
        .collect()
}

/// A row's leg multiset: `(account, debit, unit, mantissa)` sorted.
type LegKey = Vec<(String, bool, u32, i128)>;

fn leg_key(r: &Row) -> LegKey {
    let mut s: LegKey = r
        .legs
        .iter()
        .map(|l| (l.account.clone(), l.debit, l.unit, l.mantissa))
        .collect();
    s.sort();
    s
}

/// Groups (ascending row indexes) of two or more live rows with the same legs
/// and date, excluding supersession pairs. Found by brute-force pairwise
/// equivalence over live rows (no hash/tree grouping map).
pub fn same_same_same(rows: &[Row]) -> Vec<Vec<usize>> {
    let live = live_rows(rows);
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    for (pos, a) in live.iter().enumerate() {
        if visited.contains(&a.index) {
            continue;
        }
        let key_a = leg_key(a);
        let mut group = vec![a.index];
        visited.insert(a.index);
        for b in &live[pos + 1..] {
            if b.date == a.date
                && leg_key(b) == key_a
                && group
                    .iter()
                    .all(|&other| !linked_supersession(rows, other, b.index))
            {
                visited.insert(b.index);
                group.push(b.index);
            }
        }
        if group.len() >= 2 {
            group.sort_unstable();
            out.push(group);
        }
    }
    out.sort();
    out
}

/// Pairs `(i, j)` with `i < j`: for each live row `a`, the live rows with the
/// same legs on later dates (excluding supersession pairs) are found by brute
/// force; the earliest such date, if it is at most `window` days after `a`'s,
/// contributes its lowest-index row `b` (the first recorded) as `a`'s pair.
pub fn same_same_different(rows: &[Row], window: i32) -> Vec<(usize, usize)> {
    let live = live_rows(rows);
    let mut out = Vec::new();
    for a in &live {
        let later: Vec<&Row> = live
            .iter()
            .copied()
            .filter(|b| {
                leg_key(b) == leg_key(a)
                    && b.date.0 > a.date.0
                    && !linked_supersession(rows, a.index, b.index)
            })
            .collect();
        let Some(next_day) = later.iter().map(|b| b.date.0).min() else {
            continue;
        };
        if i64::from(next_day) - i64::from(a.date.0) > i64::from(window) {
            continue;
        }
        let b = later
            .iter()
            .filter(|b| b.date.0 == next_day)
            .map(|b| b.index)
            .min()
            .expect("a row on the earliest later date");
        out.push((a.index.min(b), a.index.max(b)));
    }
    out.sort_unstable();
    out
}

/// `(system, missing numbers)` per gap, in `(system, prefix, number)` order,
/// computed by brute-force successor lookup over the flat list of parsed
/// `(system, prefix, number)` triples.
pub fn sequence_gaps(rows: &[Row]) -> Vec<(String, u64)> {
    let mut parsed: Vec<(String, String, u64)> = Vec::new();
    for r in live_rows(rows) {
        for (system, id) in &r.external_ids {
            let Some(non_digit_end) = id
                .char_indices()
                .rev()
                .find(|(_, c)| !c.is_ascii_digit())
                .map(|(idx, c)| idx + c.len_utf8())
                .or(Some(0))
            else {
                continue;
            };
            let digits = &id[non_digit_end..];
            if digits.is_empty() || digits.len() > 18 {
                continue;
            }
            let prefix = id[..non_digit_end].to_string();
            let num: u64 = digits.parse().expect("digits");
            parsed.push((system.clone(), prefix, num));
        }
    }
    let keys: BTreeSet<(String, String)> = parsed
        .iter()
        .map(|(s, p, _)| (s.clone(), p.clone()))
        .collect();
    let mut out = Vec::new();
    for (system, prefix) in keys {
        let nums: BTreeSet<u64> = parsed
            .iter()
            .filter(|(s, p, _)| s == &system && p == &prefix)
            .map(|(_, _, n)| *n)
            .collect();
        for &n in &nums {
            if let Some(&next) = nums.range((n + 1)..).next()
                && next > n + 1
            {
                out.push((system.clone(), next - n - 1));
            }
        }
    }
    out
}

pub fn cutoff(rows: &[Row], period_of: &dyn Fn(DateDay) -> String) -> Vec<usize> {
    live_rows(rows)
        .into_iter()
        .filter(|r| {
            r.document_date.is_some_and(|d| {
                let in_own_period = r
                    .period_start
                    .is_some_and(|start| d >= start && d < r.period_end);
                !in_own_period && period_of(d) != r.period
            })
        })
        .map(|r| r.index)
        .collect()
}

/// First-digit counts of live leg magnitudes on `debit` side in `unit` of at
/// least one whole unit.
pub fn first_digit_counts_for(rows: &[Row], unit: u32, debit: bool) -> [u64; 9] {
    let mut counts = [0u64; 9];
    for r in live_rows(rows) {
        for l in &r.legs {
            if l.debit != debit || l.unit != unit {
                continue;
            }
            let Some(min) = 10u128.checked_pow(l.scale) else {
                continue;
            };
            let mut m = l.mantissa.unsigned_abs();
            if m < min {
                continue;
            }
            while m >= 10 {
                m /= 10;
            }
            counts[(m - 1) as usize] += 1;
        }
    }
    counts
}

/// First-digit counts of debit-side leg magnitudes in the primary unit of at
/// least one whole unit.
pub fn first_digit_counts(rows: &[Row]) -> [u64; 9] {
    let unit = rows
        .iter()
        .flat_map(|r| r.legs.iter())
        .map(|l| l.unit)
        .next()
        .unwrap_or(0);
    first_digit_counts_for(rows, unit, true)
}

/// Nigrini's MAD at nine decimal places, with the expected proportions
/// written out literally.
pub fn benford_mad_1e9(counts: &[u64; 9]) -> i128 {
    const EXPECTED: [i128; 9] = [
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
    let n: i128 = counts.iter().map(|c| i128::from(*c)).sum();
    if n == 0 {
        return 0;
    }
    let mut total = 0i128;
    for d in 0..9 {
        let observed = i128::from(counts[d]) * 1_000_000_000;
        let expected = n * EXPECTED[d];
        total += (observed - expected).abs();
    }
    total / (9 * n)
}

/// A two-leg row as `(credit account, debit account, unit, magnitude)`: the
/// naive flow of value from the credited account to the debited one.
fn transfer(r: &Row) -> Option<(&str, &str, u32, i128)> {
    match r.legs.as_slice() {
        [a, b]
            if a.debit
                && !b.debit
                && a.unit == b.unit
                && a.mantissa.unsigned_abs() == b.mantissa.unsigned_abs() =>
        {
            Some((&b.account, &a.account, a.unit, a.mantissa.checked_abs()?))
        }
        [a, b]
            if !a.debit
                && b.debit
                && a.unit == b.unit
                && a.mantissa.unsigned_abs() == b.mantissa.unsigned_abs() =>
        {
            Some((&a.account, &b.account, a.unit, b.mantissa.checked_abs()?))
        }
        _ => None,
    }
}

/// One-to-one chronological pairs `(i, j)` of live two-leg rows where value
/// leaves asset `A` for asset `B` in row `i` and the same magnitude returns
/// from `B` to `A` in the earliest unmatched row `j`, 0..=window days later
/// (`i` before `j` when the dates tie).
pub fn round_trips(
    rows: &[Row],
    window: i32,
    is_asset: &dyn Fn(&str) -> bool,
) -> Vec<(usize, usize)> {
    let mut ordered = live_rows(rows);
    ordered.sort_by_key(|r| (r.date.0, r.index));
    let mut matched: BTreeSet<usize> = BTreeSet::new();
    let mut out = Vec::new();
    for (pos, a) in ordered.iter().enumerate() {
        if matched.contains(&a.index) {
            continue;
        }
        let Some((from_a, to_a, unit_a, m_a)) = transfer(a) else {
            continue;
        };
        if from_a == to_a || m_a == 0 || !is_asset(from_a) || !is_asset(to_a) {
            continue;
        }
        for b in &ordered[pos + 1..] {
            if matched.contains(&b.index) || a.index == b.index {
                continue;
            }
            let Some((from_b, to_b, unit_b, m_b)) = transfer(b) else {
                continue;
            };
            let gap = i64::from(b.date.0) - i64::from(a.date.0);
            if from_a == to_b
                && to_a == from_b
                && unit_a == unit_b
                && m_a == m_b
                && (0..=i64::from(window)).contains(&gap)
            {
                matched.insert(a.index);
                matched.insert(b.index);
                out.push((a.index, b.index));
                break;
            }
        }
    }
    out.sort_unstable();
    out
}

/// `(from account, to account, row indexes)` of every maximal date-window run
/// of live two-leg transfers between one pair of accounts in `unit_filter`
/// (or any unit when `None`) whose magnitudes lie in `floor..threshold`, with
/// consecutive dates at most `window` days apart, at least `min_count` long
/// and summing to at least `threshold`.
pub fn structuring_for_unit(
    rows: &[Row],
    unit_filter: Option<u32>,
    threshold: i128,
    floor: i128,
    window: i32,
    min_count: usize,
) -> Vec<(String, String, Vec<usize>)> {
    let candidates: Vec<(String, String, u32, i32, usize, i128)> = live_rows(rows)
        .into_iter()
        .filter_map(|r| {
            let (from, to, unit, m) = transfer(r)?;
            if from == to || unit_filter.is_some_and(|u| u != unit) || m < floor || m >= threshold {
                return None;
            }
            Some((from.to_string(), to.to_string(), unit, r.date.0, r.index, m))
        })
        .collect();
    let triples: BTreeSet<(String, String, u32)> = candidates
        .iter()
        .map(|(f, t, u, _, _, _)| (f.clone(), t.clone(), *u))
        .collect();
    let mut out = Vec::new();
    for (from, to, unit) in triples {
        let mut seq: Vec<(i32, usize, i128)> = candidates
            .iter()
            .filter(|(f, t, u, _, _, _)| f == &from && t == &to && *u == unit)
            .map(|(_, _, _, d, idx, m)| (*d, *idx, *m))
            .collect();
        seq.sort_unstable();
        // Partition `seq` into maximal contiguous slices where adjacent dates
        // are within `window` days.
        let mut start = 0usize;
        while start < seq.len() {
            let mut end = start + 1;
            while end < seq.len()
                && i64::from(seq[end].0) - i64::from(seq[end - 1].0) <= i64::from(window)
            {
                end += 1;
            }
            let slice = &seq[start..end];
            let sum: i128 = slice.iter().map(|x| x.2).sum();
            if slice.len() >= min_count && sum >= threshold {
                let mut idx: Vec<usize> = slice.iter().map(|x| x.1).collect();
                idx.sort_unstable();
                idx.dedup();
                out.push((from.clone(), to.clone(), idx));
            }
            start = end;
        }
    }
    out.sort();
    out
}

/// Structuring across all units (or the single unit of a single-currency book).
pub fn structuring(
    rows: &[Row],
    threshold: i128,
    floor: i128,
    window: i32,
    min_count: usize,
) -> Vec<(String, String, Vec<usize>)> {
    structuring_for_unit(rows, None, threshold, floor, window, min_count)
}

/// A naive tracing law over a debit-normal account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceLaw {
    Libr,
    Fifo,
    Lifo,
    ProRata,
}

/// Same-day ordering mode for naive tracing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntradayOrder {
    StatementOrdinal,
    WithdrawalsFirst,
    DepositsFirst,
}

/// Naive tracing with explicit same-day ordering.
///
/// Uses independent definitions per law:
/// - `LIBR`: direct minimum over all post-deposit balance prefix sums
///   `min_{k >= at} max(0, balance_k)` clamped by initial traceable deposit.
/// - `FIFO`: cumulative held-inflow interval `[clean_before, clean_before + traceable)`
///   compared against cumulative post-deposit withdrawals drawn from held money.
/// - `LIFO`: stack of held inflows `(is_source, remaining)`.
/// - `ProRata`: exact proportional reduction under Hamilton largest-remainder
///   at each withdrawal.
pub fn trace_with_order(
    rows: &[Row],
    account: &str,
    source: usize,
    claim: DateDay,
    law: TraceLaw,
    order: IntradayOrder,
) -> (i128, Vec<usize>) {
    let mut moves: Vec<(i32, u8, usize, i128)> = Vec::new();
    for r in live_rows_through(rows, Some(claim)) {
        let net: i128 = r
            .legs
            .iter()
            .filter(|l| l.account == account)
            .map(|l| {
                if l.debit {
                    l.mantissa.abs()
                } else {
                    -l.mantissa.abs()
                }
            })
            .sum();
        if net != 0 {
            let rank = match order {
                IntradayOrder::StatementOrdinal => 0,
                IntradayOrder::WithdrawalsFirst => u8::from(net > 0),
                IntradayOrder::DepositsFirst => u8::from(net < 0),
            };
            moves.push((r.date.0, rank, r.index, net));
        }
    }
    moves.sort_unstable();
    let at = moves
        .iter()
        .position(|m| m.2 == source)
        .expect("the source row moves the account");
    let opening: i128 = moves[..at].iter().map(|m| m.3).sum();
    let deposit = moves[at].3;
    let initial_overdraft = (-opening).max(0);
    let traceable = (deposit - initial_overdraft).max(0);
    let initial_clean = opening.max(0);

    match law {
        TraceLaw::Libr => {
            // Direct prefix-sum evaluation: after each movement k > at, compute
            // the exact balance prefix sum from `moves[..=k]`.
            let mut running = opening + deposit;
            let mut min_bal = running;
            let mut min_row = None;
            let mut cap = traceable.min(running.max(0));
            for m in &moves[at + 1..] {
                running += m.3;
                if m.3 < 0 {
                    if running < min_bal {
                        min_bal = running;
                        min_row = Some(m.2);
                    }
                    cap = cap.min(running.max(0));
                }
            }
            let carriers = min_row.into_iter().collect();
            (cap, carriers)
        }
        TraceLaw::Fifo => {
            // Clayton's rule via cumulative held-inflow intervals:
            // Initial held money occupies `[0, initial_clean)` (clean) and
            // `[initial_clean, initial_clean + traceable)` (tainted).
            let taint_lo = initial_clean;
            let taint_hi = initial_clean + traceable;
            let mut total_inflows_held = taint_hi;
            let mut total_drawn_from_held = 0i128;
            let mut overdraft = (initial_overdraft - deposit).max(0);
            let mut carriers = Vec::new();
            for m in &moves[at + 1..] {
                if m.3 > 0 {
                    let held = (m.3 - overdraft).max(0);
                    overdraft = (overdraft - m.3).max(0);
                    total_inflows_held += held;
                } else {
                    let w = -m.3;
                    let available = (total_inflows_held - total_drawn_from_held).max(0);
                    let drawn = w.min(available);
                    overdraft += w - drawn;
                    let prev_drawn = total_drawn_from_held;
                    let next_drawn = prev_drawn + drawn;
                    total_drawn_from_held = next_drawn;
                    // Overlap between `[prev_drawn, next_drawn)` and `[taint_lo, taint_hi)`.
                    let overlap = next_drawn.min(taint_hi) - prev_drawn.max(taint_lo);
                    if overlap > 0 {
                        carriers.push(m.2);
                    }
                }
            }
            let consumed_taint =
                (total_drawn_from_held.min(taint_hi) - total_drawn_from_held.min(taint_lo)).max(0);
            let remaining_taint = (traceable - consumed_taint).max(0);
            carriers.sort_unstable();
            carriers.dedup();
            (remaining_taint, carriers)
        }
        TraceLaw::Lifo => {
            let mut overdraft = (initial_overdraft - deposit).max(0);
            let mut stack: Vec<(bool, i128)> = Vec::new();
            if initial_clean > 0 {
                stack.push((false, initial_clean));
            }
            if traceable > 0 {
                stack.push((true, traceable));
            }
            let mut carriers = Vec::new();
            for m in &moves[at + 1..] {
                if m.3 > 0 {
                    let held = (m.3 - overdraft).max(0);
                    overdraft = (overdraft - m.3).max(0);
                    if held > 0 {
                        stack.push((false, held));
                    }
                } else {
                    let mut rem = -m.3;
                    while rem > 0 && !stack.is_empty() {
                        let last = stack.last_mut().expect("non-empty");
                        let take = rem.min(last.1);
                        if last.0 && take > 0 {
                            carriers.push(m.2);
                        }
                        last.1 -= take;
                        rem -= take;
                        if last.1 == 0 {
                            stack.pop();
                        }
                    }
                    overdraft += rem;
                }
            }
            let traced = stack.into_iter().filter(|(t, _)| *t).map(|(_, a)| a).sum();
            carriers.sort_unstable();
            carriers.dedup();
            (traced, carriers)
        }
        TraceLaw::ProRata => {
            let mut overdraft = (initial_overdraft - deposit).max(0);
            let mut tainted = traceable;
            let mut clean = initial_clean;
            let mut carriers = Vec::new();
            for m in &moves[at + 1..] {
                if m.3 > 0 {
                    let held = (m.3 - overdraft).max(0);
                    overdraft = (overdraft - m.3).max(0);
                    clean += held;
                } else {
                    let w = -m.3;
                    let pool = tainted + clean;
                    let drawn = w.min(pool.max(0));
                    overdraft += w - drawn;
                    if drawn == 0 {
                        continue;
                    }
                    let shares = crate::reports::largest_remainder(
                        drawn,
                        &[tainted.unsigned_abs(), clean.unsigned_abs()],
                    )
                    .expect("non-empty positive pool");
                    let t_out = shares[0];
                    let c_out = shares[1];
                    if t_out > 0 {
                        carriers.push(m.2);
                    }
                    tainted -= t_out;
                    clean -= c_out;
                }
            }
            carriers.sort_unstable();
            carriers.dedup();
            (tainted, carriers)
        }
    }
}

/// Naive tracing under `StatementOrdinal` (recorded order).
pub fn trace(
    rows: &[Row],
    account: &str,
    source: usize,
    claim: DateDay,
    law: TraceLaw,
) -> (i128, Vec<usize>) {
    trace_with_order(
        rows,
        account,
        source,
        claim,
        law,
        IntradayOrder::StatementOrdinal,
    )
}

fn gcd_i128(mut a: i128, mut b: i128) -> i128 {
    a = a.abs();
    b = b.abs();
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.max(1)
}

fn rat_add(a: (i128, i128), b: (i128, i128)) -> (i128, i128) {
    if a.0 == 0 {
        return b;
    }
    if b.0 == 0 {
        return a;
    }
    let g = gcd_i128(a.1, b.1);
    let den = (a.1 / g) * b.1;
    let num = a.0 * (b.1 / g) + b.0 * (a.1 / g);
    if num == 0 {
        return (0, 1);
    }
    let g2 = gcd_i128(num, den);
    (num / g2, den / g2)
}

fn rat_mul(a: (i128, i128), b: (i128, i128)) -> (i128, i128) {
    if a.0 == 0 || b.0 == 0 {
        return (0, 1);
    }
    let g1 = gcd_i128(a.0, b.1);
    let g2 = gcd_i128(b.0, a.1);
    let num = (a.0 / g1) * (b.0 / g2);
    let den = (a.1 / g2) * (b.1 / g1);
    let g3 = gcd_i128(num, den);
    (num / g3, den / g3)
}

/// Independent multi-hop network LIBR oracle via layered `s-t` cut enumeration
/// over the time-expanded asset-account graph (`max_flow == min_cut`).
///
/// Requires `assets.len() <= 10` so that the exact subset cut enumeration
/// across `2^|assets|` account subsets per time step runs in bounded time.
pub fn network_libr_min_cut(
    rows: &[Row],
    assets: &[&str],
    source_account: &str,
    source: usize,
    claim: DateDay,
) -> i128 {
    assert!(
        assets.len() <= 10,
        "network_libr_min_cut subset oracle expects at most 10 asset accounts"
    );
    let asset_idx = |name: &str| -> Option<usize> { assets.iter().position(|a| *a == name) };
    let src_acct = asset_idx(source_account).expect("source_account must be in assets");

    let mut moves: Vec<(i32, usize, String, String, i128)> = Vec::new();
    for r in live_rows_through(rows, Some(claim)) {
        if let Some((from, to, _unit, m)) = transfer(r)
            && from != to
            && m > 0
        {
            moves.push((r.date.0, r.index, from.to_string(), to.to_string(), m));
        }
    }
    moves.sort_by_key(|m| (m.0, m.1));
    let at = moves
        .iter()
        .position(|m| m.1 == source && m.3 == source_account)
        .expect("source row deposits into source_account");

    let k = assets.len();
    let mut bal = vec![0i128; k];
    for m in &moves[..at] {
        if let Some(fi) = asset_idx(&m.2) {
            bal[fi] -= m.4;
        }
        if let Some(ti) = asset_idx(&m.3) {
            bal[ti] += m.4;
        }
    }
    let deposit = moves[at].4;
    let init_od = (-bal[src_acct]).max(0);
    let traceable = (deposit - init_od).max(0);
    bal[src_acct] += deposit;
    if traceable == 0 {
        return 0;
    }

    let n_subsets = 1usize << k;
    let mut dp = vec![i128::MAX / 4; n_subsets];
    for (mask, slot) in dp.iter_mut().enumerate() {
        // If `src_acct` is not in the S-side mask at step 0, the source edge is cut.
        *slot = if (mask & (1 << src_acct)) == 0 {
            traceable
        } else {
            0
        };
    }

    for m in &moves[at + 1..] {
        let from_i = asset_idx(&m.2);
        let to_i = asset_idx(&m.3);
        let amount = m.4;
        let drawn = from_i.map_or(0, |fi| amount.min(bal[fi].max(0)));
        let surv = to_i.map_or(0, |ti| {
            let od = (-bal[ti]).max(0);
            (amount - od).max(0)
        });
        let xfer_cap = if from_i.is_some() && to_i.is_some() {
            drawn.min(surv).min(traceable)
        } else {
            0
        };

        let mut surv_caps = vec![0i128; k];
        for a in 0..k {
            let avail = bal[a].max(0);
            let rem = if Some(a) == from_i {
                (avail - drawn).max(0)
            } else {
                avail
            };
            surv_caps[a] = rem.min(traceable);
        }

        let mut next_dp = vec![i128::MAX / 4; n_subsets];
        for (mask_u, &base_cost) in dp.iter().enumerate() {
            for (mask_v, next_slot) in next_dp.iter_mut().enumerate() {
                let mut step_cut = 0i128;
                for (a, &sc) in surv_caps.iter().enumerate() {
                    if (mask_u & (1 << a)) != 0 && (mask_v & (1 << a)) == 0 {
                        step_cut = (step_cut + sc).min(traceable);
                    }
                }
                if xfer_cap > 0
                    && let (Some(fi), Some(ti)) = (from_i, to_i)
                    && (mask_u & (1 << fi)) != 0
                    && (mask_v & (1 << ti)) == 0
                {
                    step_cut = (step_cut + xfer_cap).min(traceable);
                }
                let candidate = (base_cost + step_cut).min(traceable);
                if candidate < *next_slot {
                    *next_slot = candidate;
                }
            }
        }
        dp = next_dp;

        if let Some(fi) = from_i {
            bal[fi] -= amount;
        }
        if let Some(ti) = to_i {
            bal[ti] += amount;
        }
    }

    let mut best = traceable;
    for (mask, &cost) in dp.iter().enumerate() {
        let mut sink_cut = 0i128;
        for (a, &b) in bal.iter().enumerate() {
            if (mask & (1 << a)) != 0 {
                sink_cut = (sink_cut + b.max(0)).min(traceable);
            }
        }
        best = best.min(cost + sink_cut);
    }
    best
}

/// Independent multi-hop network Pro-Rata oracle using exact reduced rational
/// `(num, den)` propagation rounded once at the output via largest-remainder.
/// Returns `BTreeMap<account, held_mantissa>`.
pub fn network_pro_rata_held(
    rows: &[Row],
    assets: &[&str],
    source_account: &str,
    source: usize,
    claim: DateDay,
) -> BTreeMap<String, i128> {
    let is_asset = |name: &str| assets.contains(&name);
    let mut moves: Vec<(i32, usize, String, String, i128)> = Vec::new();
    for r in live_rows_through(rows, Some(claim)) {
        if let Some((from, to, _unit, m)) = transfer(r)
            && from != to
            && m > 0
        {
            moves.push((r.date.0, r.index, from.to_string(), to.to_string(), m));
        }
    }
    moves.sort_by_key(|m| (m.0, m.1));
    let at = moves
        .iter()
        .position(|m| m.1 == source && m.3 == source_account)
        .expect("source row deposits into source_account");

    let mut bal: BTreeMap<String, i128> = BTreeMap::new();
    for m in &moves[..at] {
        if is_asset(&m.2) {
            *bal.entry(m.2.clone()).or_default() -= m.4;
        }
        if is_asset(&m.3) {
            *bal.entry(m.3.clone()).or_default() += m.4;
        }
    }

    type Path = Vec<(usize, String, String)>;
    type Lot = (Path, (i128, i128));
    // Disposition tag: 0 = Held, 1 = Spent, 2 = RepaidOverdraft (matching Disposition order).
    type Terminal = (String, u8, Path);
    let mut lots: BTreeMap<String, Vec<Lot>> = BTreeMap::new();
    let mut terminal: BTreeMap<Terminal, (i128, i128)> = BTreeMap::new();

    let src_move = &moves[at];
    let deposit = src_move.4;
    let init_od = (-bal.get(source_account).copied().unwrap_or(0)).max(0);
    let repaid = deposit.min(init_od);
    let traceable = deposit - repaid;
    *bal.entry(source_account.to_string()).or_default() += deposit;
    let init_path: Path = vec![(src_move.1, src_move.2.clone(), src_move.3.clone())];
    if repaid > 0 {
        terminal.insert(
            (source_account.to_string(), 2, init_path.clone()),
            (repaid, 1),
        );
    }
    if traceable > 0 {
        lots.entry(source_account.to_string())
            .or_default()
            .push((init_path, (traceable, 1)));
    }

    for m in &moves[at + 1..] {
        let (_, entry, from, to, amount) = m;
        let mut moved: Vec<(Path, (i128, i128))> = Vec::new();
        if is_asset(from) {
            let b_before = bal.get(from).copied().unwrap_or(0);
            let avail = b_before.max(0);
            let drawn = (*amount).min(avail);
            *bal.entry(from.clone()).or_default() -= *amount;
            if drawn > 0
                && avail > 0
                && let Some(prev_lots) = lots.remove(from)
            {
                let mut kept_lots = Vec::new();
                for (path, r) in prev_lots {
                    let out = rat_mul(r, (drawn, avail));
                    let kept = rat_mul(r, (avail - drawn, avail));
                    if kept.0 > 0 {
                        kept_lots.push((path.clone(), kept));
                    }
                    if out.0 > 0 {
                        let mut ext = path;
                        ext.push((*entry, from.clone(), to.clone()));
                        if is_asset(to) {
                            moved.push((ext, out));
                        } else {
                            let e = terminal.entry((to.clone(), 1, ext)).or_insert((0, 1));
                            *e = rat_add(*e, out);
                        }
                    }
                }
                if !kept_lots.is_empty() {
                    lots.insert(from.clone(), kept_lots);
                }
            }
        }
        if is_asset(to) {
            let b_before = bal.get(to).copied().unwrap_or(0);
            let od = (-b_before).max(0);
            let repaid_to = (*amount).min(od);
            let surv_to = *amount - repaid_to;
            *bal.entry(to.clone()).or_default() += *amount;
            for (path, r) in moved {
                if repaid_to == 0 {
                    let list = lots.entry(to.clone()).or_default();
                    if let Some(ex) = list.iter_mut().find(|(p, _)| *p == path) {
                        ex.1 = rat_add(ex.1, r);
                    } else {
                        list.push((path, r));
                    }
                } else if surv_to == 0 {
                    let e = terminal.entry((to.clone(), 2, path)).or_insert((0, 1));
                    *e = rat_add(*e, r);
                } else {
                    let rep_r = rat_mul(r, (repaid_to, *amount));
                    let surv_r = rat_mul(r, (surv_to, *amount));
                    if rep_r.0 > 0 {
                        let e = terminal
                            .entry((to.clone(), 2, path.clone()))
                            .or_insert((0, 1));
                        *e = rat_add(*e, rep_r);
                    }
                    if surv_r.0 > 0 {
                        let list = lots.entry(to.clone()).or_default();
                        if let Some(ex) = list.iter_mut().find(|(p, _)| *p == path) {
                            ex.1 = rat_add(ex.1, surv_r);
                        } else {
                            list.push((path, surv_r));
                        }
                    }
                }
            }
        }
    }

    for (acct, acct_lots) in lots {
        for (path, r) in acct_lots {
            if r.0 > 0 {
                let e = terminal.entry((acct.clone(), 0, path)).or_insert((0, 1));
                *e = rat_add(*e, r);
            }
        }
    }

    let entries: Vec<(Terminal, (i128, i128))> = terminal.into_iter().collect();
    let mut floors: Vec<i128> = Vec::with_capacity(entries.len());
    let mut rems: Vec<(usize, i128, i128)> = Vec::with_capacity(entries.len());
    let mut floor_sum = 0i128;
    for (idx, (_, (num, den))) in entries.iter().enumerate() {
        let q = num / den;
        let rem = num % den;
        floors.push(q);
        floor_sum += q;
        rems.push((idx, rem, *den));
    }
    let deficit = (deposit - floor_sum).max(0) as usize;
    rems.sort_by(|a, b| {
        let lhs = a.1 * b.2;
        let rhs = b.1 * a.2;
        rhs.cmp(&lhs).then_with(|| a.0.cmp(&b.0))
    });
    for &(idx, _, _) in rems.iter().take(deficit) {
        floors[idx] += 1;
    }

    let mut held_by_acct: BTreeMap<String, i128> = BTreeMap::new();
    for (((acct, disp, _), _), val) in entries.into_iter().zip(floors) {
        if disp == 0 && val > 0 {
            *held_by_acct.entry(acct).or_default() += val;
        }
    }
    held_by_acct
}

/// Independent reference oracle for finite-sample split-conformal quantile
/// (`fa-dh9g`). Returns `(quantile_rank_1based, calibrated_threshold)`.
#[must_use]
pub fn naive_split_conformal_quantile(clean_scores: &[i128], alpha_bps: u32) -> (usize, i128) {
    let n = clean_scores.len();
    if n == 0 {
        return (1, i128::MAX);
    }
    let mut s = clean_scores.to_vec();
    s.sort();
    let num = ((n as u128) + 1) * 10_000u128.saturating_sub(u128::from(alpha_bps));
    let k = num.div_ceil(10_000) as usize;
    if k == 0 {
        (1, s[0])
    } else if k <= n {
        (k, s[k - 1])
    } else {
        (n + 1, i128::MAX)
    }
}

/// Independent reference oracle for 95% Wilson confidence interval in basis
/// points (`fa-dh9g`). Returns `(point_estimate_bps, lower_bps, upper_bps)`.
#[must_use]
pub fn naive_wilson_interval_bps(successes: u64, trials: u64) -> (u32, u32, u32) {
    if trials == 0 {
        return (0, 0, 10_000);
    }
    let k = u128::from(successes.min(trials));
    let n = u128::from(trials);
    let pt = ((k * 10_000) / n) as u32;
    let denom = n * (10_000 * n + 38_416);
    let center = 10_000 * n * (10_000 * k + 19_208);
    let rad = n * (40_000 * k * (n - k) + 38_416 * n);
    let half = 980_000 * rad.isqrt();
    let lo = ((center.saturating_sub(half)) / denom) as u32;
    let hi = ((center + half).div_ceil(denom)).min(10_000) as u32;
    (pt, lo.min(pt), hi.max(pt))
}

/// Independent reference oracle for the conservative Vovk-Wang $p \mapsto \frac{1}{2\sqrt{p}}$
/// split-conformal e-value at fixed scale `10_000` (`fa-4psc`).
///
/// For super-uniform split-conformal p-value $p = \frac{1 + |\{s \in \text{clean}: s \ge x\}|}{n + 1}$,
/// returns $\lfloor \frac{10\,000}{2\sqrt{p}} \rfloor = \lfloor \sqrt{\frac{5\,000^2 (n + 1)}{c + 1}} \rfloor$.
#[must_use]
pub fn naive_conformal_e_value_vovk_wang_scaled(clean_scores: &[i128], score: i128) -> u128 {
    if clean_scores.is_empty() {
        return 0;
    }
    let n_plus_1 = (clean_scores.len() as u128) + 1;
    let c_plus_1 = (clean_scores.iter().filter(|&&s| s >= score).count() as u128) + 1;
    let (q, _) = crate::Int::from_u128(25_000_000)
        .mul(&crate::Int::from_u128(n_plus_1))
        .div_rem(&crate::Int::from_u128(c_plus_1))
        .expect("c_plus_1 >= 1");
    // Exact integer floor of sqrt(q) via u128::isqrt (q <= 25_000_000 * (n + 1)).
    q.to_u128().expect("e-value radicand fits u128").isqrt()
}

/// Independent reference oracle for Wang & Ramdas (2022) e-BH FDR control at
/// target FDR `target_fdr_bps` ($1 \dots 9999$) over e-values scaled by
/// `10_000` (`fa-4psc`). Returns the exact rejection count $k^* \in 0..=m$.
#[must_use]
pub fn naive_ebh_rejections(e_values_scaled: &[u128], target_fdr_bps: u32) -> usize {
    if e_values_scaled.is_empty() || target_fdr_bps == 0 || target_fdr_bps >= 10_000 {
        return 0;
    }
    let mut sorted = e_values_scaled.to_vec();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    let m = sorted.len() as u128;
    let rhs = crate::Int::from_u128(m)
        .mul(&crate::Int::from_u128(10_000))
        .mul(&crate::Int::from_u128(10_000));
    let alpha = crate::Int::from_u128(u128::from(target_fdr_bps));
    let mut best = 0usize;
    for (idx, &e_k) in sorted.iter().enumerate() {
        let k = (idx as u128) + 1;
        let lhs = crate::Int::from_u128(e_k)
            .mul(&crate::Int::from_u128(k))
            .mul(&alpha);
        if lhs >= rhs {
            best = idx + 1;
        }
    }
    best
}

/// Independent reference oracle for Monetary Unit Sampling (`fa-kaf7`).
///
/// Given canonical `(item_id, book_value_mantissa)` pairs, `start_mantissa` in
/// `1..=interval`, and `interval_mantissa`, returns the selected `item_id` list.
#[must_use]
pub fn naive_sample_mus(
    items: &[(String, i128)],
    start_mantissa: i128,
    interval_mantissa: i128,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut cum: i128 = 0;
    let mut hit = start_mantissa;
    for (id, val) in items {
        if *val >= interval_mantissa {
            out.push(id.clone());
            continue;
        }
        let next = cum + *val;
        if hit <= next {
            out.push(id.clone());
            while hit <= next {
                hit += interval_mantissa;
            }
        }
        cum = next;
    }
    out
}

/// Independent reference oracle for the Stringer upper misstatement limit
/// (`fa-kaf7`) using `Int` limb arithmetic.
#[must_use]
pub fn naive_stringer_bound_mantissa(
    interval_mantissa: i128,
    confidence_level_bps: u32,
    audited_pairs: &[(i128, i128)],
) -> i128 {
    use crate::Int;
    // The one-sided Poisson upper limits for 0..=40 misstatements, each
    // rounded up to 0.01 (basis points); the engine refuses beyond them.
    let factors: &[i128] = match confidence_level_bps {
        9_000 => &[
            23_100, 38_900, 53_300, 66_900, 80_000, 92_800, 105_400, 117_800, 130_000, 142_100,
            154_100, 166_000, 177_900, 189_600, 201_300, 213_000, 224_600, 236_100, 247_600,
            259_100, 270_500, 281_900, 293_300, 304_600, 315_900, 327_200, 338_400, 349_600,
            360_800, 372_000, 383_200, 394_300, 405_500, 416_600, 427_700, 438_800, 449_800,
            460_900, 471_900, 482_900, 494_000,
        ],
        9_500 => &[
            30_000, 47_500, 63_000, 77_600, 91_600, 105_200, 118_500, 131_500, 144_400, 157_100,
            169_700, 182_100, 194_500, 206_700, 218_900, 231_000, 243_100, 255_000, 267_000,
            278_800, 290_700, 302_500, 314_200, 325_900, 337_600, 349_200, 360_800, 372_400,
            383_900, 395_500, 407_000, 418_400, 429_900, 441_300, 452_700, 464_100, 475_500,
            486_800, 498_100, 509_400, 520_700,
        ],
        _ => &[
            46_100, 66_400, 84_100, 100_500, 116_100, 131_100, 145_800, 160_000, 174_100, 187_900,
            201_500, 214_900, 228_300, 241_400, 254_500, 267_500, 280_400, 293_100, 305_900,
            318_500, 331_100, 343_600, 356_100, 368_500, 380_800, 393_100, 405_400, 417_600,
            429_800, 441_900, 454_100, 466_100, 478_200, 490_200, 502_200, 514_100, 526_100,
            538_000, 549_800, 561_700, 573_500,
        ],
    };

    let mut top_over: i128 = 0;
    let mut taints: Vec<(i128, i128)> = Vec::new();
    for &(bv, av) in audited_pairs {
        let over = bv - av;
        if over <= 0 {
            continue;
        }
        if bv >= interval_mantissa {
            top_over += over;
        } else {
            taints.push((over, bv));
        }
    }
    taints.sort_by(|a, b| {
        Int::from_i128(b.0)
            .mul(&Int::from_i128(a.1))
            .cmp(&Int::from_i128(a.0).mul(&Int::from_i128(b.1)))
    });

    // Exact common-denominator sum over (10_000 * prod(bv_i)) using Int limbs:
    let mut common_den = Int::from_i128(10_000);
    for &(_, bv) in &taints {
        common_den = common_den.mul(&Int::from_i128(bv));
    }
    let mut prod_bv = Int::from_i128(1);
    for &(_, bv) in &taints {
        prod_bv = prod_bv.mul(&Int::from_i128(bv));
    }

    // Numerator starts with interval * R(0) * prod_bv + top_over * 10_000 * prod_bv
    let top_term = Int::from_i128(top_over)
        .mul(&Int::from_i128(10_000))
        .mul(&prod_bv);
    let mut num = Int::from_i128(interval_mantissa)
        .mul(&Int::from_i128(factors[0]))
        .mul(&prod_bv)
        .add(&top_term);

    for (idx, &(over, bv)) in taints.iter().enumerate() {
        let rk = factors[idx + 1];
        let rk_prev = factors[idx];
        let delta_r = rk - rk_prev;
        let mut other_bv = Int::from_i128(1);
        for (j, &(_, bv_j)) in taints.iter().enumerate() {
            if j != idx {
                other_bv = other_bv.mul(&Int::from_i128(bv_j));
            }
        }
        let _ = bv;
        let term = Int::from_i128(interval_mantissa)
            .mul(&Int::from_i128(delta_r))
            .mul(&Int::from_i128(over))
            .mul(&other_bv);
        num = num.add(&term);
    }

    let (q, r) = num.div_rem(&common_den).expect("positive denominator");
    let ceil = if r.is_zero() {
        q
    } else {
        q.add(&Int::from_i128(1))
    };
    ceil.to_i128().expect("fits i128")
}

/// Independent reference oracle for `jet.unusual_accounts` (`FA-EVID-L24`).
#[must_use]
pub fn unusual_accounts(rows: &[Row], max_pair_count: usize, min_population: usize) -> Vec<usize> {
    let live = live_rows(rows);
    if live.len() < min_population {
        return Vec::new();
    }
    let mut pair_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for r in &live {
        let debits: BTreeSet<String> = r
            .legs
            .iter()
            .filter(|l| l.debit)
            .map(|l| l.account.clone())
            .collect();
        let credits: BTreeSet<String> = r
            .legs
            .iter()
            .filter(|l| !l.debit)
            .map(|l| l.account.clone())
            .collect();
        let mut row_pairs = BTreeSet::new();
        for d in &debits {
            for c in &credits {
                let p = if d <= c {
                    (d.clone(), c.clone())
                } else {
                    (c.clone(), d.clone())
                };
                row_pairs.insert(p);
            }
        }
        for p in row_pairs {
            *pair_counts.entry(p).or_insert(0) += 1;
        }
    }
    let mut out = Vec::new();
    for r in &live {
        let debits: BTreeSet<String> = r
            .legs
            .iter()
            .filter(|l| l.debit)
            .map(|l| l.account.clone())
            .collect();
        let credits: BTreeSet<String> = r
            .legs
            .iter()
            .filter(|l| !l.debit)
            .map(|l| l.account.clone())
            .collect();
        let mut min_c = usize::MAX;
        for d in &debits {
            for c in &credits {
                let p = if d <= c {
                    (d.clone(), c.clone())
                } else {
                    (c.clone(), d.clone())
                };
                if let Some(&cnt) = pair_counts.get(&p) {
                    min_c = min_c.min(cnt);
                }
            }
        }
        if min_c <= max_pair_count {
            out.push(r.index);
        }
    }
    out
}

/// Independent reference oracle for `benford.second_digit` (`FA-EVID-L30`).
#[must_use]
pub fn second_digit_counts_for(rows: &[Row], unit: Option<u32>, debit: bool) -> [u64; 10] {
    let mut counts = [0u64; 10];
    for r in live_rows(rows) {
        for l in &r.legs {
            if l.debit != debit || unit.is_some_and(|u| l.unit != u) {
                continue;
            }
            let Some(min) = l.scale.checked_add(1).and_then(|e| 10u128.checked_pow(e)) else {
                continue;
            };
            let mag = l.mantissa.unsigned_abs();
            if mag >= min {
                let s = mag.to_string();
                let bytes = s.as_bytes();
                if bytes.len() >= 2 {
                    let d = (bytes[1] - b'0') as usize;
                    counts[d] += 1;
                }
            }
        }
    }
    counts
}

/// Independent reference oracle for `benford.first_two_digits` (`FA-EVID-L31`).
#[must_use]
pub fn first_two_digits_counts_for(rows: &[Row], unit: Option<u32>, debit: bool) -> [u64; 90] {
    let mut counts = [0u64; 90];
    for r in live_rows(rows) {
        for l in &r.legs {
            if l.debit != debit || unit.is_some_and(|u| l.unit != u) {
                continue;
            }
            let Some(min) = l.scale.checked_add(1).and_then(|e| 10u128.checked_pow(e)) else {
                continue;
            };
            let mag = l.mantissa.unsigned_abs();
            if mag >= min {
                let s = mag.to_string();
                let bytes = s.as_bytes();
                if bytes.len() >= 2 {
                    let d1 = (bytes[0] - b'0') as usize;
                    let d2 = (bytes[1] - b'0') as usize;
                    let two = d1 * 10 + d2;
                    if (10..=99).contains(&two) {
                        counts[two - 10] += 1;
                    }
                }
            }
        }
    }
    counts
}

/// Independent reference oracle for `numbers.relative_size_factor` (`FA-EVID-L32`)
/// grouped by debit account and unit.
#[must_use]
pub fn relative_size_factor_by_account(
    rows: &[Row],
    min_subset_size: usize,
    min_rsf_bps: i128,
) -> Vec<(String, u32, i128)> {
    let mut groups: BTreeMap<(String, u32), Vec<u128>> = BTreeMap::new();
    for r in live_rows(rows) {
        for l in &r.legs {
            let mag = l.mantissa.unsigned_abs();
            if l.debit && mag > 0 {
                groups
                    .entry((l.account.clone(), l.unit))
                    .or_default()
                    .push(mag);
            }
        }
    }
    let min_needed = min_subset_size.max(2);
    let mut out = Vec::new();
    for ((acct, unit), mut vals) in groups {
        if vals.len() < min_needed {
            continue;
        }
        vals.sort_by(|a, b| b.cmp(a));
        let largest = vals[0];
        let second = vals[1];
        if second > 0 {
            let (q, _) = crate::Int::from_u128(largest)
                .mul(&crate::Int::from_u128(10_000))
                .div_rem(&crate::Int::from_u128(second))
                .expect("positive second");
            if let Some(rsf_bps) = q.to_i128()
                && rsf_bps >= min_rsf_bps
            {
                out.push((acct, unit, rsf_bps));
            }
        }
    }
    out
}

/// Independent reference oracle for Benford integer expected counts under
/// LargestRemainder (`fa-vpk`): given population `n` and `expected_1e9`
/// proportions summing to `10^9`, returns bucket counts summing to `n`.
#[must_use]
pub fn naive_benford_expected_counts(n: u64, expected_1e9: &[i128]) -> Vec<u64> {
    let n_i = i128::from(n);
    let mut floors: Vec<u64> = Vec::with_capacity(expected_1e9.len());
    let mut rems: Vec<(i128, usize)> = Vec::with_capacity(expected_1e9.len());
    let mut floor_sum: u64 = 0;
    for (idx, &p) in expected_1e9.iter().enumerate() {
        let prod = n_i * p;
        let q = (prod / 1_000_000_000) as u64;
        let r = prod % 1_000_000_000;
        floors.push(q);
        floor_sum += q;
        rems.push((r, idx));
    }
    let deficit = n.saturating_sub(floor_sum) as usize;
    rems.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for &(_, idx) in rems.iter().take(deficit) {
        floors[idx] += 1;
    }
    floors
}

/// Independent reference oracle for Nigrini MAD at `10^9` scale over an
/// arbitrary expected-proportion table (`fa-vpk`).
#[must_use]
pub fn naive_mad_table_1e9(counts: &[u64], expected_1e9: &[i128]) -> i128 {
    let k = expected_1e9.len() as i128;
    let n: i128 = counts.iter().map(|c| i128::from(*c)).sum();
    if n == 0 || k == 0 {
        return 0;
    }
    let mut total = 0i128;
    for (&c, &p) in counts.iter().zip(expected_1e9.iter()) {
        let obs = i128::from(c) * 1_000_000_000;
        let exp = n * p;
        total += (obs - exp).abs();
    }
    total / (k * n)
}

/// Independent reference oracle for Pearson's chi-square at `10^6` scale over
/// an arbitrary expected-proportion table (`fa-vpk`).
#[must_use]
pub fn naive_chi_square_table_1e6(counts: &[u64], expected_1e9: &[i128]) -> i128 {
    use crate::Int;
    let n = counts.iter().fold(Int::zero(), |acc, &c| {
        acc.add(&Int::from_u128(u128::from(c)))
    });
    if n.is_zero() {
        return 0;
    }
    let scale_1e9 = Int::from_u128(1_000_000_000);
    let scale_1e6 = Int::from_u128(1_000_000);
    let mut sum = Int::zero();
    for (&c, &p) in counts.iter().zip(expected_1e9.iter()) {
        if p <= 0 {
            continue;
        }
        let p_int = Int::from_i128(p);
        let diff = Int::from_u128(u128::from(c))
            .mul(&scale_1e9)
            .sub(&n.mul(&p_int));
        let num = diff.mul(&diff).mul(&scale_1e6);
        let den = n.mul(&p_int).mul(&scale_1e9);
        let (q, _) = num.div_rem(&den).expect("positive denominator");
        sum = sum.add(&q);
    }
    sum.to_i128().expect("fits i128")
}

/// Independent reference oracle for Kolmogorov-Smirnov supremum distance
/// $D = \max_k |F_{\text{obs}}(k) - F_{\text{exp}}(k)|$ at `10^9` scale (`fa-vpk`).
#[must_use]
pub fn naive_ks_table_1e9(counts: &[u64], expected_1e9: &[i128]) -> i128 {
    let n: i128 = counts.iter().map(|c| i128::from(*c)).sum();
    if n == 0 {
        return 0;
    }
    let mut cum_obs = 0i128;
    let mut cum_exp = 0i128;
    let mut max_d = 0i128;
    for (&c, &p) in counts.iter().zip(expected_1e9.iter()) {
        cum_obs += i128::from(c);
        cum_exp += p;
        let diff = (cum_obs * 1_000_000_000 - n * cum_exp).abs() / n;
        if diff > max_d {
            max_d = diff;
        }
    }
    max_d
}

/// One leg of the literal PAID fold (bead fa-b6xs): its side, every party
/// dimension value it names, its unit, the legal entity it names (if any),
/// and its magnitude.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidLeg {
    pub debit: bool,
    pub party_values: Vec<u128>,
    pub unit: u32,
    pub entity: Option<u128>,
    pub mantissa: i128,
}

/// The book itself as a PAID node: a leg naming no party value, or several.
pub const PAID_BOOK: u128 = 0;

/// The PAID fold's cells: `(from, to, unit, entity) -> total`.
pub type PaidCells = BTreeMap<(u128, u128, u32, Option<u128>), i128>;

/// The literal PAID fold, `(from, to, unit, entity) -> total`, over live
/// posting entries given as their legs, with `parties` mapping a party
/// dimension value to its party. Per entry and `(unit, entity)`: a leg's node
/// is the party of its one party value (the value itself when no party
/// carries it), else the book; each credit, ascending by `(node, magnitude)`,
/// is spread over the debits' remaining capacity, ascending by `(node,
/// magnitude)`, by Hamilton largest remainder with ties to the lower index;
/// a transfer from a node to itself is dropped. A leg naming no legal entity
/// takes the one entity the population names, or none when none is named;
/// several named entities and an unnamed leg is refused.
pub fn paid_fold(
    entries: &[Vec<PaidLeg>],
    parties: &BTreeMap<u128, u128>,
) -> Result<PaidCells, &'static str> {
    type Legs = Vec<(u128, i128)>;
    let named: BTreeSet<u128> = entries.iter().flatten().filter_map(|l| l.entity).collect();
    let mut totals: BTreeMap<(u128, u128, u32, Option<u128>), crate::Int> = BTreeMap::new();
    for legs in entries {
        let mut partitions: BTreeMap<(u32, Option<u128>), (Legs, Legs)> = BTreeMap::new();
        for leg in legs {
            if leg.mantissa < 0 {
                return Err("a negative leg");
            }
            let entity = match (leg.entity, named.len()) {
                (Some(entity), _) => Some(entity),
                (None, 0) => None,
                (None, 1) => named.first().copied(),
                (None, _) => return Err("an unnamed legal entity among several"),
            };
            let node = match leg.party_values.as_slice() {
                [value] => parties.get(value).copied().unwrap_or(*value),
                _ => PAID_BOOK,
            };
            let slot = partitions.entry((leg.unit, entity)).or_default();
            if leg.debit {
                slot.1.push((node, leg.mantissa));
            } else {
                slot.0.push((node, leg.mantissa));
            }
        }
        for ((unit, entity), (mut credits, mut debits)) in partitions {
            let margin = |side: &Legs| {
                side.iter().fold(crate::Int::zero(), |sum, (_, m)| {
                    sum.add(&crate::Int::from_u128(m.unsigned_abs()))
                })
            };
            if margin(&credits) != margin(&debits) {
                return Err("an unbalanced partition");
            }
            credits.sort_unstable();
            debits.sort_unstable();
            let mut remaining: Vec<u128> = debits.iter().map(|(_, m)| m.unsigned_abs()).collect();
            for (from, amount) in credits {
                if amount == 0 {
                    continue;
                }
                let shares = crate::reports::largest_remainder(amount, &remaining)?;
                for (i, share) in shares.into_iter().enumerate() {
                    let share = share.unsigned_abs();
                    remaining[i] = remaining[i]
                        .checked_sub(share)
                        .ok_or("a debit over its capacity")?;
                    let to = debits[i].0;
                    if share != 0 && from != to {
                        let slot = totals
                            .entry((from, to, unit, entity))
                            .or_insert_with(crate::Int::zero);
                        *slot = slot.add(&crate::Int::from_u128(share));
                    }
                }
            }
            if remaining.iter().any(|r| *r != 0) {
                return Err("an unallocated debit");
            }
        }
    }
    totals
        .into_iter()
        .map(|(key, total)| {
            total
                .to_i128()
                .map(|t| (key, t))
                .ok_or("a PAID total past i128")
        })
        .collect()
}

// ===========================================================================
// Independent naive oracles written strictly from `registries/procedures.toml`
// (bead `fa-r8zg.45`: accusing detectors + solvency/preference/distribution).
// Zero `fa-lantern`, `fa-money`, or `fa-model` imports; `std` + `fa-time` +
// `crate::Int` exact arithmetic only.
// ===========================================================================

/// Per-employee payroll leg extracted for `naive_payroll_ghost`
/// (`registries/procedures.toml` `payroll.ghost` v3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayrollPaymentRow {
    pub entry_id: u128,
    pub date: DateDay,
    pub period: String,
    pub payee_id: u128,
    pub unit: u32,
    pub amount: i128,
    /// True iff the entry credits cash or settles a payroll liability (pure
    /// accrual entries have `is_payment = false` and are excluded).
    pub is_payment: bool,
    pub preparer: u128,
    pub approvers: Vec<u128>,
}

/// Party metadata for `naive_payroll_ghost`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayrollPartyMeta {
    pub is_employee: bool,
    pub bank_account: Option<String>,
    pub tax_id: Option<String>,
    pub end_date: Option<DateDay>,
    pub rehire_date: Option<DateDay>,
}

/// Independent naive output for `payroll.ghost` v3 (`procedures.toml`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NaivePayrollGhostReport {
    /// High: `(payee_id, unit, amount, date)` groups with >= 2 distinct entries.
    pub same_day_duplicates: Vec<(u128, u32, i128, DateDay, Vec<u128>)>,
    /// Low: `(payee_id, period, unit, amount)` groups with >= 2 distinct dates.
    pub same_period_repeats: Vec<(u128, String, u32, i128, Vec<u128>)>,
    /// High: shared normalized bank/tax identifier -> sorted distinct payee IDs.
    pub shared_identifiers: Vec<(String, Vec<u128>)>,
    /// High: payees paid without an Employee party record.
    pub non_employee_payees: Vec<u128>,
    /// High: `(entry_id, payee_id)` paid after recorded `end_date` without later `rehire_date`.
    pub post_termination_payments: Vec<(u128, u128)>,
    /// Low: distinct payment entries dated on Saturday or Sunday.
    pub weekend_entries: Vec<u128>,
    /// Low: distinct payment entries whose approvers include their preparer.
    pub self_approved_entries: Vec<u128>,
    /// Signal names that had no input facts to test.
    pub untested_signals: Vec<&'static str>,
}

/// Independent naive oracle for `payroll.ghost` v3, written strictly from
/// `registries/procedures.toml` (`fa-r8zg.45`).
#[must_use]
pub fn naive_payroll_ghost(
    rows: &[PayrollPaymentRow],
    parties: &BTreeMap<u128, PayrollPartyMeta>,
) -> NaivePayrollGhostReport {
    let mut out = NaivePayrollGhostReport::default();
    let payments: Vec<&PayrollPaymentRow> = rows.iter().filter(|r| r.is_payment).collect();

    type PeriodRepeatKey = (u128, String, u32, i128);
    type PeriodRepeatVal = (BTreeSet<DateDay>, BTreeSet<u128>);
    // 1. Same-day duplicate payments to the same payee (High).
    let mut by_day: BTreeMap<(u128, u32, i128, DateDay), BTreeSet<u128>> = BTreeMap::new();
    // 2. Same-period repeat amounts to the same payee on different dates (Low).
    let mut by_period: BTreeMap<PeriodRepeatKey, PeriodRepeatVal> = BTreeMap::new();
    let mut paid_payees: BTreeSet<u128> = BTreeSet::new();
    let mut weekend_set: BTreeSet<u128> = BTreeSet::new();
    let mut self_approved_set: BTreeSet<u128> = BTreeSet::new();
    let mut post_term_set: BTreeSet<(u128, u128)> = BTreeSet::new();

    for p in &payments {
        paid_payees.insert(p.payee_id);
        by_day
            .entry((p.payee_id, p.unit, p.amount, p.date))
            .or_default()
            .insert(p.entry_id);
        let slot = by_period
            .entry((p.payee_id, p.period.clone(), p.unit, p.amount))
            .or_default();
        slot.0.insert(p.date);
        slot.1.insert(p.entry_id);

        if matches!(p.date.weekday(), Weekday::Saturday | Weekday::Sunday) {
            weekend_set.insert(p.entry_id);
        }
        if p.approvers.contains(&p.preparer) {
            self_approved_set.insert(p.entry_id);
        }
        if let Some(meta) = parties.get(&p.payee_id)
            && let Some(end_day) = meta.end_date
            && p.date > end_day
        {
            let rehired = meta
                .rehire_date
                .is_some_and(|rehire| rehire > end_day && rehire <= p.date);
            if !rehired {
                post_term_set.insert((p.entry_id, p.payee_id));
            }
        }
    }

    for ((payee, unit, amount, date), entries) in by_day {
        if entries.len() >= 2 {
            out.same_day_duplicates.push((
                payee,
                unit,
                amount,
                date,
                entries.into_iter().collect(),
            ));
        }
    }
    for ((payee, period, unit, amount), (dates, entries)) in by_period {
        if dates.len() >= 2 {
            out.same_period_repeats.push((
                payee,
                period,
                unit,
                amount,
                entries.into_iter().collect(),
            ));
        }
    }

    // 3. Shared bank/tax identifiers across distinct paid parties (High).
    let mut id_to_payees: BTreeMap<String, BTreeSet<u128>> = BTreeMap::new();
    let mut any_identifier = false;
    let mut any_end_date = false;
    for &payee in &paid_payees {
        match parties.get(&payee) {
            None => out.non_employee_payees.push(payee),
            Some(meta) => {
                if !meta.is_employee {
                    out.non_employee_payees.push(payee);
                }
                if meta.end_date.is_some() {
                    any_end_date = true;
                }
                if let Some(bank) = meta.bank_account.as_deref().map(str::trim)
                    && !bank.is_empty()
                {
                    any_identifier = true;
                    id_to_payees
                        .entry(format!("bank:{}", bank.to_ascii_lowercase()))
                        .or_default()
                        .insert(payee);
                }
                if let Some(tax) = meta.tax_id.as_deref().map(str::trim)
                    && !tax.is_empty()
                {
                    any_identifier = true;
                    id_to_payees
                        .entry(format!("tax:{}", tax.to_ascii_lowercase()))
                        .or_default()
                        .insert(payee);
                }
            }
        }
    }
    for (ident, owners) in id_to_payees {
        if owners.len() >= 2 {
            out.shared_identifiers
                .push((ident, owners.into_iter().collect()));
        }
    }

    out.post_termination_payments = post_term_set.into_iter().collect();
    out.weekend_entries = weekend_set.into_iter().collect();
    out.self_approved_entries = self_approved_set.into_iter().collect();

    if !any_identifier {
        out.untested_signals.push("shared_identifiers");
    }
    if !any_end_date {
        out.untested_signals.push("post_termination_payments");
    }
    if payments.iter().all(|p| p.approvers.is_empty()) {
        out.untested_signals.push("self_approved_entries");
    }
    out
}

/// Directed money-flow hop for `naive_layering` (`graph.layering` v3 and
/// `graph.party_layering` v3 in `registries/procedures.toml`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayeringTransfer {
    pub entry_id: u128,
    pub recorded_seq: u64,
    pub effective_day: DateDay,
    pub from: u128,
    pub to: u128,
    pub unit: u32,
    pub entity: String,
    pub amount: i128,
}

/// Independent brute-force naive oracle for `graph.layering` v3 and
/// `graph.party_layering` v3 (`procedures.toml`): finds all simple non-closing
/// pass-through chains of at least `min_hops` hops within `window_days`,
/// advancing strictly in `(effective_day, recorded_seq, entry_id)` order, with
/// each hop forwarding at least `min_passthrough_bps` of the incoming amount.
#[must_use]
pub fn naive_layering(
    transfers: &[LayeringTransfer],
    min_hops: usize,
    window_days: i32,
    min_passthrough_bps: u32,
) -> Vec<Vec<u128>> {
    if min_hops < 2 || window_days < 0 {
        return Vec::new();
    }
    let mut by_part: BTreeMap<(u32, String), Vec<&LayeringTransfer>> = BTreeMap::new();
    for t in transfers {
        if t.from != t.to && t.amount > 0 {
            by_part
                .entry((t.unit, t.entity.clone()))
                .or_default()
                .push(t);
        }
    }

    let mut found: BTreeSet<Vec<u128>> = BTreeSet::new();
    let bps = crate::Int::from_i128(i128::from(min_passthrough_bps));
    let ten_k = crate::Int::from_i128(10_000);

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        edges: &[&LayeringTransfer],
        start_day: i32,
        last_idx: usize,
        visited_nodes: &mut Vec<u128>,
        path_entries: &mut Vec<u128>,
        min_hops: usize,
        window_days: i32,
        bps: &crate::Int,
        ten_k: &crate::Int,
        found: &mut BTreeSet<Vec<u128>>,
    ) {
        if path_entries.len() >= min_hops {
            found.insert(path_entries.clone());
        }
        if path_entries.len() >= 8 {
            return;
        }
        let prev = edges[last_idx];
        let prev_key = (prev.effective_day.0, prev.recorded_seq, prev.entry_id);
        let lhs_min = crate::Int::from_i128(prev.amount).mul(bps);
        for (idx, next) in edges.iter().enumerate().skip(last_idx + 1) {
            let next_key = (next.effective_day.0, next.recorded_seq, next.entry_id);
            if next_key <= prev_key {
                continue;
            }
            if next.effective_day.0 - start_day > window_days {
                break;
            }
            if next.from != prev.to {
                continue;
            }
            // No round-trip closure or revisited node.
            if visited_nodes.contains(&next.to) {
                continue;
            }
            // Exact wide check: next.amount * 10_000 >= prev.amount * min_passthrough_bps.
            let rhs = crate::Int::from_i128(next.amount).mul(ten_k);
            if rhs < lhs_min {
                continue;
            }
            visited_nodes.push(next.to);
            path_entries.push(next.entry_id);
            dfs(
                edges,
                start_day,
                idx,
                visited_nodes,
                path_entries,
                min_hops,
                window_days,
                bps,
                ten_k,
                found,
            );
            path_entries.pop();
            visited_nodes.pop();
        }
    }

    for (_, mut edges) in by_part {
        edges.sort_by_key(|e| (e.effective_day.0, e.recorded_seq, e.entry_id));
        for (i, first) in edges.iter().enumerate() {
            let mut visited = vec![first.from, first.to];
            let mut path = vec![first.entry_id];
            dfs(
                &edges,
                first.effective_day.0,
                i,
                &mut visited,
                &mut path,
                min_hops,
                window_days,
                &bps,
                &ten_k,
                &mut found,
            );
        }
    }
    found.into_iter().collect()
}

/// Authenticated paired bank transfer for `naive_kiting` (`graph.kiting` v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KitingTransfer {
    pub entry_id: u128,
    pub from_bank: u128,
    pub to_bank: u128,
    pub unit: u32,
    pub entity: String,
    pub amount: i128,
    /// Receiver availability = max(credit booking day, credit value day).
    pub credit_avail_day: DateDay,
    /// Sender clearance = debit value day.
    pub debit_clear_day: DateDay,
}

/// Independent brute-force naive oracle for `graph.kiting` v1 (`procedures.toml`):
/// bounded simple cycles of `2..=max_hops` distinct bank instruments with identical
/// `(unit, entity, amount)`, statement-date span <= `window_days`, and nonempty
/// common float interval (`max(credit_avail_day) <= min(debit_clear_day)`).
#[must_use]
pub fn naive_kiting(
    transfers: &[KitingTransfer],
    window_days: i32,
    max_hops: usize,
    effective_through: Option<DateDay>,
) -> Vec<Vec<u128>> {
    if max_hops < 2 || window_days < 1 {
        return Vec::new();
    }
    let mut by_part: BTreeMap<(u32, String, i128), Vec<&KitingTransfer>> = BTreeMap::new();
    for t in transfers {
        if t.from_bank != t.to_bank && t.amount > 0 {
            by_part
                .entry((t.unit, t.entity.clone(), t.amount))
                .or_default()
                .push(t);
        }
    }

    let mut cycles: BTreeSet<Vec<u128>> = BTreeSet::new();

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        edges: &[&KitingTransfer],
        start_bank: u128,
        cur_bank: u128,
        visited_banks: &mut Vec<u128>,
        path: &mut Vec<(u128, i32, i32)>,
        window_days: i32,
        max_hops: usize,
        effective_through: Option<DateDay>,
        cycles: &mut BTreeSet<Vec<u128>>,
    ) {
        if path.len() >= max_hops {
            return;
        }
        for e in edges {
            if e.from_bank != cur_bank {
                continue;
            }
            // Enforce canonical start bank (smallest bank id in cycle).
            if e.to_bank < start_bank {
                continue;
            }
            if path.iter().any(|(id, _, _)| *id == e.entry_id) {
                continue;
            }
            if e.to_bank == start_bank {
                if path.len() + 1 >= 2 {
                    let mut min_avail = e.credit_avail_day.0;
                    let mut max_avail = e.credit_avail_day.0;
                    let mut min_clear = e.debit_clear_day.0;
                    for &(_, a, c) in path.iter() {
                        min_avail = min_avail.min(a);
                        max_avail = max_avail.max(a);
                        min_clear = min_clear.min(c);
                    }
                    let span_ok = max_avail - min_avail <= window_days;
                    let float_ok = max_avail <= min_clear;
                    let cutoff_ok = effective_through.is_none_or(|cut| max_avail <= cut.0);
                    if span_ok && float_ok && cutoff_ok {
                        let mut ids: Vec<u128> = path.iter().map(|(id, _, _)| *id).collect();
                        ids.push(e.entry_id);
                        cycles.insert(ids);
                    }
                }
                continue;
            }
            if visited_banks.contains(&e.to_bank) {
                continue;
            }
            visited_banks.push(e.to_bank);
            path.push((e.entry_id, e.credit_avail_day.0, e.debit_clear_day.0));
            dfs(
                edges,
                start_bank,
                e.to_bank,
                visited_banks,
                path,
                window_days,
                max_hops,
                effective_through,
                cycles,
            );
            path.pop();
            visited_banks.pop();
        }
    }

    for (_, mut edges) in by_part {
        edges.sort_by_key(|e| (e.from_bank, e.to_bank, e.entry_id));
        let start_banks: BTreeSet<u128> = edges.iter().map(|e| e.from_bank).collect();
        for start in start_banks {
            let mut visited = vec![start];
            let mut path = Vec::new();
            dfs(
                &edges,
                start,
                start,
                &mut visited,
                &mut path,
                window_days,
                max_hops,
                effective_through,
                &mut cycles,
            );
        }
    }
    cycles.into_iter().collect()
}

/// Directed valid-time REA relationship edge (`OWNS`/`CONTROLS`/`RELATED_TO`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelatedEdge {
    pub from: u128,
    pub to: u128,
    pub valid_from: DateDay,
    pub valid_until: Option<DateDay>,
}

/// Posting row for `naive_related_party_exposure`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelatedPostingRow {
    pub entry_id: u128,
    pub effective_day: DateDay,
    pub unit: u32,
    pub entity: String,
    pub referenced_nodes: Vec<u128>,
    pub debit_exposure: i128,
}

/// Independent brute-force BFS oracle for `graph.related_party_exposure` v2
/// (`procedures.toml`): returns sorted `(entry_id, unit, entity, debit_exposure)`
/// for every live posting referencing a node reachable from `roots` within
/// `max_depth` valid-time hops active on that posting's effective date.
#[must_use]
pub fn naive_related_party_exposure(
    roots: &[u128],
    edges: &[RelatedEdge],
    postings: &[RelatedPostingRow],
    max_depth: usize,
) -> Vec<(u128, u32, String, i128)> {
    let mut out: BTreeMap<(u128, u32, String), i128> = BTreeMap::new();
    for p in postings {
        let mut reached: BTreeSet<u128> = BTreeSet::new();
        let mut frontier: BTreeSet<u128> = roots.iter().copied().collect();
        for _depth in 0..max_depth {
            let mut next = BTreeSet::new();
            for e in edges {
                if e.valid_from <= p.effective_day
                    && e.valid_until.is_none_or(|u| p.effective_day < u)
                    && frontier.contains(&e.from)
                    && reached.insert(e.to)
                {
                    next.insert(e.to);
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        if p.referenced_nodes.iter().any(|n| reached.contains(n)) && p.debit_exposure > 0 {
            let slot = out
                .entry((p.entry_id, p.unit, p.entity.clone()))
                .or_insert(0);
            *slot = slot.saturating_add(p.debit_exposure);
        }
    }
    out.into_iter()
        .map(|((eid, u, ent), amt)| (eid, u, ent, amt))
        .collect()
}

/// Asset-account leg for `naive_shell_signature` (`graph.shell_signature` v2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellLegRow {
    pub entry_id: u128,
    pub account: u128,
    pub is_asset: bool,
    pub unit: u32,
    pub entity: String,
    pub is_debit: bool,
    pub amount: i128,
    pub has_document_citation: bool,
}

/// Independent naive oracle for `graph.shell_signature` v2 (`procedures.toml`):
/// flags `(account, unit, entity)` partitions on asset accounts with >= 2
/// distinct postings, zero supporting document citations, and exact pass-through
/// ratio `min(in, out) * 10_000 >= max(in, out) * min_passthrough_bps`.
#[must_use]
pub fn naive_shell_signature(
    legs: &[ShellLegRow],
    min_passthrough_bps: u32,
) -> Vec<(u128, u32, String, i128)> {
    #[derive(Default)]
    struct Acc {
        entries: BTreeSet<u128>,
        inflow: i128,
        outflow: i128,
        any_doc: bool,
    }
    let mut parts: BTreeMap<(u128, u32, String), Acc> = BTreeMap::new();
    for l in legs {
        if !l.is_asset || l.amount <= 0 {
            continue;
        }
        let acc = parts
            .entry((l.account, l.unit, l.entity.clone()))
            .or_default();
        acc.entries.insert(l.entry_id);
        if l.has_document_citation {
            acc.any_doc = true;
        }
        if l.is_debit {
            acc.inflow = acc.inflow.saturating_add(l.amount);
        } else {
            acc.outflow = acc.outflow.saturating_add(l.amount);
        }
    }
    let ten_k = crate::Int::from_i128(10_000);
    let min_bps = crate::Int::from_i128(i128::from(min_passthrough_bps));
    let mut out = Vec::new();
    for ((acct, unit, ent), acc) in parts {
        if acc.entries.len() < 2 || acc.any_doc {
            continue;
        }
        let hi = acc.inflow.max(acc.outflow);
        let lo = acc.inflow.min(acc.outflow);
        if hi <= 0 || lo <= 0 {
            continue;
        }
        let lhs = crate::Int::from_i128(lo).mul(&ten_k);
        let rhs = crate::Int::from_i128(hi).mul(&min_bps);
        if lhs >= rhs {
            let (q, _) = lhs.div_rem(&crate::Int::from_i128(hi)).expect("hi > 0");
            out.push((acct, unit, ent, q.to_i128().unwrap_or(10_000)));
        }
    }
    out
}

/// Movement kind for `naive_ponzi_motif` (`graph.ponzi_motif` v1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PonziMovementKind {
    Subscription,
    Redemption,
    OperatingInflow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PonziMovement {
    pub entry_id: u128,
    pub effective_day: DateDay,
    pub unit: u32,
    pub party: Option<u128>,
    pub amount: i128,
    pub kind: PonziMovementKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NaivePonziWindowFinding {
    pub unit: u32,
    pub window_index: i64,
    pub new_money: i128,
    pub redemptions: i128,
    pub operating_in: i128,
    pub coverage_bps: i128,
    pub high_severity: bool,
}

/// Independent naive oracle for `graph.ponzi_motif` v1 (`procedures.toml`).
#[must_use]
pub fn naive_ponzi_motif(
    movements: &[PonziMovement],
    window_days: i32,
    min_coverage_bps: u32,
) -> Vec<NaivePonziWindowFinding> {
    if window_days < 1 || min_coverage_bps < 1 {
        return Vec::new();
    }
    let mut by_unit: BTreeMap<u32, Vec<&PonziMovement>> = BTreeMap::new();
    for m in movements {
        if m.amount > 0 {
            by_unit.entry(m.unit).or_default().push(m);
        }
    }
    let ten_k = crate::Int::from_i128(10_000);
    let min_bps = crate::Int::from_i128(i128::from(min_coverage_bps));
    let mut out = Vec::new();

    for (unit, list) in by_unit {
        let Some(first_sub_day) = list
            .iter()
            .filter(|m| m.kind == PonziMovementKind::Subscription && m.party.is_some())
            .map(|m| m.effective_day.0)
            .min()
        else {
            continue;
        };
        let win_of =
            |d: i32| -> i64 { i64::from(d - first_sub_day).div_euclid(i64::from(window_days)) };
        let mut cohort_of: BTreeMap<u128, i64> = BTreeMap::new();
        for m in &list {
            if m.kind == PonziMovementKind::Subscription
                && let Some(p) = m.party
            {
                let w = win_of(m.effective_day.0);
                cohort_of
                    .entry(p)
                    .and_modify(|cur| *cur = (*cur).min(w))
                    .or_insert(w);
            }
        }
        let mut windows: BTreeMap<i64, (i128, i128, i128)> = BTreeMap::new();
        for m in &list {
            let w = win_of(m.effective_day.0);
            let slot = windows.entry(w).or_default();
            match m.kind {
                PonziMovementKind::Subscription => {
                    if let Some(p) = m.party
                        && cohort_of.get(&p) == Some(&w)
                    {
                        slot.0 = slot.0.saturating_add(m.amount);
                    }
                }
                PonziMovementKind::Redemption => {
                    if let Some(p) = m.party
                        && cohort_of.get(&p).is_some_and(|&c| c < w)
                    {
                        slot.1 = slot.1.saturating_add(m.amount);
                    }
                }
                PonziMovementKind::OperatingInflow => {
                    slot.2 = slot.2.saturating_add(m.amount);
                }
            }
        }
        for (w, (new_money, redemptions, operating_in)) in windows {
            if redemptions <= 0 {
                continue;
            }
            let lhs = crate::Int::from_i128(new_money).mul(&ten_k);
            let rhs = crate::Int::from_i128(redemptions).mul(&min_bps);
            if lhs >= rhs {
                let (q, _) = lhs
                    .div_rem(&crate::Int::from_i128(redemptions))
                    .expect("redemptions > 0");
                out.push(NaivePonziWindowFinding {
                    unit,
                    window_index: w,
                    new_money,
                    redemptions,
                    operating_in,
                    coverage_bps: q.to_i128().unwrap_or(i128::MAX),
                    high_severity: operating_in < redemptions,
                });
            }
        }
    }
    out
}

/// Balance-sheet leg for `naive_solvency_balance_sheet`
/// (`solvency.balance_sheet_test` v3 in `registries/procedures.toml`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceSheetLeg {
    pub unit: u32,
    pub effective_day: DateDay,
    pub is_asset: bool,
    pub is_liability: bool,
    pub is_debit: bool,
    pub mantissa: i128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NaiveBalanceSheetSolvency {
    pub unit: u32,
    pub net_assets: i128,
    pub adjusted_assets: i128,
    pub net_liabilities: i128,
    pub deficit: i128,
    pub insolvent: bool,
}

/// Independent naive oracle for `solvency.balance_sheet_test` v3
/// (`procedures.toml`): signed contra-account netting, haircut applied once to
/// positive net assets only (the assets left after it are truncated toward
/// zero in exact wide arithmetic, so a fraction of a cent is never counted as
/// an asset; negative bases preserved).
#[must_use]
pub fn naive_solvency_balance_sheet(
    legs: &[BalanceSheetLeg],
    effective_through: Option<DateDay>,
    fair_value_haircut_bps: u32,
) -> Vec<NaiveBalanceSheetSolvency> {
    let mut by_unit: BTreeMap<u32, (crate::Int, crate::Int)> = BTreeMap::new();
    for l in legs {
        if let Some(cut) = effective_through
            && l.effective_day > cut
        {
            continue;
        }
        let slot = by_unit
            .entry(l.unit)
            .or_insert_with(|| (crate::Int::zero(), crate::Int::zero()));
        let mag = crate::Int::from_i128(l.mantissa);
        if l.is_asset {
            if l.is_debit {
                slot.0 = slot.0.add(&mag);
            } else {
                slot.0 = slot.0.sub(&mag);
            }
        } else if l.is_liability {
            if l.is_debit {
                slot.1 = slot.1.sub(&mag);
            } else {
                slot.1 = slot.1.add(&mag);
            }
        }
    }
    let kept_bps = crate::Int::from_i128(i128::from(10_000 - fair_value_haircut_bps.min(10_000)));
    let ten_k = crate::Int::from_i128(10_000);
    let mut out = Vec::new();
    for (unit, (assets_i, liab_i)) in by_unit {
        let net_assets = assets_i.to_i128().unwrap_or(0);
        let net_liabilities = liab_i.to_i128().unwrap_or(0);
        let adjusted_i = if net_assets > 0 {
            let (kept, _) = assets_i.mul(&kept_bps).div_rem(&ten_k).expect("10_000 > 0");
            kept
        } else {
            assets_i
        };
        let adjusted_assets = adjusted_i.to_i128().unwrap_or(0);
        let deficit = liab_i.sub(&adjusted_i).to_i128().unwrap_or(0);
        out.push(NaiveBalanceSheetSolvency {
            unit,
            net_assets,
            adjusted_assets,
            net_liabilities,
            deficit,
            insolvent: deficit > 0,
        });
    }
    out
}

/// Scheduled cash-flow event for `naive_solvency_cash_flow`
/// (`solvency.cash_flow_test` v7 in `registries/procedures.toml`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashFlowEvent {
    pub unit: u32,
    pub entity: String,
    pub day: DateDay,
    pub is_inflow: bool,
    pub amount: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NaiveCashFlowSolvency {
    pub unit: u32,
    pub entity: String,
    pub starting_cash: i128,
    pub peak_funding_gap: i128,
    pub shortfall: bool,
}

/// Independent naive oracle for `solvency.cash_flow_test` v7 (`procedures.toml`):
/// nets cash-role accounts per `(unit, entity)` and floors at zero once, then
/// computes exact peak funding gap across `[as_of, as_of + horizon_days]` under
/// `same_day_order == 1` (outflows before same-day receipts) or `2` (end-of-day netting).
#[must_use]
pub fn naive_solvency_cash_flow(
    cash_accounts: &[(u32, String, i128)],
    events: &[CashFlowEvent],
    as_of: DateDay,
    horizon_days: i32,
    same_day_order: u8,
) -> Vec<NaiveCashFlowSolvency> {
    let end_day = as_of.0.saturating_add(horizon_days.max(1));
    let mut cash_by_scope: BTreeMap<(u32, String), i128> = BTreeMap::new();
    for (unit, ent, bal) in cash_accounts {
        let slot = cash_by_scope.entry((*unit, ent.clone())).or_insert(0);
        *slot = slot.saturating_add(*bal);
    }
    let mut ev_by_scope: BTreeMap<(u32, String), BTreeMap<i32, (i128, i128)>> = BTreeMap::new();
    for ev in events {
        if ev.day.0 < as_of.0 || ev.day.0 > end_day || ev.amount <= 0 {
            continue;
        }
        cash_by_scope
            .entry((ev.unit, ev.entity.clone()))
            .or_insert(0);
        let day_slot = ev_by_scope
            .entry((ev.unit, ev.entity.clone()))
            .or_default()
            .entry(ev.day.0)
            .or_insert((0, 0));
        if ev.is_inflow {
            day_slot.0 = day_slot.0.saturating_add(ev.amount);
        } else {
            day_slot.1 = day_slot.1.saturating_add(ev.amount);
        }
    }

    let mut out = Vec::new();
    for ((unit, entity), raw_cash) in cash_by_scope {
        let starting_cash = raw_cash.max(0);
        let mut running = starting_cash;
        let mut peak_gap = 0i128;
        if let Some(days) = ev_by_scope.get(&(unit, entity.clone())) {
            for (&_day, &(inflows, outflows)) in days {
                if same_day_order == 2 {
                    running = running.saturating_add(inflows).saturating_sub(outflows);
                    if running < 0 {
                        peak_gap = peak_gap.max(-running);
                    }
                } else {
                    running = running.saturating_sub(outflows);
                    if running < 0 {
                        peak_gap = peak_gap.max(-running);
                    }
                    running = running.saturating_add(inflows);
                }
            }
        }
        out.push(NaiveCashFlowSolvency {
            unit,
            entity,
            starting_cash,
            peak_funding_gap: peak_gap,
            shortfall: peak_gap > 0,
        });
    }
    out
}

/// Creditor transfer input for `naive_lookback_preferences`
/// (`lookback.preferences` v4, 11 U.S.C. §547(b)–(c)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreferenceTransfer {
    pub entry_id: u128,
    pub creditor: u128,
    pub unit: u32,
    pub entity: String,
    pub transfer_day: DateDay,
    pub invoice_day: Option<DateDay>,
    pub amount: i128,
}

/// Subsequent new-value advance under 11 U.S.C. §547(c)(4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewValueAdvance {
    pub creditor: u128,
    pub unit: u32,
    pub entity: String,
    pub advance_day: DateDay,
    pub unpaid_amount: i128,
}

/// Independent naive oracle for `lookback.preferences` v4 (`procedures.toml`):
/// returns `(creditor, unit, entity, gross_in_window, net_preference_exposure)`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn naive_lookback_preferences(
    transfers: &[PreferenceTransfer],
    new_values: &[NewValueAdvance],
    baseline_days_to_pay: &BTreeMap<(u128, u32, String), i64>,
    insiders: &BTreeSet<u128>,
    petition_day: DateDay,
    window_days: u32,
    insider_window_days: u32,
    ordinary_course_tolerance_days: i64,
    contemporaneous_days: i64,
) -> Vec<(u128, u32, String, i128, i128)> {
    let mut by_cred: BTreeMap<(u128, u32, String), Vec<&PreferenceTransfer>> = BTreeMap::new();
    for t in transfers {
        if t.amount <= 0 || t.transfer_day > petition_day {
            continue;
        }
        let age = i64::from(petition_day.0) - i64::from(t.transfer_day.0);
        let limit = if insiders.contains(&t.creditor) {
            i64::from(insider_window_days)
        } else {
            i64::from(window_days)
        };
        if age >= 0 && age <= limit {
            by_cred
                .entry((t.creditor, t.unit, t.entity.clone()))
                .or_default()
                .push(t);
        }
    }

    let mut nv_by_cred: BTreeMap<(u128, u32, String), Vec<&NewValueAdvance>> = BTreeMap::new();
    for nv in new_values {
        if nv.unpaid_amount > 0 && nv.advance_day <= petition_day {
            nv_by_cred
                .entry((nv.creditor, nv.unit, nv.entity.clone()))
                .or_default()
                .push(nv);
        }
    }

    let mut out = Vec::new();
    for (key, list) in by_cred {
        let mut gross = 0i128;
        let mut timeline: Vec<(i32, u8, u128, i128)> = Vec::new();
        for t in list {
            gross = gross.saturating_add(t.amount);
            let mut defended = false;
            if let Some(inv_day) = t.invoice_day {
                let dtp = i64::from(t.transfer_day.0) - i64::from(inv_day.0);
                // 547(c)(1) contemporaneous exchange.
                if dtp >= 0 && dtp <= contemporaneous_days {
                    defended = true;
                }
                // 547(c)(2) ordinary course of business.
                if !defended
                    && let Some(&base_dtp) = baseline_days_to_pay.get(&key)
                    && (dtp - base_dtp).abs() <= ordinary_course_tolerance_days
                {
                    defended = true;
                }
            }
            if !defended {
                timeline.push((t.transfer_day.0, 0, t.entry_id, t.amount));
            }
        }
        if let Some(nvs) = nv_by_cred.get(&key) {
            for (idx, nv) in nvs.iter().enumerate() {
                timeline.push((nv.advance_day.0, 1, idx as u128, nv.unpaid_amount));
            }
        }
        // Chronological 547(c)(4) subsequent-new-value netting: transfers before
        // same-day new value; new value cannot create a negative exposure carry.
        timeline.sort();
        let mut exposure = 0i128;
        for (_, kind, _, amt) in timeline {
            if kind == 0 {
                exposure = exposure.saturating_add(amt);
            } else {
                exposure = exposure.saturating_sub(amt).max(0);
            }
        }
        out.push((key.0, key.1, key.2, gross, exposure));
    }
    out
}

/// Outflow input for `naive_lookback_fraudulent_transfer`
/// (`lookback.fraudulent_transfer` v2, 11 U.S.C. §548 & UVTA §9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FraudulentOutflow {
    pub entry_id: u128,
    pub day: DateDay,
    pub amount: i128,
    pub is_insider: bool,
    pub book_insolvent_on_day: bool,
    pub has_corroborated_rev: bool,
    pub is_manual_or_round: bool,
}

/// Independent naive oracle for `lookback.fraudulent_transfer` v2
/// (`procedures.toml`): returns `(entry_id, within_548, badge_count)` for every
/// outflow within `uvta_days` carrying at least one badge of fraud.
#[must_use]
pub fn naive_lookback_fraudulent_transfer(
    outflows: &[FraudulentOutflow],
    petition_day: DateDay,
    section_548_days: u32,
    uvta_days: u32,
) -> Vec<(u128, bool, u8)> {
    let mut out = Vec::new();
    for o in outflows {
        if o.amount <= 0 || o.day > petition_day {
            continue;
        }
        let age = i64::from(petition_day.0) - i64::from(o.day.0);
        if age < 0 || age > i64::from(uvta_days) {
            continue;
        }
        let mut badges = 0u8;
        if o.is_insider {
            badges += 1;
        }
        if o.book_insolvent_on_day {
            badges += 1;
        }
        if !o.has_corroborated_rev {
            badges += 1;
        }
        if o.is_manual_or_round {
            badges += 1;
        }
        if badges > 0 {
            out.push((o.entry_id, age <= i64::from(section_548_days), badges));
        }
    }
    out.sort_by_key(|&(id, _, _)| id);
    out
}

/// Investor cash/principal flow for `naive_ponzi_net_investment`
/// (`ponzi.net_investment` v5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvestorFlow {
    pub investor: u128,
    pub unit: u32,
    pub day: DateDay,
    pub cash_in: i128,
    pub cash_out: i128,
    pub transfer_in: i128,
    pub transfer_out: i128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NaiveInvestorScheduleRow {
    pub unit: u32,
    pub investor: u128,
    pub cash_in: i128,
    pub cash_out: i128,
    pub transfer_in: i128,
    pub transfer_out: i128,
    pub net_equity: i128,
    pub cohort: i64,
}

/// Independent naive oracle for `ponzi.net_investment` v5 (`procedures.toml`).
#[must_use]
pub fn naive_ponzi_net_investment(
    flows: &[InvestorFlow],
    cohort_window_days: i32,
) -> Vec<NaiveInvestorScheduleRow> {
    let width = i64::from(cohort_window_days.max(1));
    let mut by_unit: BTreeMap<u32, Vec<&InvestorFlow>> = BTreeMap::new();
    for f in flows {
        by_unit.entry(f.unit).or_default().push(f);
    }
    let mut out = Vec::new();
    for (unit, list) in by_unit {
        let Some(earliest_in) = list
            .iter()
            .filter(|f| f.cash_in > 0 || f.transfer_in > 0)
            .map(|f| f.day.0)
            .min()
        else {
            continue;
        };
        let mut per_inv: BTreeMap<u128, (i128, i128, i128, i128, Option<i32>)> = BTreeMap::new();
        for f in list {
            let slot = per_inv.entry(f.investor).or_insert((0, 0, 0, 0, None));
            slot.0 = slot.0.saturating_add(f.cash_in);
            slot.1 = slot.1.saturating_add(f.cash_out);
            slot.2 = slot.2.saturating_add(f.transfer_in);
            slot.3 = slot.3.saturating_add(f.transfer_out);
            if f.cash_in > 0 || f.transfer_in > 0 {
                slot.4 = Some(slot.4.map_or(f.day.0, |prev| prev.min(f.day.0)));
            }
        }
        for (investor, (ci, co, ti, to, first_in)) in per_inv {
            let net_equity = ci.saturating_add(ti).saturating_sub(co).saturating_sub(to);
            let cohort = first_in.map_or(0, |d| i64::from(d - earliest_in).div_euclid(width));
            out.push(NaiveInvestorScheduleRow {
                unit,
                investor,
                cash_in: ci,
                cash_out: co,
                transfer_in: ti,
                transfer_out: to,
                net_equity,
                cohort,
            });
        }
    }
    out
}

/// Independent naive oracle for `distribution.pro_rata` v4 (`procedures.toml`):
/// allocates `pool` across net-loser claims `(investor_id, net_loss > 0)` under
/// exact Hamilton LargestRemainder (ties broken by smallest `investor_id`).
#[must_use]
pub fn naive_distribution_pro_rata(
    claims: &[(u128, i128)],
    distributable_pool: i128,
) -> Vec<(u128, i128)> {
    let losers: Vec<(u128, i128)> = claims.iter().copied().filter(|&(_, l)| l > 0).collect();
    if losers.is_empty() || distributable_pool <= 0 {
        return Vec::new();
    }
    let total_loss: i128 = losers.iter().map(|&(_, l)| l).sum();
    let pool = distributable_pool.min(total_loss);
    let pool_i = crate::Int::from_i128(pool);
    let den_i = crate::Int::from_i128(total_loss);

    let mut rows: Vec<(u128, i128, crate::Int)> = losers
        .iter()
        .map(|&(id, loss)| {
            let num = pool_i.mul(&crate::Int::from_i128(loss));
            let (q, r) = num.div_rem(&den_i).expect("total_loss > 0");
            (id, q.to_i128().unwrap_or(0), r)
        })
        .collect();
    let allocated: i128 = rows.iter().map(|&(_, q, _)| q).sum();
    let mut leftover = (pool - allocated) as usize;
    let mut order: Vec<usize> = (0..rows.len()).collect();
    order.sort_by(|&a, &b| {
        rows[b]
            .2
            .cmp(&rows[a].2)
            .then_with(|| rows[a].0.cmp(&rows[b].0))
    });
    for idx in order {
        if leftover == 0 {
            break;
        }
        rows[idx].1 += 1;
        leftover -= 1;
    }
    rows.sort_by_key(|&(id, _, _)| id);
    rows.into_iter().map(|(id, amt, _)| (id, amt)).collect()
}

/// Independent naive oracle for `distribution.rising_tide` v4 (`procedures.toml`):
/// equalizes cumulative recovery `(cash_out + dist_i) / cash_in` across
/// net-loser investors `(investor_id, cash_in, cash_out)` under exact rational
/// water-level search and Hamilton LargestRemainder.
#[must_use]
pub fn naive_distribution_rising_tide(
    investors: &[(u128, i128, i128)],
    distributable_pool: i128,
) -> Vec<(u128, i128)> {
    let mut losers: Vec<(u128, i128, i128)> = investors
        .iter()
        .copied()
        .filter(|&(_, ci, co)| ci > 0 && co >= 0 && ci > co)
        .collect();
    if losers.is_empty() || distributable_pool <= 0 {
        return Vec::new();
    }
    let total_loss: i128 = losers.iter().map(|&(_, ci, co)| ci - co).sum();
    let pool = distributable_pool.min(total_loss);
    if pool == total_loss {
        losers.sort_by_key(|&(id, _, _)| id);
        return losers
            .into_iter()
            .map(|(id, ci, co)| (id, ci - co))
            .collect();
    }

    // Sort by prior recovery ratio `co / ci` ascending using exact wide cross-multiplication.
    losers.sort_by(|a, b| {
        let lhs = crate::Int::from_i128(a.2).mul(&crate::Int::from_i128(b.1));
        let rhs = crate::Int::from_i128(b.2).mul(&crate::Int::from_i128(a.1));
        lhs.cmp(&rhs).then_with(|| a.0.cmp(&b.0))
    });

    // Find exact active prefix `0..active_len` whose water level W = (pool + sum co) / (sum ci)
    // satisfies `co_k / ci_k < W` for all `k < active_len` and `W <= co_k / ci_k` for `k >= active_len`.
    let mut active_len = 0usize;
    let mut sum_ci = crate::Int::zero();
    let mut sum_co = crate::Int::zero();
    let pool_i = crate::Int::from_i128(pool);
    for (idx, &(_, ci, co)) in losers.iter().enumerate() {
        let cand_ci = sum_ci.add(&crate::Int::from_i128(ci));
        let cand_co = sum_co.add(&crate::Int::from_i128(co));
        let w_num = pool_i.add(&cand_co);
        // Check if this investor's prior ratio `co / ci` is strictly below water level `w_num / cand_ci`:
        // `co * cand_ci < w_num * ci`.
        let inv_lhs = crate::Int::from_i128(co).mul(&cand_ci);
        let inv_rhs = w_num.mul(&crate::Int::from_i128(ci));
        if idx == 0 || inv_lhs < inv_rhs {
            sum_ci = cand_ci;
            sum_co = cand_co;
            active_len = idx + 1;
        } else {
            break;
        }
    }

    let w_num = pool_i.add(&sum_co);
    let w_den = sum_ci;
    let mut allocs: Vec<(u128, i128, crate::Int)> = Vec::with_capacity(losers.len());
    for &(id, ci, co) in &losers[..active_len] {
        // Exact rational entitlement: `(w_num * ci - co * w_den) / w_den`.
        let num = w_num
            .mul(&crate::Int::from_i128(ci))
            .sub(&crate::Int::from_i128(co).mul(&w_den));
        let (q, r) = num.div_rem(&w_den).expect("w_den > 0");
        allocs.push((id, q.to_i128().unwrap_or(0), r));
    }
    let allocated: i128 = allocs.iter().map(|&(_, q, _)| q).sum();
    let mut leftover = (pool - allocated) as usize;
    let mut order: Vec<usize> = (0..allocs.len()).collect();
    order.sort_by(|&a, &b| {
        allocs[b]
            .2
            .cmp(&allocs[a].2)
            .then_with(|| allocs[a].0.cmp(&allocs[b].0))
    });
    for idx in order {
        if leftover == 0 {
            break;
        }
        allocs[idx].1 += 1;
        leftover -= 1;
    }
    for &(id, _, _) in &losers[active_len..] {
        allocs.push((id, 0, crate::Int::zero()));
    }
    allocs.sort_by_key(|&(id, _, _)| id);
    allocs.into_iter().map(|(id, amt, _)| (id, amt)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(index: usize, day: u8, debit: &str, credit: &str, unit: u32, mantissa: i128) -> Row {
        Row {
            index,
            date: DateDay::from_ymd(2026, 1, day).unwrap(),
            document_date: None,
            period: "FY2026-P01".into(),
            period_start: Some(DateDay::from_ymd(2026, 1, 1).unwrap()),
            period_end: DateDay::from_ymd(2026, 2, 1).unwrap(),
            legs: vec![
                Leg {
                    account: debit.into(),
                    debit: true,
                    unit,
                    scale: 2,
                    mantissa,
                },
                Leg {
                    account: credit.into(),
                    debit: false,
                    unit,
                    scale: 2,
                    mantissa,
                },
            ],
            preparer: "P1".into(),
            approvers: Vec::new(),
            description_chars: Some(12),
            external_ids: Vec::new(),
            recorded_after_close: false,
            reverses: None,
            replaces: None,
        }
    }

    #[test]
    fn naive_oracle_handles_intraday_order_overdraft_and_unit_scoped_structuring() {
        // Same-day deposit (row 1) then withdrawal (row 2) on account 1020.
        let rows = vec![
            row(0, 2, "1020", "4000", 840, 100_000),
            row(1, 9, "1020", "4000", 840, 50_000),
            row(2, 9, "6000", "1020", 840, 60_000),
        ];
        let claim = DateDay::from_ymd(2026, 1, 31).unwrap();
        assert_eq!(
            trace_with_order(
                &rows,
                "1020",
                1,
                claim,
                TraceLaw::Lifo,
                IntradayOrder::StatementOrdinal
            )
            .0,
            0
        );
        assert_eq!(
            trace_with_order(
                &rows,
                "1020",
                1,
                claim,
                TraceLaw::Lifo,
                IntradayOrder::WithdrawalsFirst
            )
            .0,
            50_000
        );

        // Multi-unit structuring: 3 USD (840) transfers and 3 JPY (392) transfers.
        let s_rows = vec![
            row(0, 10, "1000", "4000", 840, 900_000),
            row(1, 11, "1000", "4000", 840, 910_000),
            row(2, 12, "1000", "4000", 840, 920_000),
            row(3, 10, "1000", "4000", 392, 900_000),
            row(4, 11, "1000", "4000", 392, 910_000),
            row(5, 12, "1000", "4000", 392, 920_000),
        ];
        assert_eq!(
            structuring_for_unit(&s_rows, Some(840), 1_000_000, 800_000, 7, 3),
            vec![("4000".into(), "1000".into(), vec![0, 1, 2])]
        );
        assert_eq!(
            structuring_for_unit(&s_rows, Some(392), 1_000_000, 800_000, 7, 3),
            vec![("4000".into(), "1000".into(), vec![3, 4, 5])]
        );
    }

    #[test]
    fn network_libr_and_pro_rata_oracles_handle_commingled_multi_hop_transfers() {
        let rows = vec![
            row(0, 1, "1000", "3000", 840, 10_000), // clean in 1000
            row(1, 2, "1000", "4000", 840, 10_000), // tainted source in 1000 (pool = 20_000)
            row(2, 3, "1010", "1000", 840, 10_000), // transfer 10_000 from 1000 -> 1010
            row(3, 4, "6000", "1000", 840, 5_000),  // spend 5_000 from 1000
        ];
        let claim = DateDay::from_ymd(2026, 1, 31).unwrap();
        let assets = ["1000", "1010"];
        // Under LIBR, 5_000 remains in 1000 and up to 10_000 could have moved to 1010,
        // so total held is capped at traceable = 10_000 (5_000 in 1000 + 5_000 in 1010).
        assert_eq!(
            network_libr_min_cut(&rows, &assets, "1000", 1, claim),
            10_000
        );
        // Under Pro-Rata, 50% of 1000's 10_000 transfer to 1010 is tainted (5_000 in 1010),
        // and of the remaining 5_000 in 1000 after 5_000 is spent, 50% is tainted (2_500 in 1000).
        let pr = network_pro_rata_held(&rows, &assets, "1000", 1, claim);
        assert_eq!(pr.get("1000").copied().unwrap_or(0), 2_500);
        assert_eq!(pr.get("1010").copied().unwrap_or(0), 5_000);
    }

    #[test]
    fn pro_rata_oracle_uses_hamilton_largest_remainder_and_tie_breaks_to_tainted() {
        let claim = DateDay::from_ymd(2026, 1, 31).unwrap();
        // Matches fa-lantern's `named_laws_keep_their_distinct_consumption_orders`:
        // opening clean 3, tainted deposit 10, withdrawal 5 -> 50/13 = 3 + 11/13 (t_out = 4, not 3),
        // clean deposit 4, withdrawal 6 from 6 tainted / 6 clean -> t_out = 3, remaining = 3.
        let rows = vec![
            row(0, 1, "1000", "3000", 840, 3),
            row(1, 2, "1000", "4000", 840, 10),
            row(2, 3, "6000", "1000", 840, 5),
            row(3, 4, "1000", "3000", 840, 4),
            row(4, 5, "6000", "1000", 840, 6),
        ];
        let (traced, carriers) = trace(&rows, "1000", 1, claim, TraceLaw::ProRata);
        assert_eq!(traced, 3);
        assert_eq!(carriers, vec![2, 4]);

        // Exact half-tie (5 tainted, 5 clean, withdrawal 1): Hamilton tie breaks to index 0 (tainted).
        let tie_rows = vec![
            row(0, 1, "1000", "3000", 840, 5),
            row(1, 2, "1000", "4000", 840, 5),
            row(2, 3, "6000", "1000", 840, 1),
        ];
        let (tie_traced, tie_carriers) = trace(&tie_rows, "1000", 1, claim, TraceLaw::ProRata);
        assert_eq!(tie_traced, 4);
        assert_eq!(tie_carriers, vec![2]);
    }

    #[test]
    fn wide_stringer_chi_square_rsf_and_quantile_edges_do_not_overflow_or_panic() {
        // 5 taints with bv = 10^9 makes common_den = 10^49 > i128::MAX; Int div_rem succeeds.
        let pairs = vec![
            (1_000_000_000, 900_000_000),
            (1_000_000_001, 900_000_001),
            (1_000_000_002, 900_000_002),
            (1_000_000_003, 900_000_003),
            (1_000_000_004, 900_000_004),
        ];
        let bound = naive_stringer_bound_mantissa(2_000_000_000, 9_500, &pairs);
        assert!(bound > 0);

        // Large population chi-square would overflow i128 without Int limbs.
        let chi = naive_chi_square_table_1e6(&[10_000_000, 0], &[500_000_000, 500_000_000]);
        assert_eq!(chi, 10_000_000_000_000);

        // min_subset_size < 2 with a 1-item group must not index-panic.
        let single = vec![row(0, 1, "1000", "4000", 840, 10_000)];
        assert!(relative_size_factor_by_account(&single, 1, 10_000).is_empty());

        // Empty clean scores must not panic even at alpha_bps = 10_000.
        assert_eq!(naive_split_conformal_quantile(&[], 10_000), (1, i128::MAX));

        // Mismatched-unit two-leg row is not treated as a transfer.
        let mut mismatched = row(0, 1, "1000", "1010", 840, 10_000);
        mismatched.legs[1].unit = 978;
        assert!(round_trips(&[mismatched], 7, &|_| true).is_empty());
    }
}
