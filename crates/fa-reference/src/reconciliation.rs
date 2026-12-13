//! Independent naive reference oracle for Teller bank/subledger reconciliation
//! and three-way matching (plan §15.9, §12.5, §16.2; bead `fa-2ek`).
//!
//! Uses only `std`, `fa_time::DateDay`, and `crate::Int` limb arithmetic.

use std::collections::BTreeSet;

use fa_time::DateDay;

use crate::Int;

/// Reference bank statement line (signed cash delta: inflow `> 0`, outflow `< 0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefBankLine {
    pub line_id: [u8; 32],
    pub booking_date: DateDay,
    pub signed_mantissa: i128,
    pub reference: String,
}

/// Reference book cash entry candidate (signed cash delta: debit to Cash `> 0`, credit to Cash `< 0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefBookEntry {
    pub entry_ordinal: u64,
    pub effective_date: DateDay,
    pub signed_mantissa: i128,
    pub reference: String,
}

/// Naive pinned-fallback matcher: an exact signed amount,
/// `|booking_date - effective_date| <= max_date_window_days`, and exact
/// trimmed case-insensitive reference equality (when `bank.reference` is
/// non-empty), breaking ties deterministically by lowest `entry_ordinal`.
#[must_use]
pub fn naive_fallback_match(
    bank_lines: &[RefBankLine],
    book_entries: &[RefBookEntry],
    max_date_window_days: i32,
) -> Vec<([u8; 32], Option<u64>)> {
    let mut consumed_ordinals = BTreeSet::new();
    let mut results = Vec::with_capacity(bank_lines.len());

    for line in bank_lines {
        let bank_ref = line.reference.trim().to_ascii_lowercase();
        let mut best_ordinal: Option<u64> = None;

        for entry in book_entries {
            if consumed_ordinals.contains(&entry.entry_ordinal) {
                continue;
            }
            if entry.signed_mantissa != line.signed_mantissa {
                continue;
            }
            let day_delta =
                i64::from(line.booking_date.0).abs_diff(i64::from(entry.effective_date.0));
            if max_date_window_days < 0
                || day_delta > u64::try_from(max_date_window_days).unwrap_or(0)
            {
                continue;
            }
            let entry_ref = entry.reference.trim().to_ascii_lowercase();
            if !bank_ref.is_empty() && bank_ref != entry_ref {
                continue;
            }
            match best_ordinal {
                None => best_ordinal = Some(entry.entry_ordinal),
                Some(prev) if entry.entry_ordinal < prev => {
                    best_ordinal = Some(entry.entry_ordinal);
                }
                _ => {}
            }
        }

        if let Some(ord) = best_ordinal {
            consumed_ordinals.insert(ord);
        }
        results.push((line.line_id, best_ordinal));
    }

    results
}

/// Independent reference fold of a bank reconciliation register using `Int` limb arithmetic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefReconciliationFold {
    pub matched_pairs: Vec<([u8; 32], u64)>,
    pub unmatched_bank_ids: Vec<[u8; 32]>,
    pub outstanding_book_ordinals: Vec<u64>,
    pub adjusted_book_balance: i128,
    pub ties_to_statement: bool,
}

#[must_use]
pub fn naive_reconciliation_fold(
    book_closing: i128,
    statement_closing: i128,
    bank_lines: &[RefBankLine],
    book_entries: &[RefBookEntry],
    matches: &[([u8; 32], Option<u64>)],
) -> RefReconciliationFold {
    let mut matched_bank = BTreeSet::new();
    let mut matched_book = BTreeSet::new();
    let mut matched_pairs = Vec::new();

    for (line_id, maybe_ord) in matches {
        if let Some(ord) = maybe_ord {
            matched_bank.insert(*line_id);
            matched_book.insert(*ord);
            matched_pairs.push((*line_id, *ord));
        }
    }

    let mut unmatched_bank_ids = Vec::new();
    let mut unmatched_bank_sum = Int::from_i128(0);
    for line in bank_lines {
        if !matched_bank.contains(&line.line_id) {
            unmatched_bank_ids.push(line.line_id);
            unmatched_bank_sum = unmatched_bank_sum.add(&Int::from_i128(line.signed_mantissa));
        }
    }

    let mut outstanding_book_ordinals = Vec::new();
    let mut outstanding_book_sum = Int::from_i128(0);
    for entry in book_entries {
        if !matched_book.contains(&entry.entry_ordinal) {
            outstanding_book_ordinals.push(entry.entry_ordinal);
            outstanding_book_sum = outstanding_book_sum.add(&Int::from_i128(entry.signed_mantissa));
        }
    }

    // Standard reconciliation bridge:
    // statement_closing = book_closing - outstanding_book + unmatched_bank
    let adjusted = Int::from_i128(book_closing)
        .sub(&outstanding_book_sum)
        .add(&unmatched_bank_sum);
    let adjusted_i128 = adjusted.to_i128().unwrap_or(0);
    let ties = adjusted == Int::from_i128(statement_closing);

    RefReconciliationFold {
        matched_pairs,
        unmatched_bank_ids,
        outstanding_book_ordinals,
        adjusted_book_balance: adjusted_i128,
        ties_to_statement: ties,
    }
}

/// Independent naive three-way match (`PO <-> Receipt <-> Invoice`) oracle using `Int` limb arithmetic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefThreeWayVerdict {
    Matched,
    QuantityVariance {
        po_qty: i128,
        receipt_qty: i128,
        invoice_qty: i128,
    },
    PriceVariance {
        po_unit_price: i128,
        invoice_unit_price: i128,
    },
    ExtensionMismatch {
        expected_total: i128,
        invoice_total: i128,
    },
}

#[must_use]
pub fn naive_three_way_match(
    po_qty: i128,
    po_unit_price: i128,
    receipt_qty: i128,
    invoice_qty: i128,
    invoice_unit_price: i128,
    invoice_total: i128,
) -> RefThreeWayVerdict {
    if po_qty != receipt_qty || receipt_qty != invoice_qty {
        return RefThreeWayVerdict::QuantityVariance {
            po_qty,
            receipt_qty,
            invoice_qty,
        };
    }
    if po_unit_price != invoice_unit_price {
        return RefThreeWayVerdict::PriceVariance {
            po_unit_price,
            invoice_unit_price,
        };
    }
    let expected_int = Int::from_i128(invoice_qty).mul(&Int::from_i128(invoice_unit_price));
    if expected_int != Int::from_i128(invoice_total) {
        return RefThreeWayVerdict::ExtensionMismatch {
            expected_total: expected_int.to_i128().unwrap_or(0),
            invoice_total,
        };
    }
    RefThreeWayVerdict::Matched
}

/// A maximum-cardinality assignment can contain both compulsory and
/// interchangeable edges. This reference check makes no optimality claim
/// for Teller's ordered, lowest-ordinal fallback. Bit i*n+j admits line i
/// and leg j. A line can remain unmatched, including in an optimum.
#[test]
fn exhaustive_small_graphs_identify_forced_pairs() {
    fn assignments(n: usize, line: usize, used: u32, edges: u32, out: &mut Vec<u32>) {
        if line == n {
            out.push(edges);
            return;
        }
        assignments(n, line + 1, used, edges, out);
        for leg in 0..n {
            if used & (1 << leg) == 0 {
                assignments(
                    n,
                    line + 1,
                    used | (1 << leg),
                    edges | (1 << (line * n + leg)),
                    out,
                );
            }
        }
    }

    fn augment(
        n: usize,
        graph: u32,
        line: usize,
        owners: &mut [Option<usize>],
        seen: &mut u32,
    ) -> bool {
        for leg in 0..n {
            if graph & (1 << (line * n + leg)) == 0 || *seen & (1 << leg) != 0 {
                continue;
            }
            *seen |= 1 << leg;
            if owners[leg].is_none_or(|other| augment(n, graph, other, owners, seen)) {
                owners[leg] = Some(line);
                return true;
            }
        }
        false
    }

    fn maximum(n: usize, graph: u32) -> u32 {
        let mut owners = [None; 4];
        for line in 0..n {
            augment(n, graph, line, &mut owners, &mut 0);
        }
        owners.iter().enumerate().fold(0, |edges, (leg, line)| {
            edges | line.map_or(0, |i| 1 << (i * n + leg))
        })
    }

    for n in 1..=4 {
        let mut legal = Vec::new();
        assignments(n, 0, 0, 0, &mut legal);
        let graphs = 1_u32 << (n * n);
        let (mut ambiguous, mut mixed, mut chosen, mut forced) = (0, 0, 0, 0);
        for graph in 0..graphs {
            let (mut best, mut count, mut intersection) = (0, 0, graph);
            for &matching in &legal {
                if matching & !graph != 0 {
                    continue;
                }
                let size = matching.count_ones();
                if size > best {
                    best = size;
                    count = 0;
                    intersection = graph;
                }
                if size == best {
                    count += 1;
                    intersection &= matching;
                }
            }
            let mut remaining = maximum(n, graph);
            assert_eq!(remaining.count_ones(), best, "n={n} mask={graph:#x}");
            assert!(legal.contains(&remaining) && remaining & !graph == 0);
            let mut required = 0;
            while remaining != 0 {
                let edge = 1 << remaining.trailing_zeros();
                remaining ^= edge;
                let alternate = maximum(n, graph ^ edge);
                assert!(legal.contains(&alternate) && alternate & (!graph | edge) == 0);
                if alternate.count_ones() < best {
                    required |= edge;
                } else {
                    assert_eq!(alternate.count_ones(), best);
                }
            }
            assert_eq!(required, intersection, "n={n} mask={graph:#x}");
            ambiguous += u32::from(count > 1);
            mixed += u32::from(count > 1 && required != 0);
            chosen += best;
            forced += required.count_ones();
        }
        eprintln!(
            "n={n} graphs={graphs} ambiguous={ambiguous} mixed={mixed} chosen={chosen} forced={forced}"
        );
        if n == 3 {
            assert_eq!((ambiguous, mixed), (298, 135));
        }
        if n == 4 {
            assert_eq!(
                (ambiguous, mixed, chosen, forced),
                (49_871, 28_824, 231_308, 101_344)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_match_handles_extreme_date_spans_and_three_way_catches_overflowing_extension() {
        let bank = vec![RefBankLine {
            line_id: [1; 32],
            booking_date: DateDay(i32::MAX),
            signed_mantissa: 100,
            reference: "REF-1".into(),
        }];
        let book = vec![RefBookEntry {
            entry_ordinal: 1,
            effective_date: DateDay(i32::MIN),
            signed_mantissa: 100,
            reference: "REF-1".into(),
        }];
        assert_eq!(naive_fallback_match(&bank, &book, 5), vec![([1; 32], None)]);
        assert_eq!(
            naive_fallback_match(&bank, &book, -1),
            vec![([1; 32], None)]
        );

        // Overflowing qty * price must never falsely match invoice_total == 0.
        assert!(matches!(
            naive_three_way_match(i128::MAX, 2, i128::MAX, i128::MAX, 2, 0),
            RefThreeWayVerdict::ExtensionMismatch {
                invoice_total: 0,
                ..
            }
        ));
    }
}
