//! Entries that hold foreign money without its value in the book's currency.
//!
//! An entry and its exact reversal come to zero at any exchange rate, so a
//! total that covers both counts neither. For any other such entry a total in
//! the book's currency has no amount, and a certificate that covers one is
//! refused. Which entries cancel is decided here from the authenticated legs
//! and reversal links alone.

use super::super::{ReportError, failed};
use std::collections::{BTreeMap, BTreeSet};

struct Entry {
    /// Its sequence and identity: the journal's recording order.
    recorded: (u64, u128),
    /// The first foreign-currency leg without a value, and its unit.
    leg: (usize, u32),
    /// The entry this one was proved to take back leg for leg.
    reverses: Option<usize>,
}

/// Those entries of a verified history, by record.
#[derive(Default)]
pub(in crate::report) struct Unvalued(BTreeMap<usize, Entry>);

impl Unvalued {
    pub(super) fn insert(
        &mut self,
        index: usize,
        recorded: (u64, u128),
        leg: (usize, u32),
        reverses: Option<usize>,
    ) {
        self.0.insert(
            index,
            Entry {
                recorded,
                leg,
                reverses,
            },
        );
    }

    pub(in crate::report) fn contains(&self, index: usize) -> bool {
        self.0.contains_key(&index)
    }

    /// Those among the `covered` records that cancel each other. A reversal
    /// that was itself reversed leaves its target standing, so each entry
    /// cancels once, counted from the start of its lineage: of three in a row
    /// the last still needs its value.
    pub(super) fn cancelled(&self, covered: impl IntoIterator<Item = usize>) -> BTreeSet<usize> {
        let covered: BTreeSet<usize> = covered
            .into_iter()
            .filter(|index| self.contains(*index))
            .collect();
        let taken_back = |index: &usize| {
            self.0[index]
                .reverses
                .filter(|target| covered.contains(target))
        };
        let reversed_by: BTreeMap<usize, usize> = covered
            .iter()
            .filter_map(|index| taken_back(index).map(|target| (target, *index)))
            .collect();
        let mut cancelled = BTreeSet::new();
        for start in covered.iter().filter(|index| taken_back(index).is_none()) {
            let mut standing = Some(*start);
            while let Some(entry) = standing
                && let Some(reversal) = reversed_by.get(&entry)
            {
                cancelled.extend([entry, *reversal]);
                standing = reversed_by.get(reversal).copied();
            }
        }
        cancelled
    }

    /// Refuse a total over the `covered` records unless every one of them that
    /// lacks a value is cancelled by another.
    pub(in crate::report) fn admit(
        &self,
        covered: impl IntoIterator<Item = usize>,
    ) -> Result<(), ReportError> {
        let covered: BTreeSet<usize> = covered
            .into_iter()
            .filter(|index| self.contains(*index))
            .collect();
        let cancelled = self.cancelled(covered.iter().copied());
        let Some(entry) = covered
            .difference(&cancelled)
            .map(|index| &self.0[index])
            .min_by_key(|entry| entry.recorded)
        else {
            return Ok(());
        };
        let (ordinal, unit) = entry.leg;
        Err(failed(
            "functional_valuation",
            format!(
                "entry {:032x} leg {ordinal} is money in unit {unit} without its value in the book's currency, and nothing this report covers takes it back: no total in that currency can include it",
                entry.recorded.1
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::Unvalued;
    use std::collections::BTreeSet;

    /// A sale (4), its reversal (9), and that reversal's own reversal (2).
    /// Records are numbered by identity, not in recording order.
    fn lineage() -> Unvalued {
        let mut unvalued = Unvalued::default();
        unvalued.insert(4, (10, 400), (0, 1), None);
        unvalued.insert(9, (11, 900), (0, 1), Some(4));
        unvalued.insert(2, (11, 200), (0, 1), Some(9));
        unvalued
    }

    #[test]
    fn an_entry_without_a_value_cancels_once_with_its_exact_reversal() {
        let unvalued = lineage();
        let cancelled = |covered: &[usize]| unvalued.cancelled(covered.iter().copied());
        assert_eq!(cancelled(&[4, 9]), BTreeSet::from([4, 9]));
        assert_eq!(cancelled(&[9, 2]), BTreeSet::from([2, 9]));
        // The reversal was taken back, so the sale stands again.
        assert_eq!(cancelled(&[4, 9, 2]), BTreeSet::from([4, 9]));
        // The sale and the last entry are no pair without the one between.
        assert_eq!(cancelled(&[4, 2]), BTreeSet::new());
        // An entry that has its value is none of this rule's business.
        assert_eq!(cancelled(&[4, 9, 7]), BTreeSet::from([4, 9]));

        assert!(unvalued.admit([4, 9, 7]).is_ok());
        assert!(unvalued.admit([7]).is_ok());
        for (covered, named) in [
            (vec![4], 400_u128),
            (vec![9], 900),
            (vec![4, 9, 2], 200),
            (vec![2, 4], 400),
        ] {
            let error = unvalued.admit(covered).unwrap_err().to_string();
            assert!(
                error.contains(&format!("entry {named:032x} leg 0")),
                "{error}"
            );
        }
    }

    #[test]
    fn two_reversals_of_one_entry_cancel_it_only_once() {
        let mut unvalued = lineage();
        unvalued.insert(6, (12, 600), (0, 1), Some(4));
        assert_eq!(unvalued.cancelled([4, 9, 6]).len(), 2);
        assert!(unvalued.admit([4, 9, 6]).is_err());
    }
}
