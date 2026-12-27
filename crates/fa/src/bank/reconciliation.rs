//! Statement closing over retained sources, cash history and explicit timing items.

use super::*;
use fa_model::{Supersession, SupersessionKind};

/// The reviewed journal prefix is explicit. A fresh close must still be
/// current at native admission; an exact retry returns its original immutable
/// attestation even after later postings or corrections.
#[derive(Clone, Debug)]
pub struct BankReconciliationRequest {
    pub manifest_oid: Oid,
    pub evaluated_known_at: CommitSeq,
}

/// A cash leg up to a statement's closing date that the bank had not shown, or
/// not completely, by then. A line of a later statement may hold it since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BankUnseenCash {
    pub entry_ref: fa_model::EntryRef,
    pub leg_ordinal: u16,
    pub effective_date: DateDay,
    /// What was left of the leg: a deposit is positive, a payment negative.
    pub signed_amount: i128,
}

/// What the close of a completely confirmed statement has to name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankStatementClose {
    /// The cash that the bank had not shown by the closing date, of any age,
    /// oldest first. An entry, its reversal and its replacement are one
    /// movement of cash. Legs of it that cancel out are not here: the bank
    /// never sees them, and naming them changes nothing. Where a replacement
    /// says another amount than the bank has shown, `unexplained` keeps the
    /// difference.
    pub unseen: Vec<BankUnseenCash>,
    /// The statement's closing balance less the posted cash without `unseen`.
    /// Zero means that naming `unseen` closes the statement.
    pub unexplained: i128,
}

/// Where the retained statements of an account begin. The opening balance
/// stands for cash that the bank moved before them.
#[derive(Clone, Copy)]
pub(super) struct StatementOpening {
    balance: i128,
    first_day: DateDay,
    statement_date: DateDay,
}

impl StatementOpening {
    pub(super) fn of(manifest: &BankImportManifest, lines: &[BankStatementLine]) -> Self {
        Self {
            balance: manifest.opening_balance,
            first_day: lines
                .iter()
                .map(|line| line.booking_date)
                .min()
                .unwrap_or(manifest.statement_date),
            statement_date: manifest.statement_date,
        }
    }

    /// The first statement of a row that ends here. Statements imported
    /// without a link to their predecessor still continue one another where a
    /// closing balance is the next one's opening balance.
    fn continued_from(self, others: &BTreeMap<Oid, BankImportManifest>) -> Option<Oid> {
        let mut first = None;
        let (mut balance, mut date) = (self.balance, self.statement_date);
        while let Some((manifest_oid, previous)) = others
            .iter()
            .filter(|(_, other)| other.statement_date < date && other.closing_balance == balance)
            .max_by_key(|(_, other)| other.statement_date)
        {
            (balance, date) = (previous.opening_balance, previous.statement_date);
            first = Some(*manifest_oid);
        }
        first
    }

    /// How many of the oldest legs of `cash` the opening balance stands for: up
    /// to the last day before the first line whose end agrees with it, or up to
    /// the end of that line's day, when a book opens on it. A leg after them is
    /// a payment on its way when the statements begin.
    fn covered(self, cash: &[(DateDay, BankUnseenCash)]) -> Result<Option<usize>, BookError> {
        let mut covered = None;
        let mut sum = 0;
        for (index, (day, leg)) in cash.iter().enumerate() {
            if *day > self.first_day {
                break;
            }
            sum = add_cash(sum, leg.signed_amount)?;
            let day_ends = cash.get(index + 1).is_none_or(|(next, _)| next != day);
            let opens_here = covered.is_none() && self.balance != 0;
            if day_ends && sum == self.balance && (*day < self.first_day || opens_here) {
                covered = Some(index + 1);
            }
        }
        Ok(covered)
    }
}

/// A retained statement whose every line is confirmed.
pub(super) struct ExplainedStatement {
    pub(super) manifest_oid: Oid,
    pub(super) known_at: CommitSeq,
    /// The first statement of its predecessor chain, unless it is that itself.
    pub(super) oldest_import: Option<Oid>,
    pub(super) opening: StatementOpening,
    /// The account's other statements with confirmed lines.
    pub(super) others: BTreeMap<Oid, BankImportManifest>,
    pub(super) unseen: Vec<BankUnseenCash>,
    pub(super) corrections: CashCorrections,
    pub(super) closing_difference: i128,
}

fn add_cash(sum: i128, amount: i128) -> Result<i128, BookError> {
    sum.checked_add(amount)
        .ok_or_else(|| corrupt("unseen cash exceeds the exact integer range"))
}

fn by_day(mut cash: Vec<(DateDay, BankUnseenCash)>) -> Vec<(DateDay, BankUnseenCash)> {
    cash.sort_by_key(|(day, leg)| (*day, leg.entry_ref.vid, leg.leg_ordinal));
    cash
}

/// What is left of `legs` when each one cancels the first earlier leg of the
/// opposite amount.
fn without_opposites(legs: &[BankUnseenCash]) -> Vec<BankUnseenCash> {
    let mut left: Vec<BankUnseenCash> = Vec::new();
    for leg in legs {
        let opposite = left
            .iter()
            .position(|other| other.signed_amount.checked_add(leg.signed_amount) == Some(0));
        match opposite {
            Some(position) => {
                left.remove(position);
            }
            None => left.push(*leg),
        }
    }
    left
}

/// What a reversal or a replacement corrects.
struct CashCorrection {
    of: VId,
    kind: SupersessionKind,
    /// It takes effect by the statement's closing date.
    by_the_close: bool,
}

/// The entry that each reversal takes back and that each replacement replaces.
/// An entry and all that corrects it are one movement of cash.
#[derive(Default)]
pub(super) struct CashCorrections(BTreeMap<VId, CashCorrection>);

impl CashCorrections {
    pub(super) fn note(&mut self, vid: VId, links: &[Supersession], by_the_close: bool) {
        for link in links {
            if matches!(
                link.kind,
                SupersessionKind::Reverses | SupersessionKind::Replaces
            ) {
                let correction = CashCorrection {
                    of: link.target.vid,
                    kind: link.kind,
                    by_the_close,
                };
                self.0.insert(vid, correction);
            }
        }
    }

    /// The entry that a movement began with, and the corrections from there to
    /// `entry`.
    fn beginning(&self, mut entry: VId) -> (VId, usize) {
        let mut corrections = 0;
        while let Some(correction) = self.0.get(&entry) {
            entry = correction.of;
            corrections += 1;
        }
        (entry, corrections)
    }

    /// The movements that a replacement states at the closing date.
    fn replaced(&self) -> BTreeSet<VId> {
        let reversed: BTreeSet<_> = self
            .0
            .values()
            .filter(|correction| {
                correction.kind == SupersessionKind::Reverses && correction.by_the_close
            })
            .map(|correction| correction.of)
            .collect();
        self.0
            .iter()
            .filter(|(vid, correction)| {
                correction.kind == SupersessionKind::Replaces && !reversed.contains(vid)
            })
            .map(|(vid, _)| self.beginning(*vid).0)
            .collect()
    }

    /// Whether part of a reversal is among `legs`.
    fn takes_back(&self, legs: &[BankUnseenCash]) -> bool {
        legs.iter().any(|leg| {
            self.0
                .get(&leg.entry_ref.vid)
                .is_some_and(|correction| correction.kind == SupersessionKind::Reverses)
        })
    }

    /// `legs` without the corrections that leave the cash as it was: a reversal
    /// and a replacement that comes to the same sum, in whatever legs.
    fn without_equal_replacements(
        &self,
        legs: &[BankUnseenCash],
    ) -> Result<Vec<BankUnseenCash>, BookError> {
        let corrected = |leg: &BankUnseenCash| {
            let correction = self.0.get(&leg.entry_ref.vid)?;
            Some(correction.of)
        };
        let mut changes = BTreeMap::<VId, i128>::new();
        for leg in legs {
            if let Some(entry) = corrected(leg) {
                let change = changes.entry(entry).or_default();
                *change = add_cash(*change, leg.signed_amount)?;
            }
        }
        Ok(legs
            .iter()
            .filter(|leg| {
                corrected(leg).is_none_or(|entry| changes.get(&entry).is_some_and(|sum| *sum != 0))
            })
            .copied()
            .collect())
    }

    /// What the bank still has to show of each movement, with the first day
    /// that the book had it.
    fn still_unseen(
        &self,
        cash: Vec<BankUnseenCash>,
    ) -> Result<Vec<(DateDay, BankUnseenCash)>, BookError> {
        let mut movements = BTreeMap::<VId, Vec<(usize, BankUnseenCash)>>::new();
        for leg in cash {
            let (first, corrections) = self.beginning(leg.entry_ref.vid);
            movements.entry(first).or_default().push((corrections, leg));
        }
        let replaced = self.replaced();
        let mut still = Vec::new();
        for (first, mut legs) in movements {
            // The bank has shown exactly what the book says.
            let sum = legs
                .iter()
                .try_fold(0, |sum, (_, leg)| add_cash(sum, leg.signed_amount))?;
            if sum == 0 {
                continue;
            }
            // Opposite legs cancel out, the oldest first. So a payment that was
            // only corrected is named by the entry that states it now.
            legs.sort_by_key(|(corrections, leg)| {
                (*corrections, leg.entry_ref.vid, leg.leg_ordinal)
            });
            let Some(since) = legs.iter().map(|(_, leg)| leg.effective_date).min() else {
                continue;
            };
            let legs: Vec<_> = legs.into_iter().map(|(_, leg)| leg).collect();
            let mut left = without_opposites(&legs);
            if replaced.contains(&first) && self.takes_back(&left) {
                // The replacement may state the same cash in other legs. Then
                // the entry that the bank has shown in part has the rest.
                left = without_opposites(&self.without_equal_replacements(&legs)?);
                // Otherwise the bank has shown another amount than the
                // replacement states, and nothing of that is on its way.
                if self.takes_back(&left) {
                    continue;
                }
            }
            still.extend(left.into_iter().map(|leg| (since, leg)));
        }
        Ok(still)
    }
}

impl BankStatementClose {
    /// `cash` holds every leg up to the closing date that no match holds.
    fn of(
        cash: Vec<BankUnseenCash>,
        corrections: &CashCorrections,
        opening: StatementOpening,
        closing_difference: i128,
    ) -> Result<Self, BookError> {
        let since = by_day(corrections.still_unseen(cash)?);
        // A corrected entry stands on the day the book first had the movement,
        // or on its own day: that is the right one where the date was the
        // mistake. Readings that agree with the opening balance all leave the
        // same difference, so the one that names the fewest legs is taken. An
        // opening balance of zero agrees with the time before any cash. Where
        // no day agrees, the opening stands for all older legs, and
        // `unexplained` keeps the difference.
        let dated = by_day(
            since
                .iter()
                .map(|(_, leg)| (leg.effective_date, *leg))
                .collect(),
        );
        let older = since.partition_point(|(day, _)| *day < opening.first_day);
        let (mut cash, behind) = match (opening.covered(&dated)?, opening.covered(&since)?) {
            (Some(own), Some(first)) if first > own => (since, first),
            (Some(own), _) => (dated, own),
            (None, Some(first)) => (since, first),
            (None, None) if opening.balance == 0 => (since, 0),
            (None, None) => (since, older),
        };
        let mut unseen: Vec<_> = cash
            .split_off(behind)
            .into_iter()
            .map(|(_, leg)| leg)
            .collect();
        unseen.sort_by_key(|leg| (leg.effective_date, leg.entry_ref.vid, leg.leg_ordinal));
        let unexplained = unseen.iter().try_fold(closing_difference, |sum, leg| {
            add_cash(sum, leg.signed_amount)
        })?;
        Ok(Self {
            unseen,
            unexplained,
        })
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// What closing `statement` has to name, or nothing while an earlier close
    /// of it still agrees with the book.
    pub(super) async fn open_statement_close(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        statement: ExplainedStatement,
    ) -> Outcome<Option<BankStatementClose>> {
        let request = BankStatusRequest {
            manifest_oid: statement.manifest_oid,
            known_at: Some(statement.known_at),
        };
        let status = match self
            .bank_reconciliation_status(cx, capability, request)
            .await?
        {
            Ok(status) => status,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if status
            .reconciliations
            .iter()
            .any(|close| !close.balance_drift && !close.cash_drift && !close.match_drift)
        {
            return Ok(Ok(None));
        }
        let mut opening = statement.opening;
        let mut earlier = statement
            .oldest_import
            .or_else(|| opening.continued_from(&statement.others));
        while let Some(oldest) = earlier {
            opening = match self
                .load_bank_import(cx, capability, oldest, statement.known_at)
                .await?
            {
                Ok(oldest) => StatementOpening::of(&oldest.manifest, &oldest.lines),
                Err(refusal) => return Ok(Err(refusal)),
            };
            earlier = opening.continued_from(&statement.others);
        }
        let close = BankStatementClose::of(
            statement.unseen,
            &statement.corrections,
            opening,
            statement.closing_difference,
        )?;
        Ok(Ok(Some(close)))
    }

    /// Attest an exact closing balance only after replaying the original
    /// statement, canonical lines, import receipt and predecessor chain.
    /// The native boundary independently derives the cumulative cash balance
    /// and active match set. No monetary claim supplied by the caller is used.
    pub async fn reconcile_bank_statement(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: BankReconciliationRequest,
    ) -> Outcome<BankReconciliationRecorded> {
        self.reconcile_bank_statement_with_outstanding(cx, capability, request, Vec::new())
            .await
    }

    /// Close with explicitly selected uncleared checks or deposits in transit.
    /// References bind immutable cash legs; the native boundary derives every
    /// signed amount and verifies the exact bridge to the statement balance.
    /// An empty selection retains the original exact-close wire and behavior.
    pub async fn reconcile_bank_statement_with_outstanding(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: BankReconciliationRequest,
        outstanding: Vec<BankOutstandingLeg>,
    ) -> Outcome<BankReconciliationRecorded> {
        if let Err(denial) = fa_policy::admit_direct_write(capability) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.authorize_bank(cx, capability)? {
            return Ok(Err(refusal));
        }
        let profile = capability.sod_profile();
        if profile != Profile::Human {
            return Ok(Err(fa_journal::policy::refusal(
                &fa_policy::Denial::ApproverProfile {
                    rule: "bank_statement_reconciler".into(),
                    approver: capability.holder(),
                    profile,
                    allowed: vec!["Human".into()],
                },
            )));
        }
        let seq = self.query(cx, |db, _| {
            Ok(fa_registers::resolve_known_at(
                db,
                Some(request.evaluated_known_at),
            )?)
        })?;
        let verified = match self
            .load_bank_import(cx, capability, request.manifest_oid, seq)
            .await?
        {
            Ok(verified) => verified,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(err) = check_reconciled_through_lock(
            Some(verified.manifest.statement_date),
            verified.manifest.statement_date,
            verified.manifest.book_id,
            capability.holder(),
            capability,
        ) {
            return Ok(Err(Refusal::new(
                code::CAPABILITY,
                exit::SAFETY,
                err.to_string(),
                "plan §15.9 (reconciled_through soft-lock requires Reconcile authority)",
                "present a capability holding Op::Reconcile for this book",
            )));
        }
        let predecessors = match self
            .verify_bank_predecessors(cx, capability, &verified, seq)
            .await?
        {
            Ok(witnesses) => witnesses,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let context = self.context().clone();
        Ok(fa_journal::bank::reconcile_bank_statement_with_outstanding(
            &mut self.db,
            cx,
            &context,
            capability,
            crate::async_book::signer(&self.principal_key),
            fa_journal::bank::BankReconciliationRequest {
                import: verified.witness,
                predecessors: predecessors.into_iter().skip(1).collect(),
                evaluated_known_at: seq,
            },
            outstanding,
        )
        .await?)
    }

    /// Verify immutable statement closes and compare their original cash and
    /// match claims with the selected prefix. This is a metadata read under
    /// current Read and Reconcile authority; it does not disclose source text
    /// or pretend that a later change invalidated an earlier historical claim.
    pub async fn bank_reconciliation_status(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: BankStatusRequest,
    ) -> Outcome<BankReconciliationStatus> {
        let context = self.context().clone();
        Ok(fa_journal::bank::bank_reconciliation_status(
            &mut self.db,
            cx,
            &context,
            capability,
            request.manifest_oid,
            request.known_at,
        )
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cash(vid: VId, leg_ordinal: u16, day: i32, signed_amount: i128) -> BankUnseenCash {
        BankUnseenCash {
            entry_ref: fa_model::EntryRef {
                vid,
                entry_digest: [7; 32],
            },
            leg_ordinal,
            effective_date: DateDay(day),
            signed_amount,
        }
    }

    /// `vid` reverses or replaces `target`.
    fn correct(
        corrections: &mut CashCorrections,
        vid: VId,
        target: VId,
        kind: SupersessionKind,
        by_the_close: bool,
    ) {
        let link = Supersession {
            target: cash(target, 0, 0, 0).entry_ref,
            kind,
            reason_code: 1,
        };
        corrections.note(vid, &[link], by_the_close);
    }

    /// Entry 3 was reversed. Entry 11 was replaced by 12, and that by 13.
    fn corrections() -> CashCorrections {
        let mut corrections = CashCorrections::default();
        for (vid, target, kind) in [
            (reversal_vid(VId(3)), VId(3), SupersessionKind::Reverses),
            (reversal_vid(VId(11)), VId(11), SupersessionKind::Reverses),
            (VId(12), VId(11), SupersessionKind::Replaces),
            (reversal_vid(VId(12)), VId(12), SupersessionKind::Reverses),
            (VId(13), VId(12), SupersessionKind::Replaces),
        ] {
            correct(&mut corrections, vid, target, kind, true);
        }
        corrections
    }

    /// The entries and amounts that the close names, and what stays unexplained.
    fn named(
        cash: &[BankUnseenCash],
        opening: (i128, i32),
        closing_difference: i128,
    ) -> (Vec<(VId, i128)>, i128) {
        named_after(&corrections(), cash, opening, closing_difference)
    }

    fn named_after(
        corrections: &CashCorrections,
        cash: &[BankUnseenCash],
        opening: (i128, i32),
        closing_difference: i128,
    ) -> (Vec<(VId, i128)>, i128) {
        let close = BankStatementClose::of(
            cash.to_vec(),
            corrections,
            opens(opening),
            closing_difference,
        )
        .unwrap();
        let named = close
            .unseen
            .iter()
            .map(|leg| (leg.entry_ref.vid, leg.signed_amount))
            .collect();
        (named, close.unexplained)
    }

    fn close(
        cash: &[BankUnseenCash],
        opening: (i128, i32),
        closing_difference: i128,
    ) -> (Vec<i128>, i128) {
        let (named, unexplained) = named(cash, opening, closing_difference);
        let amounts = named.into_iter().map(|(_, amount)| amount).collect();
        (amounts, unexplained)
    }

    /// A first statement of thirty days.
    fn opens((balance, first_day): (i128, i32)) -> StatementOpening {
        StatementOpening {
            balance,
            first_day: DateDay(first_day),
            statement_date: DateDay(first_day + 30),
        }
    }

    #[test]
    fn the_close_names_the_cash_that_no_statement_has_shown() {
        let old_cheque = cash(VId(1), 0, 20, -500);
        let between_funds = [cash(VId(2), 0, 50, 250), cash(VId(2), 1, 50, -250)];
        let voided = [
            cash(VId(3), 0, 21, -80),
            cash(reversal_vid(VId(3)), 0, 55, 80),
        ];
        let deposit = cash(VId(4), 0, 58, 40);
        let all = [&[deposit][..], &between_funds, &voided, &[old_cheque]].concat();
        // The bank has 460 more than the books: the cheque, less the deposit.
        assert_eq!(close(&all, (0, 2), 460), (vec![-500, 40], 0));
        // Two separate entries that happen to cancel out are both on their way.
        let refund = cash(VId(5), 0, 58, -40);
        assert_eq!(close(&[deposit, refund], (0, 2), 0), (vec![40, -40], 0));
        // The bank paid the voided cheque all the same: its money is due back.
        assert_eq!(close(&voided[1..], (0, 2), -80), (vec![80], 0));
        // A difference that no cash explains stays one.
        assert_eq!(close(&[old_cheque], (0, 2), 507), (vec![-500], 7));

        // The first statement opens on day 100 with 600.
        let before = [cash(VId(6), 0, 10, 700), cash(VId(7), 0, 40, -100)];
        let opening = (600, 100);
        assert_eq!(close(&before, opening, 0), (vec![], 0));
        // Written before the first line, and never seen.
        let late = cash(VId(8), 0, 97, -30);
        let with_late = [&before[..], &[late]].concat();
        assert_eq!(close(&with_late, opening, 30), (vec![-30], 0));
        // The book may open on the day of the first line.
        let opened = [cash(VId(9), 0, 100, 600), cash(VId(10), 0, 101, -30)];
        assert_eq!(close(&opened, opening, 30), (vec![-30], 0));
        // Where no day agrees with the opening, the person gets the difference.
        let unknown = [cash(VId(6), 0, 10, 700), late];
        assert_eq!(close(&unknown, opening, -70), (vec![], -70));

        // An account that was emptied before its first statement opens with
        // nothing. A cheque written since is on its way all the same.
        let emptied = [cash(VId(6), 0, 10, 700), cash(VId(7), 0, 40, -700)];
        assert_eq!(close(&emptied, (0, 100), 0), (vec![], 0));
        let and_late = [&emptied[..], &[late]].concat();
        assert_eq!(close(&and_late, (0, 100), 30), (vec![-30], 0));
        assert_eq!(close(&[late], (0, 100), 30), (vec![-30], 0));

        let extreme = [cash(VId(1), 0, 20, i128::MAX), cash(VId(2), 0, 21, 1)];
        let too_much = BankStatementClose::of(extreme.to_vec(), &corrections(), opens((0, 2)), 0);
        assert!(too_much.is_err());
    }

    /// A payment that the bank has shown is corrected in the book: reversed,
    /// and posted again to another account or with another amount. The bank
    /// will show neither.
    #[test]
    fn the_correction_of_a_payment_the_bank_has_shown_is_not_on_its_way() {
        let (paid, second, third) = (VId(11), VId(12), VId(13));
        let none = || (vec![], 0);
        let first_month = |cash: &[BankUnseenCash], difference| named(cash, (0, 2), difference);
        let once = [
            cash(reversal_vid(paid), 0, 20, 100),
            cash(second, 0, 20, -100),
        ];
        let twice = |amount| {
            [
                cash(reversal_vid(second), 0, 21, 100),
                cash(third, 0, 21, amount),
            ]
        };
        // The bank's line was matched to the first entry, or to the second.
        assert_eq!(first_month(&once, 0), none());
        assert_eq!(first_month(&[once, twice(-100)].concat(), 0), none());
        assert_eq!(first_month(&twice(-100), 0), none());
        // The bank took 100, and the book says 120 now. A person has to find
        // out which is right.
        assert_eq!(first_month(&twice(-120), 20), (vec![], 20));
        assert_eq!(first_month(&[once, twice(-120)].concat(), 20), (vec![], 20));

        // The bank has shown none of them: what the book says now is unpaid.
        let unpaid = cash(paid, 0, 19, -100);
        let all = [&[unpaid][..], &once, &twice(-120)].concat();
        assert_eq!(first_month(&all, 120), (vec![(third, -120)], 0));
        // It gave the money back as well, so the new payment is a payment.
        assert_eq!(first_month(&once[1..], 100), (vec![(second, -100)], 0));
    }

    /// One entry paid two bills. The bank showed one line before the entry was
    /// replaced, and the other line is matched to the replacement.
    #[test]
    fn the_legs_of_a_corrected_entry_cancel_out_one_by_one() {
        let (paid, corrected) = (VId(11), VId(12));
        let taken_back = [
            cash(reversal_vid(paid), 0, 20, 40),
            cash(reversal_vid(paid), 1, 20, 60),
        ];
        let unpaid = cash(paid, 1, 19, -60);
        let again = [cash(corrected, 0, 20, -40), cash(corrected, 1, 20, -60)];
        let before = [&[unpaid][..], &taken_back, &again].concat();
        assert_eq!(named(&before, (0, 2), 60), (vec![(corrected, -60)], 0));
        assert_eq!(named(&before[..4], (0, 2), 0), (vec![], 0));
    }

    /// The bank has shown 40 of a payment of 100, and a replacement states the
    /// 100 in other legs. The other 60 are still on their way.
    #[test]
    fn a_replacement_in_other_legs_leaves_the_rest_of_a_payment_on_its_way() {
        let (paid, corrected) = (VId(11), VId(12));
        let reversal = |leg, amount| cash(reversal_vid(paid), leg, 20, amount);
        let split = [
            cash(paid, 0, 19, -60),
            reversal(0, 100),
            cash(corrected, 0, 20, -40),
            cash(corrected, 1, 20, -60),
        ];
        assert_eq!(named(&split, (0, 2), 60), (vec![(paid, -60)], 0));
        let merged = [
            cash(paid, 1, 19, -60),
            reversal(0, 40),
            reversal(1, 60),
            cash(corrected, 0, 20, -100),
        ];
        assert_eq!(named(&merged, (0, 2), 60), (vec![(paid, -60)], 0));
        // The replacement says 120: a person has to find out what the bank did.
        let more = [split[0], split[1], cash(corrected, 0, 20, -120)];
        assert_eq!(named(&more, (0, 2), 80), (vec![], 80));
    }

    /// The bank has shown 100, and the book says 120 at the closing date. That
    /// the 120 are taken back later changes nothing for this statement.
    #[test]
    fn a_reversal_after_the_closing_date_does_not_change_the_close() {
        let (paid, second) = (VId(11), VId(12));
        let month = [
            cash(reversal_vid(paid), 0, 20, 100),
            cash(second, 0, 20, -120),
        ];
        let close = |taken_back_by_the_close| {
            let mut corrections = CashCorrections::default();
            for (vid, target, kind, by_the_close) in [
                (reversal_vid(paid), paid, SupersessionKind::Reverses, true),
                (second, paid, SupersessionKind::Replaces, true),
                (
                    reversal_vid(second),
                    second,
                    SupersessionKind::Reverses,
                    taken_back_by_the_close,
                ),
            ] {
                correct(&mut corrections, vid, target, kind, by_the_close);
            }
            corrections
        };
        assert_eq!(named_after(&close(false), &month, (0, 2), 20), (vec![], 20));
        // Taken back within the month, only the first payment was one. The
        // bank has shown it, and its reversal is money due back.
        let within = [month[0], month[1], cash(reversal_vid(second), 0, 21, 120)];
        assert_eq!(
            named_after(&close(true), &within, (0, 2), -100),
            (vec![(reversal_vid(paid), 100)], 0)
        );
    }

    /// The entry behind the opening balance is corrected after the first
    /// statement. The bank moved that money before the statements begin.
    #[test]
    fn a_corrected_opening_entry_still_stands_behind_the_opening_balance() {
        let (opened, corrected) = (VId(11), VId(12));
        let entries = |amount| {
            [
                cash(opened, 0, 1, 1000),
                cash(reversal_vid(opened), 0, 70, -1000),
                cash(corrected, 0, 70, amount),
                cash(VId(8), 0, 80, -30),
            ]
        };
        let cheque = vec![(VId(8), -30)];
        assert_eq!(named(&entries(1000), (1000, 40), 30), (cheque.clone(), 0));
        // The book says 990 now, and the bank began with 1000.
        assert_eq!(named(&entries(990), (1000, 40), 40), (cheque, 10));
    }

    /// A payment of day 110 was posted for day 40, and the replacement repairs
    /// the date. The statements begin on day 100.
    #[test]
    fn a_payment_with_a_corrected_date_is_on_its_way() {
        let (misdated, corrected) = (VId(11), VId(12));
        let payment = |wrong, amount: i128| {
            [
                cash(misdated, 0, wrong, amount),
                cash(reversal_vid(misdated), 0, wrong, -amount),
                cash(corrected, 0, 110, amount),
            ]
        };
        let founded = cash(VId(6), 0, 10, 1000);
        let deposit = cash(VId(7), 0, 50, 50);
        let year = [&[founded, deposit][..], &payment(40, -100)].concat();
        assert_eq!(
            named(&year, (1050, 100), 100),
            (vec![(corrected, -100)], 0),
            "the bank began with the deposit and without the payment"
        );
        // Both readings agree with the opening here. The one in which the bank
        // had moved everything before it has nothing left to name.
        let deposit = cash(VId(7), 0, 50, 500);
        let year = [&[founded, deposit][..], &payment(40, -500)].concat();
        assert_eq!(named(&year, (1000, 100), 0), (vec![], 0));
    }
}
