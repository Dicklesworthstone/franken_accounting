//! Teller bank, subledger, and three-way reconciliation engine: candidate
//! generation, replayable [`DecisionCard`] evaluation with pinned deterministic
//! fallback, immutable [`ReconciliationMatch`] objects with residual-entry
//! verification and supersession lineage, reconciliation register fold,
//! `reconciled_through` soft-lock check, and three-way (`PO <-> Receipt <-> Invoice`)
//! matching (plan §12.5, §15.9; bead `fa-2ek`).

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{EntryRef, Oid, Writer, domain_digest};
#[cfg(test)]
use fa_money::Side;
use fa_money::{Amount, UnitId};
#[cfg(test)]
use fa_policy::DecisionReplayError;
use fa_policy::{
    BenefitInterval, Capability, DecisionCandidate, DecisionCard, DecisionFeature, DecisionKind,
    DecisionPolicyRow, Intent, Op, decide_bank_match,
};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::entity::{EntityCellKey, RegisterEquals};

pub use fa_policy::bank_matching::{
    BANK_LINE_DOC_DOMAIN, BankStatementLine, BookCandidateEntry, MatcherConfig, RECON_MATCH_DOMAIN,
    ReconciliationError, ReconciliationMatch, ResidualExplanation, match_bank_lines,
    normalize_counterparty, normalize_reference, pinned_bank_candidate,
    verify_match_preserves_committed_amounts,
};

pub const RECON_FOLD_DOMAIN: &[u8] = b"fa:reconciliation-fold:v1";

/// Finding emitted when a bank line (such as a bank service fee) is unmatched
/// or has an unposted residual.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpostedResidualFinding {
    pub bank_line_id: Oid,
    pub booking_date: DateDay,
    pub signed_cash_delta: i128,
    pub counterparty: String,
    pub reference: String,
}

/// Deterministic fold of a bank account's reconciliation register for one period
/// (plan §15.9, FA-INV-04; bead `fa-2ek`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationRegister {
    pub account: VId,
    pub period: String,
    pub unit: UnitId,
    pub book_opening: Amount,
    pub book_closing: Amount,
    pub statement_opening: Amount,
    pub statement_closing: Amount,
    pub active_matches: Vec<ReconciliationMatch>,
    pub unmatched_bank_lines: Vec<BankStatementLine>,
    pub outstanding_book_entries: Vec<BookCandidateEntry>,
    pub unposted_residuals: Vec<UnpostedResidualFinding>,
    /// `book_closing - Σ outstanding_book_entries + Σ unmatched_bank_lines`.
    pub adjusted_book_balance: Amount,
    /// True iff `adjusted_book_balance == statement_closing` AND `unmatched_bank_lines.is_empty()`.
    pub is_reconciled: bool,
    /// Highest statement booking date when `is_reconciled` is true.
    pub reconciled_through: Option<DateDay>,
    pub evaluated_known_at: CommitSeq,
    pub fold_digest: [u8; 32],
}

impl ReconciliationRegister {
    /// Convert this reconciliation register into a [`RegisterEquals`] claim
    /// binding `(cell_key, book_closing, as_of_effective, evaluated_known_at, fold_digest)`.
    #[must_use]
    pub fn to_register_equals(
        &self,
        entity: Option<String>,
        as_of_effective: DateDay,
    ) -> RegisterEquals {
        RegisterEquals {
            cell_key: EntityCellKey {
                account: self.account,
                unit_id: self.unit.0,
                period: self.period.clone(),
                entity,
            },
            amount: self.book_closing,
            as_of_effective,
            evaluated_known_at: self.evaluated_known_at,
            fold_digest: self.fold_digest,
        }
    }
}

/// Fold a [`ReconciliationRegister`] from the period's `bank_lines`, `book_entries`,
/// and journaled `matches` (honoring `supersedes_match_id` lineage).
#[allow(clippy::too_many_arguments)]
pub fn fold_reconciliation_register(
    account: VId,
    period: impl Into<String>,
    unit: UnitId,
    book_opening: Amount,
    book_closing: Amount,
    statement_opening: Amount,
    statement_closing: Amount,
    bank_lines: &[BankStatementLine],
    book_entries: &[BookCandidateEntry],
    matches: &[ReconciliationMatch],
    enforced_policy_epoch: [u8; 32],
    evaluated_known_at: CommitSeq,
) -> Result<ReconciliationRegister, ReconciliationError> {
    let period = period.into();
    for amt in [
        book_opening,
        book_closing,
        statement_opening,
        statement_closing,
    ] {
        if amt.unit != unit {
            return Err(ReconciliationError::UnitMismatch {
                expected: unit,
                actual: amt.unit,
            });
        }
    }

    let mut bank_by_id = BTreeMap::new();
    let mut bank_line_oids = Vec::with_capacity(bank_lines.len());
    for line in bank_lines {
        if line.amount.unit != unit {
            return Err(ReconciliationError::UnitMismatch {
                expected: unit,
                actual: line.amount.unit,
            });
        }
        let oid = line.oid()?;
        if bank_by_id.insert(oid, line.clone()).is_some() {
            return Err(ReconciliationError::InvalidField(
                "duplicate bank statement line",
            ));
        }
        bank_line_oids.push(oid);
    }

    // The matcher numbers cash legs, not journal entries. Several candidate
    // legs can therefore carry the same authenticated EntryRef. A grouped
    // match or fee without an ordinal needs an unambiguous reference.
    let mut book_by_ref = BTreeMap::<EntryRef, Option<&BookCandidateEntry>>::new();
    let mut book_by_ordinal = BTreeMap::new();
    for entry in book_entries {
        if entry.amount.unit != unit {
            return Err(ReconciliationError::UnitMismatch {
                expected: unit,
                actual: entry.amount.unit,
            });
        }
        if entry.amount.mantissa <= 0 {
            return Err(ReconciliationError::InvalidField("book entry amount"));
        }
        if let Some(existing) = book_by_ordinal.insert(entry.entry_ordinal, entry) {
            return Err(ReconciliationError::InvalidField(if existing == entry {
                "duplicate book entry"
            } else {
                "duplicate cash leg ordinal"
            }));
        }
        book_by_ref
            .entry(entry.entry_ref)
            .and_modify(|unique| *unique = None)
            .or_insert(Some(entry));
    }

    // Validate every match, reject duplicates / self-supersession / repeated
    // references within one match, and collect superseded match IDs.
    let mut validated_matches = Vec::with_capacity(matches.len());
    let mut seen_match_ids = BTreeSet::new();
    let mut superseded_ids = BTreeSet::new();
    for m in matches {
        let mut local_bank = BTreeSet::new();
        for bid in &m.bank_line_ids {
            if !local_bank.insert(*bid) {
                return Err(ReconciliationError::InvalidField(
                    "duplicate bank_line_id in match",
                ));
            }
        }
        let mut local_book = BTreeSet::new();
        for bref in &m.book_entry_refs {
            if !local_book.insert(*bref) {
                return Err(ReconciliationError::InvalidField(
                    "duplicate book_entry_ref in match",
                ));
            }
        }
        let mut selected = BTreeMap::new();
        if m.matched_entry_ordinal.is_some() && m.book_entry_refs.len() != 1 {
            return Err(ReconciliationError::InvalidField(
                "ambiguous matched_entry_ordinal",
            ));
        }
        for reference in &m.book_entry_refs {
            let candidate = match m.matched_entry_ordinal {
                Some(ordinal) => book_by_ordinal
                    .get(&ordinal)
                    .copied()
                    .filter(|leg| leg.entry_ref == *reference),
                None => book_by_ref.get(reference).copied().flatten(),
            }
            .ok_or(ReconciliationError::InvalidField(
                "unknown or ambiguous matched cash leg",
            ))?;
            selected.insert(*reference, candidate.clone());
        }
        if let Some(residual) = &m.residual {
            let leg = book_by_ref
                .get(&residual.residual_entry_ref)
                .copied()
                .flatten()
                .ok_or(ReconciliationError::InvalidField(
                    "unknown or ambiguous residual cash leg",
                ))?;
            selected.insert(leg.entry_ref, leg.clone());
        }
        let oid = m.validate(enforced_policy_epoch, &bank_by_id, &selected)?;
        if !seen_match_ids.insert(oid) {
            return Err(ReconciliationError::InvalidField(
                "duplicate reconciliation match",
            ));
        }
        if let Some(old_id) = m.supersedes_match_id {
            if old_id == oid {
                return Err(ReconciliationError::InvalidField(
                    "self-superseding reconciliation match",
                ));
            }
            if !superseded_ids.insert(old_id) {
                return Err(ReconciliationError::InvalidField(
                    "reconciliation match superseded more than once",
                ));
            }
        }
        validated_matches.push((oid, m, selected));
    }

    for old_id in &superseded_ids {
        if !seen_match_ids.contains(old_id) {
            return Err(ReconciliationError::InvalidField(
                "unknown superseded reconciliation match",
            ));
        }
    }

    let mut active_matches = Vec::new();
    let mut active_match_oids = Vec::new();
    let mut active_bank_ids = BTreeSet::new();
    let mut matched_bank_ids = BTreeSet::new();
    let mut matched_book_ordinals = BTreeSet::new();

    for (oid, m, selected) in validated_matches {
        if superseded_ids.contains(&oid) {
            continue;
        }
        for bid in &m.bank_line_ids {
            if !active_bank_ids.insert(*bid) {
                return Err(ReconciliationError::InvalidField(
                    "bank statement line matched more than once",
                ));
            }
        }
        if !m.book_entry_refs.is_empty() {
            for bid in &m.bank_line_ids {
                matched_bank_ids.insert(*bid);
            }
            for leg in selected.values() {
                if !matched_book_ordinals.insert(leg.entry_ordinal) {
                    return Err(ReconciliationError::InvalidField(
                        "cash leg matched more than once",
                    ));
                }
            }
        }
        active_match_oids.push(oid);
        active_matches.push(m.clone());
    }

    let mut unmatched_bank_lines = Vec::new();
    let mut unmatched_bank_line_oids = Vec::new();
    let mut unposted_residuals = Vec::new();
    let mut unmatched_bank_sum: i128 = 0;

    for (line, oid) in bank_lines.iter().zip(bank_line_oids) {
        if !matched_bank_ids.contains(&oid) {
            unmatched_bank_sum = unmatched_bank_sum
                .checked_add(line.signed_cash_delta())
                .ok_or(ReconciliationError::InvalidField(
                    "unmatched_bank_sum overflow",
                ))?;
            unposted_residuals.push(UnpostedResidualFinding {
                bank_line_id: oid,
                booking_date: line.booking_date,
                signed_cash_delta: line.signed_cash_delta(),
                counterparty: line.counterparty.clone(),
                reference: line.reference.clone(),
            });
            unmatched_bank_line_oids.push(oid);
            unmatched_bank_lines.push(line.clone());
        }
    }

    let mut outstanding_book_entries = Vec::new();
    let mut outstanding_book_sum: i128 = 0;

    for entry in book_entries {
        if !matched_book_ordinals.contains(&entry.entry_ordinal) {
            outstanding_book_sum = outstanding_book_sum
                .checked_add(entry.signed_cash_delta())
                .ok_or(ReconciliationError::InvalidField(
                    "outstanding_book_sum overflow",
                ))?;
            outstanding_book_entries.push(entry.clone());
        }
    }

    // Standard reconciliation bridge:
    // adjusted_book_balance = book_closing - outstanding_book + unmatched_bank
    let adjusted_mantissa = book_closing
        .mantissa
        .checked_sub(outstanding_book_sum)
        .and_then(|v| v.checked_add(unmatched_bank_sum))
        .ok_or(ReconciliationError::InvalidField(
            "adjusted_book_balance overflow",
        ))?;
    let adjusted_book_balance = Amount::new(unit, adjusted_mantissa);

    // A period is fully reconciled only when:
    // 1. All bank statement lines are matched to committed book entries (no unposted fee/residual lines).
    // 2. `book_closing - outstanding_book == statement_closing`.
    let is_reconciled = unmatched_bank_lines.is_empty()
        && adjusted_book_balance.mantissa == statement_closing.mantissa;

    let reconciled_through = if is_reconciled {
        bank_lines.iter().map(|l| l.booking_date).max()
    } else {
        None
    };

    let _ = u32::try_from(active_match_oids.len())
        .map_err(|_| ReconciliationError::Overflow("active match count"))?;
    let _ = u32::try_from(unmatched_bank_line_oids.len())
        .map_err(|_| ReconciliationError::Overflow("unmatched bank line count"))?;
    let _ = u32::try_from(outstanding_book_entries.len())
        .map_err(|_| ReconciliationError::Overflow("outstanding book entry count"))?;

    let mut w = Writer::with_capacity(256);
    w.bytes(RECON_FOLD_DOMAIN)
        .u128(account.0)
        .str(&period)
        .u32(unit.0)
        .i128(book_opening.mantissa)
        .i128(book_closing.mantissa)
        .i128(statement_opening.mantissa)
        .i128(statement_closing.mantissa)
        .i128(adjusted_book_balance.mantissa)
        .bool(is_reconciled)
        .opt(reconciled_through.as_ref(), |w, d| {
            w.i32(d.0);
        })
        .u64(evaluated_known_at.0)
        .list(&active_match_oids, |w, oid| {
            w.fixed(&oid.0);
        })
        .list(&unmatched_bank_line_oids, |w, oid| {
            w.fixed(&oid.0);
        })
        .list(&outstanding_book_entries, |w, e| {
            w.u128(e.entry_ref.vid.0).fixed(&e.entry_ref.entry_digest);
        });
    let fold_bytes = w.finish()?;
    let fold_digest = domain_digest(RECON_FOLD_DOMAIN, &[&fold_bytes]);

    Ok(ReconciliationRegister {
        account,
        period,
        unit,
        book_opening,
        book_closing,
        statement_opening,
        statement_closing,
        active_matches,
        unmatched_bank_lines,
        outstanding_book_entries,
        unposted_residuals,
        adjusted_book_balance,
        is_reconciled,
        reconciled_through,
        evaluated_known_at,
        fold_digest,
    })
}

/// Refold and verify a [`ReconciliationRegister`] (`fa verify reconciliation`).
///
/// Fails with [`ReconciliationError::VerificationFailed`] when:
/// - the refolded register differs from `stored`;
/// - any active match's [`DecisionCard`] fails fallback validation or replay;
/// - any bank statement line (such as a fee residual) was not posted as a book
///   entry under a named law (`!refolded.unposted_residuals.is_empty()`); or
/// - `book_closing - outstanding_book != statement_closing`.
#[allow(clippy::too_many_arguments)]
pub fn verify_reconciliation_register(
    stored: &ReconciliationRegister,
    bank_lines: &[BankStatementLine],
    book_entries: &[BookCandidateEntry],
    matches: &[ReconciliationMatch],
    enforced_policy_epoch: [u8; 32],
) -> Result<(), ReconciliationError> {
    let refolded = fold_reconciliation_register(
        stored.account,
        &stored.period,
        stored.unit,
        stored.book_opening,
        stored.book_closing,
        stored.statement_opening,
        stored.statement_closing,
        bank_lines,
        book_entries,
        matches,
        enforced_policy_epoch,
        stored.evaluated_known_at,
    )?;

    if refolded != *stored {
        return Err(ReconciliationError::VerificationFailed(
            "stored reconciliation register differs from its journal refold".into(),
        ));
    }
    if !refolded.unposted_residuals.is_empty() {
        return Err(ReconciliationError::VerificationFailed(format!(
            "{} bank line(s) (including fee/FX residuals) are unmatched/unposted in book",
            refolded.unposted_residuals.len()
        )));
    }
    if !refolded.is_reconciled {
        return Err(ReconciliationError::VerificationFailed(format!(
            "reconciliation out of balance: adjusted book {} != statement closing {}",
            refolded.adjusted_book_balance.mantissa, refolded.statement_closing.mantissa
        )));
    }
    Ok(())
}

/// Enforce the `reconciled_through` soft-lock (plan §15.9): posting on or before
/// `reconciled_through` on a reconciled bank account requires `Op::Reconcile`
/// on `capability`.
pub fn check_reconciled_through_lock(
    reconciled_through: Option<DateDay>,
    effective_date: DateDay,
    book_id: fa_model::Id128,
    principal: VId,
    capability: &Capability,
) -> Result<(), ReconciliationError> {
    let Some(cutoff) = reconciled_through else {
        return Ok(());
    };
    if effective_date <= cutoff {
        let intent = Intent {
            principal,
            trunk: false,
            op: Op::Reconcile,
            book: book_id,
            legs: &[],
        };
        if fa_policy::admit(capability, &intent).is_err() {
            return Err(ReconciliationError::ReconciledPeriodLocked {
                effective_date,
                reconciled_through: cutoff,
            });
        }
    }
    Ok(())
}

/// Purchase order line for three-way matching (`PO <-> Receipt <-> Invoice`, plan §12.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurchaseOrderLine {
    pub po_oid: Oid,
    pub vendor: String,
    pub item_code: String,
    pub quantity: i128,
    pub unit_price: Amount,
}

/// Receiving report line for three-way matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivingReportLine {
    pub receipt_oid: Oid,
    pub po_oid: Oid,
    pub item_code: String,
    pub quantity_received: i128,
}

/// Vendor invoice line for three-way matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VendorInvoiceLine {
    pub invoice_oid: Oid,
    pub po_oid: Oid,
    pub vendor: String,
    pub item_code: String,
    pub quantity_billed: i128,
    pub unit_price_billed: Amount,
    pub total_billed: Amount,
}

/// Outcome of a three-way match (`PO <-> Receipt <-> VendorInvoice`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThreeWayMatchVerdict {
    Matched,
    QuantityVariance {
        po_qty: i128,
        receipt_qty: i128,
        invoice_qty: i128,
    },
    PriceVariance {
        po_unit_price: Amount,
        invoice_unit_price: Amount,
    },
    ExtensionMismatch {
        expected_total: Amount,
        invoice_total: Amount,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreeWayMatchResult {
    pub po_oid: Oid,
    pub receipt_oid: Oid,
    pub invoice_oid: Oid,
    pub verdict: ThreeWayMatchVerdict,
    pub decision_card: DecisionCard,
}

/// Bind the exact selected document lines, not just the invoice identity.
/// One document may contain several lines with the same numerical variance;
/// neither its other lines nor another PO/receipt can reuse this decision.
fn three_way_input_digest(
    po: &PurchaseOrderLine,
    receipt: &ReceivingReportLine,
    invoice: &VendorInvoiceLine,
) -> Result<[u8; 32], ReconciliationError> {
    let mut w = Writer::new();
    w.fixed(&po.po_oid.0)
        .str(&po.vendor)
        .str(&po.item_code)
        .i128(po.quantity)
        .u32(po.unit_price.unit.0)
        .i128(po.unit_price.mantissa)
        .fixed(&receipt.receipt_oid.0)
        .fixed(&receipt.po_oid.0)
        .str(&receipt.item_code)
        .i128(receipt.quantity_received)
        .fixed(&invoice.invoice_oid.0)
        .fixed(&invoice.po_oid.0)
        .str(&invoice.vendor)
        .str(&invoice.item_code)
        .i128(invoice.quantity_billed)
        .u32(invoice.unit_price_billed.unit.0)
        .i128(invoice.unit_price_billed.mantissa)
        .u32(invoice.total_billed.unit.0)
        .i128(invoice.total_billed.mantissa);
    Ok(domain_digest(
        b"fa:three-way-match-input:v1",
        &[&w.finish()?],
    ))
}

/// Execute deterministic three-way matching (`PO <-> Receipt <-> VendorInvoice`)
/// with a replayable [`DecisionCard`] bound to all three selected lines.
///
/// References, vendor and item identities must agree before numerical matching.
/// These are exact source identifiers, not fuzzy matching features. The caller
/// supplies the document lines; this helper does not authenticate document OIDs
/// or prove that a selected line was extracted from a retained document.
#[deny(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
pub fn match_three_way(
    po: &PurchaseOrderLine,
    receipt: &ReceivingReportLine,
    invoice: &VendorInvoiceLine,
    policy_epoch: Option<[u8; 32]>,
    enforced_policy_epoch: [u8; 32],
) -> Result<ThreeWayMatchResult, ReconciliationError> {
    for (valid, field) in [
        (!po.vendor.trim().is_empty(), "three-way PO vendor is empty"),
        (
            !po.item_code.trim().is_empty(),
            "three-way PO item is empty",
        ),
        (receipt.po_oid == po.po_oid, "three-way receipt PO mismatch"),
        (invoice.po_oid == po.po_oid, "three-way invoice PO mismatch"),
        (
            invoice.vendor == po.vendor,
            "three-way invoice vendor mismatch",
        ),
        (
            receipt.item_code == po.item_code,
            "three-way receipt item mismatch",
        ),
        (
            invoice.item_code == po.item_code,
            "three-way invoice item mismatch",
        ),
    ] {
        if !valid {
            return Err(ReconciliationError::InvalidField(field));
        }
    }
    for actual in [invoice.unit_price_billed.unit, invoice.total_billed.unit] {
        if po.unit_price.unit != actual {
            return Err(ReconciliationError::UnitMismatch {
                expected: po.unit_price.unit,
                actual,
            });
        }
    }
    let unit = po.unit_price.unit;
    let po_receipt_diff = po
        .quantity
        .checked_sub(receipt.quantity_received)
        .and_then(i128::checked_abs)
        .ok_or(ReconciliationError::Overflow(
            "three-way PO/receipt quantity difference",
        ))?;
    let receipt_invoice_diff = receipt
        .quantity_received
        .checked_sub(invoice.quantity_billed)
        .and_then(i128::checked_abs)
        .ok_or(ReconciliationError::Overflow(
            "three-way receipt/invoice quantity difference",
        ))?;
    let qty_diff =
        po_receipt_diff
            .checked_add(receipt_invoice_diff)
            .ok_or(ReconciliationError::Overflow(
                "three-way quantity difference total",
            ))?;
    let price_diff = po
        .unit_price
        .mantissa
        .checked_sub(invoice.unit_price_billed.mantissa)
        .and_then(i128::checked_abs)
        .ok_or(ReconciliationError::Overflow(
            "three-way unit price difference",
        ))?;
    let expected_total = invoice
        .quantity_billed
        .checked_mul(invoice.unit_price_billed.mantissa)
        .ok_or(ReconciliationError::Overflow("three-way invoice extension"))?;

    let verdict = if po.quantity != receipt.quantity_received
        || receipt.quantity_received != invoice.quantity_billed
    {
        ThreeWayMatchVerdict::QuantityVariance {
            po_qty: po.quantity,
            receipt_qty: receipt.quantity_received,
            invoice_qty: invoice.quantity_billed,
        }
    } else if po.unit_price.mantissa != invoice.unit_price_billed.mantissa {
        ThreeWayMatchVerdict::PriceVariance {
            po_unit_price: po.unit_price,
            invoice_unit_price: invoice.unit_price_billed,
        }
    } else if expected_total != invoice.total_billed.mantissa {
        ThreeWayMatchVerdict::ExtensionMismatch {
            expected_total: Amount::new(unit, expected_total),
            invoice_total: invoice.total_billed,
        }
    } else {
        ThreeWayMatchVerdict::Matched
    };

    let features = vec![
        DecisionFeature {
            name: "qty_diff".to_string(),
            value: qty_diff,
            advisory: false,
        },
        DecisionFeature {
            name: "price_diff".to_string(),
            value: price_diff,
            advisory: false,
        },
    ];
    let candidates = vec![DecisionCandidate {
        action: DecisionPolicyRow::for_kind(DecisionKind::BankMatchHeuristic)
            .pinned_fallback_action
            .to_string(),
        parameter: 0,
        analytic_score: if verdict == ThreeWayMatchVerdict::Matched {
            1_000
        } else {
            0
        },
    }];
    let card = decide_bank_match(
        policy_epoch,
        enforced_policy_epoch,
        three_way_input_digest(po, receipt, invoice)?,
        candidates,
        features,
        BenefitInterval {
            lower_bps: 200,
            upper_bps: 600,
        },
    );
    card.validate_fallback()?;
    card.verify_replay(enforced_policy_epoch)?;

    Ok(ThreeWayMatchResult {
        po_oid: po.po_oid,
        receipt_oid: receipt.receipt_oid,
        invoice_oid: invoice.invoice_oid,
        verdict,
        decision_card: card,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_policy::Steward;
    use fa_reference::reconciliation::{
        RefBankLine, RefBookEntry, RefThreeWayVerdict, naive_fallback_match,
        naive_reconciliation_fold, naive_three_way_match,
    };

    fn fixture_epoch() -> [u8; 32] {
        Steward::embedded().unwrap().policy_oid
    }

    #[test]
    fn ambiguity_eligibility_agrees_with_pinned_matching_before_consumption() {
        let mut line = BankStatementLine {
            statement_oid: Oid([41; 32]),
            statement_seq: 1,
            line_ordinal: 1,
            booking_date: DateDay(100),
            value_date: DateDay(100),
            side: Side::Credit,
            amount: Amount::new(UnitId(1), 100),
            counterparty: "same payee".into(),
            reference: "INV-100".into(),
        };
        let mut entry = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(42),
                entry_digest: [43; 32],
            },
            entry_ordinal: 1,
            effective_date: DateDay(99),
            side: Side::Debit,
            amount: line.amount,
            counterparty: "same payee".into(),
            reference: "inv-100".into(),
        };
        let config = MatcherConfig {
            policy_epoch: None,
            enforced_policy_epoch: fixture_epoch(),
            max_date_window_days: 1,
            pinned_fallback_only: true,
            advisory_learned_scores_bps: BTreeMap::new(),
        };
        let check = |line: &BankStatementLine, entry: &BookCandidateEntry, expected: bool| {
            assert_eq!(pinned_bank_candidate(line, entry, 1).unwrap(), expected);
            let result = match_bank_lines(
                std::slice::from_ref(line),
                std::slice::from_ref(entry),
                &config,
                VId(7),
            )
            .unwrap();
            assert_eq!(result[0].matched_entry_ordinal.is_some(), expected);
            result[0]
                .decision_card
                .verify_replay(config.enforced_policy_epoch)
                .unwrap();
        };
        check(&line, &entry, true);
        entry.reference = "DIFFERENT".into();
        check(&line, &entry, false); // Counterparty similarity cannot override the pinned reference.
        line.reference.clear();
        check(&line, &entry, true);
        entry.side = Side::Credit;
        check(&line, &entry, false);
        entry.side = Side::Debit;
        entry.effective_date = DateDay(98);
        check(&line, &entry, false);
        entry.effective_date = DateDay(100);
        entry.amount.mantissa = 99;
        check(&line, &entry, false);
        entry.amount = Amount::new(UnitId(2), 100);
        assert!(matches!(
            pinned_bank_candidate(&line, &entry, 1),
            Err(ReconciliationError::UnitMismatch { .. })
        ));
    }

    #[test]
    fn date_window_comparison_handles_the_complete_civil_day_domain() {
        let epoch = fixture_epoch();
        let line = BankStatementLine {
            statement_oid: Oid([31; 32]),
            statement_seq: 1,
            line_ordinal: 1,
            booking_date: DateDay(i32::MAX),
            value_date: DateDay(i32::MAX),
            side: Side::Credit,
            amount: Amount::new(UnitId(1), 100),
            counterparty: String::new(),
            reference: "same".into(),
        };
        let entry = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(32),
                entry_digest: [33; 32],
            },
            entry_ordinal: 1,
            effective_date: DateDay(i32::MIN),
            side: Side::Debit,
            amount: line.amount,
            counterparty: String::new(),
            reference: "same".into(),
        };
        let config = MatcherConfig {
            policy_epoch: None,
            enforced_policy_epoch: epoch,
            max_date_window_days: i32::MAX,
            pinned_fallback_only: true,
            advisory_learned_scores_bps: BTreeMap::new(),
        };
        let proposed = match_bank_lines(&[line], &[entry], &config, VId(7)).unwrap();
        assert_eq!(proposed.len(), 1);
        assert!(proposed[0].book_entry_refs.is_empty());
        proposed[0].decision_card.verify_replay(epoch).unwrap();
    }

    #[test]
    fn reconciliation_fold_refuses_an_invalid_outstanding_cash_amount() {
        let unit = UnitId(1);
        let invalid_entry = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(101),
                entry_digest: [0xA1; 32],
            },
            entry_ordinal: 1,
            effective_date: DateDay(100),
            side: Side::Credit,
            amount: Amount::new(unit, i128::MIN),
            counterparty: String::new(),
            reference: String::new(),
        };
        let zero = Amount::zero(unit);
        assert!(matches!(
            fold_reconciliation_register(
                VId(1000),
                "2026-03",
                unit,
                zero,
                zero,
                zero,
                zero,
                &[],
                &[invalid_entry],
                &[],
                fixture_epoch(),
                CommitSeq(25),
            ),
            Err(ReconciliationError::InvalidField("book entry amount"))
        ));
    }

    #[test]
    fn pinned_fallback_matches_unambiguous_lines_replays_cards_and_agrees_with_fa_reference() {
        let epoch = fixture_epoch();
        let usd = UnitId(1);
        let stmt_oid = Oid([0x10; 32]);

        let b1 = BankStatementLine {
            statement_oid: stmt_oid,
            statement_seq: 1,
            line_ordinal: 1,
            booking_date: DateDay::from_ymd(2026, 3, 10).unwrap(),
            value_date: DateDay::from_ymd(2026, 3, 10).unwrap(),
            side: Side::Credit, // +$500.00 customer deposit
            amount: Amount::new(usd, 50_000),
            counterparty: "Acme Corp., Inc.".into(),
            reference: "INV-100".into(),
        };
        let b2 = BankStatementLine {
            statement_oid: stmt_oid,
            statement_seq: 1,
            line_ordinal: 2,
            booking_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            value_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            side: Side::Debit, // -$200.00 vendor payment
            amount: Amount::new(usd, 20_000),
            counterparty: "Cloud Hosting LLC".into(),
            reference: "BILL-200".into(),
        };
        let bank_lines = vec![b1.clone(), b2.clone()];

        let e1 = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(101),
                entry_digest: [0xA1; 32],
            },
            entry_ordinal: 1,
            effective_date: DateDay::from_ymd(2026, 3, 9).unwrap(),
            side: Side::Debit, // +$500.00 Debit to Cash
            amount: Amount::new(usd, 50_000),
            counterparty: "ACME CORP".into(),
            reference: "inv-100".into(),
        };
        let e2 = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(102),
                entry_digest: [0xA2; 32],
            },
            entry_ordinal: 2,
            effective_date: DateDay::from_ymd(2026, 3, 14).unwrap(),
            side: Side::Credit, // -$200.00 Credit to Cash
            amount: Amount::new(usd, 20_000),
            counterparty: "Cloud Hosting".into(),
            reference: "BILL-200".into(),
        };
        // Deposit in transit (+$100.00 in book, not yet on bank statement)
        let e3_outstanding = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(103),
                entry_digest: [0xA3; 32],
            },
            entry_ordinal: 3,
            effective_date: DateDay::from_ymd(2026, 3, 30).unwrap(),
            side: Side::Debit,
            amount: Amount::new(usd, 10_000),
            counterparty: "Late Customer".into(),
            reference: "INV-101".into(),
        };
        let book_entries = vec![e1, e2, e3_outstanding];

        // Run under pinned fallback alone (learned features disabled).
        let config = MatcherConfig {
            policy_epoch: Some(epoch),
            enforced_policy_epoch: epoch,
            max_date_window_days: 5,
            pinned_fallback_only: true,
            advisory_learned_scores_bps: BTreeMap::new(),
        };
        let matches = match_bank_lines(&bank_lines, &book_entries, &config, VId(7)).unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].matched_entry_ordinal, Some(1));
        assert_eq!(matches[1].matched_entry_ordinal, Some(2));
        assert!(matches[0].decision_card.used_fallback());
        assert!(matches[1].decision_card.used_fallback());

        // Differential check against fa_reference::reconciliation::naive_fallback_match.
        let ref_bank: Vec<RefBankLine> = bank_lines
            .iter()
            .map(|l| RefBankLine {
                line_id: l.oid().unwrap().0,
                booking_date: l.booking_date,
                signed_mantissa: l.signed_cash_delta(),
                reference: l.reference.clone(),
            })
            .collect();
        let ref_book: Vec<RefBookEntry> = book_entries
            .iter()
            .map(|e| RefBookEntry {
                entry_ordinal: e.entry_ordinal,
                effective_date: e.effective_date,
                signed_mantissa: e.signed_cash_delta(),
                reference: e.reference.clone(),
            })
            .collect();
        let oracle_matches = naive_fallback_match(&ref_bank, &ref_book, 5);
        for (m, (oid, ord)) in matches.iter().zip(oracle_matches.iter()) {
            assert_eq!(m.bank_line_ids[0].0, *oid);
            assert_eq!(m.matched_entry_ordinal, *ord);
            m.decision_card.verify_replay(epoch).unwrap();
        }

        // Fold reconciliation register:
        // Opening = $1,000.00 (100_000).
        // Book closing = 100_000 + 50_000 - 20_000 + 10_000 = 140_000.
        // Statement closing = 100_000 + 50_000 - 20_000 = 130_000.
        // Outstanding book = +10_000 (e3_outstanding).
        // Adjusted book = 140_000 - 10_000 = 130_000 == Statement closing!
        let reg = fold_reconciliation_register(
            VId(1000),
            "2026-03",
            usd,
            Amount::new(usd, 100_000),
            Amount::new(usd, 140_000),
            Amount::new(usd, 100_000),
            Amount::new(usd, 130_000),
            &bank_lines,
            &book_entries,
            &matches,
            epoch,
            CommitSeq(25),
        )
        .unwrap();
        assert!(reg.is_reconciled);
        assert_eq!(reg.outstanding_book_entries.len(), 1);
        assert_eq!(reg.unmatched_bank_lines.len(), 0);
        assert_eq!(
            reg.reconciled_through,
            Some(DateDay::from_ymd(2026, 3, 15).unwrap())
        );

        let oracle_fold =
            naive_reconciliation_fold(140_000, 130_000, &ref_bank, &ref_book, &oracle_matches);
        assert_eq!(oracle_fold.ties_to_statement, reg.is_reconciled);
        assert_eq!(
            oracle_fold.adjusted_book_balance,
            reg.adjusted_book_balance.mantissa
        );

        // Verify reconciliation succeeds.
        verify_reconciliation_register(&reg, &bank_lines, &book_entries, &matches, epoch).unwrap();
    }

    #[test]
    fn split_cash_legs_fold_and_verify_at_their_selected_ordinals() {
        let unit = UnitId(1);
        let amount = |mantissa| Amount::new(unit, mantissa);
        let line = BankStatementLine {
            statement_oid: Oid([1; 32]),
            statement_seq: 1,
            line_ordinal: 1,
            booking_date: DateDay(12),
            value_date: DateDay(12),
            side: Side::Credit,
            amount: amount(40),
            counterparty: String::new(),
            reference: "B".into(),
        };
        let leg = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(3),
                entry_digest: [4; 32],
            },
            entry_ordinal: 7,
            effective_date: DateDay(12),
            side: Side::Debit,
            amount: amount(40),
            counterparty: String::new(),
            reference: "B".into(),
        };
        let other = BookCandidateEntry {
            entry_ordinal: 19,
            amount: amount(60),
            reference: "A".into(),
            ..leg.clone()
        };
        // Ordinals remain the original candidate numbers after earlier
        // confirmations remove candidates; neither need be a slice index.
        let entries = vec![other.clone(), leg.clone()];
        let lines = vec![line];
        let epoch = fixture_epoch();
        let config = MatcherConfig {
            policy_epoch: None,
            enforced_policy_epoch: epoch,
            max_date_window_days: 1,
            pinned_fallback_only: true,
            advisory_learned_scores_bps: BTreeMap::new(),
        };
        let matches = match_bank_lines(&lines, &entries, &config, VId(8)).unwrap();
        let fold = |lines: &[BankStatementLine],
                    entries: &[BookCandidateEntry],
                    matches: &[ReconciliationMatch]| {
            fold_reconciliation_register(
                VId(5),
                "2026-01",
                unit,
                amount(0),
                amount(100),
                amount(0),
                amount(40),
                lines,
                entries,
                matches,
                epoch,
                CommitSeq(13),
            )
        };
        let mut register = fold(&lines, &entries, &matches).unwrap();
        assert!(register.is_reconciled);
        assert_eq!(
            register.outstanding_book_entries.as_slice(),
            std::slice::from_ref(&other)
        );
        assert_eq!(register.adjusted_book_balance, amount(40));
        verify_reconciliation_register(&register, &lines, &entries, &matches, epoch).unwrap();
        register.outstanding_book_entries[0] = leg;
        assert!(
            verify_reconciliation_register(&register, &lines, &entries, &matches, epoch).is_err()
        );

        let mut mismatched = matches[0].clone();
        mismatched.matched_entry_ordinal = None;
        assert!(fold(&lines, &entries, &[mismatched.clone()]).is_err());
        mismatched.matched_entry_ordinal = Some(other.entry_ordinal);
        assert!(fold(&lines, &entries, &[mismatched]).is_err());

        // An equal amount and common EntryRef cannot substitute for the
        // actual winning cash leg. Give the alternative the same amount
        // but a conflicting reference, then also test an eligible tied leg.
        for alternative_reference in ["A", "B"] {
            let mut alternatives = entries.clone();
            alternatives[0].amount = lines[0].amount;
            alternatives[0].reference = alternative_reference.into();
            let genuine = match_bank_lines(&lines, &alternatives, &config, VId(8)).unwrap();
            assert_eq!(genuine[0].matched_entry_ordinal, Some(7));
            fold(&lines, &alternatives, &genuine).unwrap();
            let mut substituted = genuine[0].clone();
            substituted.matched_entry_ordinal = Some(19);
            assert!(matches!(
                fold(&lines, &alternatives, &[substituted]),
                Err(ReconciliationError::InvalidField(
                    "bank match decision winner"
                ))
            ));
        }
        // A valid, independently replayable card from another source line
        // cannot authorize clearing this one, even with identical amounts.
        let other_line = BankStatementLine {
            line_ordinal: 37,
            ..lines[0].clone()
        };
        let unrelated = match_bank_lines(&[other_line], &entries, &config, VId(8)).unwrap();
        let mut transplanted = matches[0].clone();
        transplanted.decision_card = unrelated[0].decision_card.clone();
        assert!(matches!(
            fold(&lines, &entries, &[transplanted]),
            Err(ReconciliationError::InvalidField(
                "bank match decision subject"
            ))
        ));

        let second = BankStatementLine {
            line_ordinal: 2,
            ..lines[0].clone()
        };
        let mut competing =
            match_bank_lines(core::slice::from_ref(&second), &entries, &config, VId(8)).unwrap();
        competing.push(matches[0].clone());
        assert!(matches!(
            fold(&[lines[0].clone(), second], &entries, &competing),
            Err(ReconciliationError::InvalidField(
                "cash leg matched more than once"
            ))
        ));
    }

    #[test]
    fn planted_negatives_missing_fallback_modified_amount_and_unposted_fee_residual() {
        let epoch = fixture_epoch();
        let usd = UnitId(1);
        let stmt_oid = Oid([0x20; 32]);

        let b1 = BankStatementLine {
            statement_oid: stmt_oid,
            statement_seq: 1,
            line_ordinal: 1,
            booking_date: DateDay::from_ymd(2026, 3, 10).unwrap(),
            value_date: DateDay::from_ymd(2026, 3, 10).unwrap(),
            side: Side::Credit,
            amount: Amount::new(usd, 50_000),
            counterparty: "Acme".into(),
            reference: "INV-1".into(),
        };
        let fee_line = BankStatementLine {
            statement_oid: stmt_oid,
            statement_seq: 1,
            line_ordinal: 2,
            booking_date: DateDay::from_ymd(2026, 3, 11).unwrap(),
            value_date: DateDay::from_ymd(2026, 3, 11).unwrap(),
            side: Side::Debit, // -$25.00 bank wire fee not posted in book
            amount: Amount::new(usd, 2_500),
            counterparty: "Bank Fee".into(),
            reference: "FEE-1".into(),
        };
        let e1 = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(201),
                entry_digest: [0xB1; 32],
            },
            entry_ordinal: 1,
            effective_date: DateDay::from_ymd(2026, 3, 10).unwrap(),
            side: Side::Debit,
            amount: Amount::new(usd, 50_000),
            counterparty: "Acme".into(),
            reference: "INV-1".into(),
        };

        let config = MatcherConfig {
            policy_epoch: Some(epoch),
            enforced_policy_epoch: epoch,
            max_date_window_days: 3,
            pinned_fallback_only: true,
            advisory_learned_scores_bps: BTreeMap::new(),
        };
        let matches = match_bank_lines(
            &[b1.clone(), fee_line.clone()],
            std::slice::from_ref(&e1),
            &config,
            VId(7),
        )
        .unwrap();

        // 1. Planted negative: a card whose fallback is removed/altered is refused at registration.
        let mut tampered_card = matches[0].decision_card.clone();
        tampered_card.fallback.action = String::new();
        assert!(matches!(
            tampered_card.validate_fallback(),
            Err(DecisionReplayError::FallbackMissingOrInvalid { .. })
        ));

        // 2. Planted negative: a match that would change a committed amount is refused.
        assert!(matches!(
            verify_match_preserves_committed_amounts(
                &e1,
                Amount::new(usd, 47_500),
                &matches[0].decision_card
            ),
            Err(ReconciliationError::AmountModified { .. })
        ));

        // 3. Planted negative: a fee residual not posted under a law leaves the register
        // with unposted_residuals and `verify_reconciliation_register` catches it.
        let all_bank = [b1, fee_line];
        let all_book = [e1];
        let reg_unposted = fold_reconciliation_register(
            VId(1000),
            "2026-03",
            usd,
            Amount::new(usd, 100_000),
            Amount::new(usd, 150_000),
            Amount::new(usd, 100_000),
            Amount::new(usd, 147_500),
            &all_bank,
            &all_book,
            &matches,
            epoch,
            CommitSeq(30),
        )
        .unwrap();
        assert!(!reg_unposted.is_reconciled);
        assert_eq!(reg_unposted.unposted_residuals.len(), 1);
        let err =
            verify_reconciliation_register(&reg_unposted, &all_bank, &all_book, &matches, epoch)
                .unwrap_err();
        assert!(matches!(err, ReconciliationError::VerificationFailed(_)));

        // A claimed fee must resolve to its own committed cash leg. It
        // cannot clear the line merely by supplying a law and signed number.
        let deposit = &all_bank[0];
        let mut combined = matches[0].clone();
        combined.bank_line_ids.push(all_bank[1].oid().unwrap());
        let fee_leg = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(202),
                entry_digest: [0xB2; 32],
            },
            entry_ordinal: 2,
            side: Side::Credit,
            amount: all_bank[1].amount,
            ..all_book[0].clone()
        };
        combined.residual = Some(ResidualExplanation {
            residual_entry_ref: fee_leg.entry_ref,
            signed_cash_delta: -2_500,
            law_id: "explicit fee".into(),
        });
        let by_line = BTreeMap::from([
            (deposit.oid().unwrap(), deposit.clone()),
            (all_bank[1].oid().unwrap(), all_bank[1].clone()),
        ]);
        let mut by_ref = BTreeMap::from([(all_book[0].entry_ref, all_book[0].clone())]);
        assert!(combined.validate(epoch, &by_line, &by_ref).is_err());
        by_ref.insert(fee_leg.entry_ref, fee_leg.clone());
        combined.validate(epoch, &by_line, &by_ref).unwrap();
        by_ref.get_mut(&fee_leg.entry_ref).unwrap().side = Side::Debit;
        assert!(combined.validate(epoch, &by_line, &by_ref).is_err());
    }

    #[test]
    fn three_way_matching_verifies_po_receipt_invoice_and_agrees_with_oracle() {
        let epoch = fixture_epoch();
        let usd = UnitId(1);
        let po = PurchaseOrderLine {
            po_oid: Oid([1; 32]),
            vendor: "Acme Supplies".into(),
            item_code: "SKU-100".into(),
            quantity: 10,
            unit_price: Amount::new(usd, 1_500),
        };
        let receipt = ReceivingReportLine {
            receipt_oid: Oid([2; 32]),
            po_oid: po.po_oid,
            item_code: "SKU-100".into(),
            quantity_received: 10,
        };
        let invoice_ok = VendorInvoiceLine {
            invoice_oid: Oid([3; 32]),
            po_oid: po.po_oid,
            vendor: "Acme Supplies".into(),
            item_code: "SKU-100".into(),
            quantity_billed: 10,
            unit_price_billed: Amount::new(usd, 1_500),
            total_billed: Amount::new(usd, 15_000),
        };

        let res_ok = match_three_way(&po, &receipt, &invoice_ok, Some(epoch), epoch).unwrap();
        assert_eq!(res_ok.verdict, ThreeWayMatchVerdict::Matched);
        assert_eq!(
            naive_three_way_match(10, 1_500, 10, 10, 1_500, 15_000),
            RefThreeWayVerdict::Matched
        );

        let mut invoice_price_var = invoice_ok;
        invoice_price_var.unit_price_billed = Amount::new(usd, 1_600);
        invoice_price_var.total_billed = Amount::new(usd, 16_000);
        let res_var =
            match_three_way(&po, &receipt, &invoice_price_var, Some(epoch), epoch).unwrap();
        assert_eq!(
            res_var.verdict,
            ThreeWayMatchVerdict::PriceVariance {
                po_unit_price: Amount::new(usd, 1_500),
                invoice_unit_price: Amount::new(usd, 1_600),
            }
        );
        assert_eq!(
            naive_three_way_match(10, 1_500, 10, 10, 1_600, 16_000),
            RefThreeWayVerdict::PriceVariance {
                po_unit_price: 1_500,
                invoice_unit_price: 1_600,
            }
        );
    }

    fn three_way_sources() -> (PurchaseOrderLine, ReceivingReportLine, VendorInvoiceLine) {
        let po = PurchaseOrderLine {
            po_oid: Oid([1; 32]),
            vendor: "Acme Supplies".into(),
            item_code: "SKU-100".into(),
            quantity: 10,
            unit_price: Amount::new(UnitId(1), 1_500),
        };
        let receipt = ReceivingReportLine {
            receipt_oid: Oid([2; 32]),
            po_oid: po.po_oid,
            item_code: po.item_code.clone(),
            quantity_received: po.quantity,
        };
        let invoice = VendorInvoiceLine {
            invoice_oid: Oid([3; 32]),
            po_oid: po.po_oid,
            vendor: po.vendor.clone(),
            item_code: po.item_code.clone(),
            quantity_billed: po.quantity,
            unit_price_billed: po.unit_price,
            total_billed: Amount::new(UnitId(1), 15_000),
        };
        (po, receipt, invoice)
    }

    #[test]
    fn three_way_equal_numbers_cannot_match_unrelated_documents_or_items() {
        let epoch = fixture_epoch();
        for (mutation, expected) in [
            (0, "three-way receipt PO mismatch"),
            (1, "three-way invoice PO mismatch"),
            (2, "three-way invoice vendor mismatch"),
            (3, "three-way receipt item mismatch"),
            (4, "three-way invoice item mismatch"),
            (5, "three-way PO vendor is empty"),
            (6, "three-way PO item is empty"),
        ] {
            let (mut po, mut receipt, mut invoice) = three_way_sources();
            match mutation {
                0 => receipt.po_oid = Oid([9; 32]),
                1 => invoice.po_oid = Oid([9; 32]),
                2 => invoice.vendor = "Other vendor".into(),
                3 => receipt.item_code = "SKU-200".into(),
                4 => invoice.item_code = "SKU-200".into(),
                5 => {
                    po.vendor = " ".into();
                    invoice.vendor = po.vendor.clone();
                }
                6 => {
                    po.item_code.clear();
                    receipt.item_code.clear();
                    invoice.item_code.clear();
                }
                _ => unreachable!(),
            }
            assert_eq!(
                match_three_way(&po, &receipt, &invoice, Some(epoch), epoch),
                Err(ReconciliationError::InvalidField(expected)),
                "identity mutation {mutation}",
            );
        }
    }

    #[test]
    fn three_way_decisions_bind_every_source_and_selected_line() {
        let epoch = fixture_epoch();
        let (po, receipt, invoice) = three_way_sources();
        let original = match_three_way(&po, &receipt, &invoice, Some(epoch), epoch).unwrap();
        assert_eq!(original.verdict, ThreeWayMatchVerdict::Matched);
        assert_eq!(
            original,
            match_three_way(&po, &receipt, &invoice, Some(epoch), epoch).unwrap(),
        );
        for mutation in 0..9 {
            let (mut po, mut receipt, mut invoice) = three_way_sources();
            match mutation {
                0 => {
                    po.po_oid = Oid([9; 32]);
                    receipt.po_oid = po.po_oid;
                    invoice.po_oid = po.po_oid;
                }
                1 => receipt.receipt_oid = Oid([9; 32]),
                2 => invoice.invoice_oid = Oid([9; 32]),
                3 => {
                    po.vendor = "Other vendor".into();
                    invoice.vendor = po.vendor.clone();
                }
                4 => {
                    po.item_code = "SKU-200".into();
                    receipt.item_code = po.item_code.clone();
                    invoice.item_code = po.item_code.clone();
                }
                5 => {
                    po.quantity = 20;
                    receipt.quantity_received = 20;
                    invoice.quantity_billed = 20;
                    invoice.total_billed.mantissa = 30_000;
                }
                6 => {
                    po.unit_price.unit = UnitId(2);
                    invoice.unit_price_billed.unit = UnitId(2);
                    invoice.total_billed.unit = UnitId(2);
                }
                7 => {
                    po.unit_price.mantissa = 2_000;
                    invoice.unit_price_billed.mantissa = 2_000;
                    invoice.total_billed.mantissa = 20_000;
                }
                8 => invoice.total_billed.mantissa = 14_999,
                _ => unreachable!(),
            }
            let changed = match_three_way(&po, &receipt, &invoice, Some(epoch), epoch).unwrap();
            // All these changes keep qty_diff and price_diff at zero. They
            // must still change the replay input, including a changed receipt
            // or a different line in the very same invoice document.
            assert_eq!(
                changed.decision_card.features,
                original.decision_card.features
            );
            assert_ne!(changed.decision_card.state, original.decision_card.state);
            changed.decision_card.verify_replay(epoch).unwrap();
        }
    }

    #[test]
    fn three_way_reports_the_unit_that_actually_disagrees() {
        let epoch = fixture_epoch();
        let (po, receipt, invoice) = three_way_sources();
        for price_unit in [true, false] {
            let mut invoice = invoice.clone();
            if price_unit {
                invoice.unit_price_billed.unit = UnitId(2);
            } else {
                invoice.total_billed.unit = UnitId(2);
            }
            assert_eq!(
                match_three_way(&po, &receipt, &invoice, Some(epoch), epoch),
                Err(ReconciliationError::UnitMismatch {
                    expected: UnitId(1),
                    actual: UnitId(2),
                }),
            );
        }
    }

    #[test]
    fn three_way_overflow_is_refused() {
        let epoch = fixture_epoch();
        let unit = UnitId(1);
        let po = PurchaseOrderLine {
            po_oid: Oid([1; 32]),
            vendor: "boundary vendor".into(),
            item_code: "one item".into(),
            quantity: 1,
            unit_price: Amount::new(unit, 1),
        };
        let receipt = ReceivingReportLine {
            receipt_oid: Oid([2; 32]),
            po_oid: po.po_oid,
            item_code: po.item_code.clone(),
            quantity_received: 1,
        };
        let invoice = VendorInvoiceLine {
            invoice_oid: Oid([3; 32]),
            po_oid: po.po_oid,
            vendor: po.vendor.clone(),
            item_code: po.item_code.clone(),
            quantity_billed: 1,
            unit_price_billed: Amount::new(unit, 1),
            total_billed: Amount::new(unit, 1),
        };
        for (po_qty, receipt_qty, invoice_qty, po_price, invoice_price, operation) in [
            (
                i128::MAX,
                i128::MIN,
                0,
                1,
                1,
                "three-way PO/receipt quantity difference",
            ),
            (
                i128::MIN,
                0,
                0,
                1,
                1,
                "three-way PO/receipt quantity difference",
            ),
            (
                0,
                0,
                i128::MIN,
                1,
                1,
                "three-way receipt/invoice quantity difference",
            ),
            (
                i128::MAX,
                0,
                i128::MAX,
                0,
                0,
                "three-way quantity difference total",
            ),
            (1, 1, 1, i128::MIN, 0, "three-way unit price difference"),
            (1, 1, 1, i128::MAX, -1, "three-way unit price difference"),
            (
                i128::MAX,
                i128::MAX,
                i128::MAX,
                2,
                2,
                "three-way invoice extension",
            ),
        ] {
            let mut po = po.clone();
            let mut receipt = receipt.clone();
            let mut invoice = invoice.clone();
            po.quantity = po_qty;
            receipt.quantity_received = receipt_qty;
            invoice.quantity_billed = invoice_qty;
            po.unit_price.mantissa = po_price;
            invoice.unit_price_billed.mantissa = invoice_price;
            assert_eq!(
                match_three_way(&po, &receipt, &invoice, Some(epoch), epoch),
                Err(ReconciliationError::Overflow(operation)),
                "PO {po_qty}/{po_price}; receipt {receipt_qty}; invoice {invoice_qty}/{invoice_price}",
            );
        }

        // Exact boundary values remain usable; overflow hardening must not
        // silently shrink the representable invoice domain.
        let mut po = po;
        let mut receipt = receipt;
        let mut invoice = invoice;
        po.quantity = i128::MAX;
        receipt.quantity_received = i128::MAX;
        invoice.quantity_billed = i128::MAX;
        invoice.total_billed.mantissa = i128::MAX;
        let matched = match_three_way(&po, &receipt, &invoice, Some(epoch), epoch).unwrap();
        assert_eq!(matched.verdict, ThreeWayMatchVerdict::Matched);
        matched.decision_card.verify_replay(epoch).unwrap();
    }

    #[test]
    fn reconciliation_fold_refuses_duplicates_overlaps_and_tampered_stored_fields() {
        let epoch = fixture_epoch();
        let usd = UnitId(1);
        let stmt_oid = Oid([0x55; 32]);
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();

        let b1 = BankStatementLine {
            statement_oid: stmt_oid,
            statement_seq: 1,
            line_ordinal: 1,
            booking_date: day,
            value_date: day,
            side: Side::Credit,
            amount: Amount::new(usd, 10_000),
            counterparty: "Acme".into(),
            reference: "INV-1".into(),
        };
        let b2 = BankStatementLine {
            statement_oid: stmt_oid,
            statement_seq: 1,
            line_ordinal: 2,
            booking_date: day,
            value_date: day,
            side: Side::Credit,
            amount: Amount::new(usd, 10_000),
            counterparty: "Beta".into(),
            reference: "INV-2".into(),
        };
        let e1 = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(501),
                entry_digest: [0xC1; 32],
            },
            entry_ordinal: 1,
            effective_date: day,
            side: Side::Debit,
            amount: Amount::new(usd, 10_000),
            counterparty: "Acme".into(),
            reference: "INV-1".into(),
        };
        let e2 = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(502),
                entry_digest: [0xC2; 32],
            },
            entry_ordinal: 2,
            effective_date: day,
            side: Side::Debit,
            amount: Amount::new(usd, 10_000),
            counterparty: "Beta".into(),
            reference: "INV-2".into(),
        };
        let e_double = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(503),
                entry_digest: [0xC3; 32],
            },
            entry_ordinal: 3,
            effective_date: day,
            side: Side::Debit,
            amount: Amount::new(usd, 20_000),
            counterparty: "Combined".into(),
            reference: "INV-DOUBLE".into(),
        };

        let config = MatcherConfig {
            policy_epoch: Some(epoch),
            enforced_policy_epoch: epoch,
            max_date_window_days: 3,
            pinned_fallback_only: true,
            advisory_learned_scores_bps: BTreeMap::new(),
        };
        let matches = match_bank_lines(
            &[b1.clone(), b2.clone()],
            &[e1.clone(), e2.clone()],
            &config,
            VId(7),
        )
        .unwrap();
        assert_eq!(matches.len(), 2);

        // Positive control: distinct inputs and disjoint matches fold and verify cleanly.
        let reg = fold_reconciliation_register(
            VId(1000),
            "2026-03",
            usd,
            Amount::zero(usd),
            Amount::new(usd, 20_000),
            Amount::zero(usd),
            Amount::new(usd, 20_000),
            &[b1.clone(), b2.clone()],
            &[e1.clone(), e2.clone()],
            &matches,
            epoch,
            CommitSeq(10),
        )
        .unwrap();
        assert!(reg.is_reconciled);
        verify_reconciliation_register(
            &reg,
            &[b1.clone(), b2.clone()],
            &[e1.clone(), e2.clone()],
            &matches,
            epoch,
        )
        .unwrap();

        // Duplicate bank statement lines are refused.
        assert_eq!(
            fold_reconciliation_register(
                VId(1000),
                "2026-03",
                usd,
                Amount::zero(usd),
                Amount::new(usd, 10_000),
                Amount::zero(usd),
                Amount::new(usd, 10_000),
                &[b1.clone(), b1.clone()],
                std::slice::from_ref(&e1),
                &[],
                epoch,
                CommitSeq(10),
            ),
            Err(ReconciliationError::InvalidField(
                "duplicate bank statement line"
            ))
        );

        // Duplicate book entries are refused.
        assert_eq!(
            fold_reconciliation_register(
                VId(1000),
                "2026-03",
                usd,
                Amount::zero(usd),
                Amount::new(usd, 10_000),
                Amount::zero(usd),
                Amount::new(usd, 10_000),
                std::slice::from_ref(&b1),
                &[e1.clone(), e1.clone()],
                &[],
                epoch,
                CommitSeq(10),
            ),
            Err(ReconciliationError::InvalidField("duplicate book entry"))
        );

        // Intra-match duplicate bank line IDs cannot double-count a single $100 bank line to match $200.
        let mut dup_bank_in_match = matches[0].clone();
        dup_bank_in_match.bank_line_ids = vec![b1.oid().unwrap(), b1.oid().unwrap()];
        dup_bank_in_match.book_entry_refs = vec![e_double.entry_ref];
        assert_eq!(
            fold_reconciliation_register(
                VId(1000),
                "2026-03",
                usd,
                Amount::zero(usd),
                Amount::new(usd, 20_000),
                Amount::zero(usd),
                Amount::new(usd, 10_000),
                std::slice::from_ref(&b1),
                std::slice::from_ref(&e_double),
                &[dup_bank_in_match],
                epoch,
                CommitSeq(10),
            ),
            Err(ReconciliationError::InvalidField(
                "duplicate bank_line_id in match"
            ))
        );

        // Two non-superseding active matches cannot double-match the same bank statement line.
        let mut e2_for_b1 = e2.clone();
        e2_for_b1.counterparty = b1.counterparty.clone();
        e2_for_b1.reference = b1.reference.clone();
        let overlap_bank = match_bank_lines(
            std::slice::from_ref(&b1),
            std::slice::from_ref(&e2_for_b1),
            &config,
            VId(7),
        )
        .unwrap()
        .pop()
        .unwrap();
        assert_eq!(
            fold_reconciliation_register(
                VId(1000),
                "2026-03",
                usd,
                Amount::zero(usd),
                Amount::new(usd, 20_000),
                Amount::zero(usd),
                Amount::new(usd, 20_000),
                &[b1.clone(), b2.clone()],
                &[e1.clone(), e2_for_b1.clone()],
                &[matches[0].clone(), overlap_bank.clone()],
                epoch,
                CommitSeq(10),
            ),
            Err(ReconciliationError::InvalidField(
                "bank statement line matched more than once"
            ))
        );

        // Superseding the earlier match makes the replacement match valid (positive lineage control).
        let mut replacement = overlap_bank;
        replacement.supersedes_match_id = Some(matches[0].oid().unwrap());
        let superseded_reg = fold_reconciliation_register(
            VId(1000),
            "2026-03",
            usd,
            Amount::zero(usd),
            Amount::new(usd, 20_000),
            Amount::zero(usd),
            Amount::new(usd, 10_000),
            std::slice::from_ref(&b1),
            &[e1.clone(), e2_for_b1],
            &[matches[0].clone(), replacement],
            epoch,
            CommitSeq(10),
        )
        .unwrap();
        assert_eq!(superseded_reg.active_matches.len(), 1);
        assert_eq!(superseded_reg.outstanding_book_entries.len(), 1);
        assert_eq!(
            superseded_reg.outstanding_book_entries[0].entry_ref,
            e1.entry_ref
        );

        // Two non-superseding active matches cannot double-match the same book entry cash leg.
        let mut b2_for_e1 = b2.clone();
        b2_for_e1.counterparty = e1.counterparty.clone();
        b2_for_e1.reference = e1.reference.clone();
        let overlap_book = match_bank_lines(
            std::slice::from_ref(&b2_for_e1),
            std::slice::from_ref(&e1),
            &config,
            VId(7),
        )
        .unwrap()
        .pop()
        .unwrap();
        assert_eq!(
            fold_reconciliation_register(
                VId(1000),
                "2026-03",
                usd,
                Amount::zero(usd),
                Amount::new(usd, 20_000),
                Amount::zero(usd),
                Amount::new(usd, 20_000),
                &[b1.clone(), b2_for_e1],
                &[e1.clone(), e2.clone()],
                &[matches[0].clone(), overlap_book],
                epoch,
                CommitSeq(10),
            ),
            Err(ReconciliationError::InvalidField(
                "cash leg matched more than once"
            ))
        );

        // Tampering with stored fields (reconciled_through or active_matches) fails verification.
        let mut forged_cutoff = reg.clone();
        forged_cutoff.reconciled_through = Some(DateDay::from_ymd(2026, 3, 31).unwrap());
        assert!(matches!(
            verify_reconciliation_register(
                &forged_cutoff,
                &[b1.clone(), b2.clone()],
                &[e1.clone(), e2.clone()],
                &matches,
                epoch,
            ),
            Err(ReconciliationError::VerificationFailed(_))
        ));

        let mut forged_matches = reg;
        forged_matches.active_matches.pop();
        assert!(matches!(
            verify_reconciliation_register(&forged_matches, &[b1, b2], &[e1, e2], &matches, epoch,),
            Err(ReconciliationError::VerificationFailed(_))
        ));
    }

    #[test]
    fn reconciliation_fold_refuses_dangling_forked_and_contradictory_supersession() {
        let epoch = fixture_epoch();
        let usd = UnitId(1);
        let stmt_oid = Oid([0x66; 32]);
        let day = DateDay::from_ymd(2026, 3, 20).unwrap();

        let b1 = BankStatementLine {
            statement_oid: stmt_oid,
            statement_seq: 1,
            line_ordinal: 1,
            booking_date: day,
            value_date: day,
            side: Side::Credit,
            amount: Amount::new(usd, 10_000),
            counterparty: "Acme".into(),
            reference: "INV-1".into(),
        };
        let e1 = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(601),
                entry_digest: [0xD1; 32],
            },
            entry_ordinal: 1,
            effective_date: day,
            side: Side::Debit,
            amount: Amount::new(usd, 10_000),
            counterparty: "Acme".into(),
            reference: "INV-1".into(),
        };
        let e2 = BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(602),
                entry_digest: [0xD2; 32],
            },
            entry_ordinal: 2,
            effective_date: day,
            side: Side::Debit,
            amount: Amount::new(usd, 10_000),
            counterparty: "Acme".into(),
            reference: "INV-1".into(),
        };
        let config = MatcherConfig {
            policy_epoch: Some(epoch),
            enforced_policy_epoch: epoch,
            max_date_window_days: 3,
            pinned_fallback_only: true,
            advisory_learned_scores_bps: BTreeMap::new(),
        };
        let m0 = match_bank_lines(
            std::slice::from_ref(&b1),
            std::slice::from_ref(&e1),
            &config,
            VId(7),
        )
        .unwrap()
        .pop()
        .unwrap();
        let m0_oid = m0.oid().unwrap();

        let mut m1 = match_bank_lines(
            std::slice::from_ref(&b1),
            std::slice::from_ref(&e2),
            &config,
            VId(7),
        )
        .unwrap()
        .pop()
        .unwrap();
        m1.supersedes_match_id = Some(m0_oid);
        let m1_oid = m1.oid().unwrap();

        let mut m2_unmatch = m0.clone();
        m2_unmatch.book_entry_refs.clear();
        m2_unmatch.matched_entry_ordinal = None;
        m2_unmatch.supersedes_match_id = Some(m1_oid);

        // Positive control: linear supersession chain m0 -> m1 -> m2_unmatch folds cleanly.
        let linear = fold_reconciliation_register(
            VId(1000),
            "2026-03",
            usd,
            Amount::zero(usd),
            Amount::new(usd, 20_000),
            Amount::zero(usd),
            Amount::new(usd, 10_000),
            std::slice::from_ref(&b1),
            &[e1.clone(), e2.clone()],
            &[m0.clone(), m1.clone(), m2_unmatch.clone()],
            epoch,
            CommitSeq(10),
        )
        .unwrap();
        assert_eq!(linear.active_matches.len(), 1);
        assert_eq!(linear.unmatched_bank_lines.len(), 1);
        assert_eq!(linear.outstanding_book_entries.len(), 2);

        // Negative 1: dangling supersedes_match_id pointing to an absent match is refused.
        let mut dangling = m1.clone();
        dangling.supersedes_match_id = Some(Oid([0xEE; 32]));
        assert_eq!(
            fold_reconciliation_register(
                VId(1000),
                "2026-03",
                usd,
                Amount::zero(usd),
                Amount::new(usd, 20_000),
                Amount::zero(usd),
                Amount::new(usd, 10_000),
                std::slice::from_ref(&b1),
                &[e1.clone(), e2.clone()],
                &[dangling],
                epoch,
                CommitSeq(10),
            ),
            Err(ReconciliationError::InvalidField(
                "unknown superseded reconciliation match"
            ))
        );

        // Negative 2: forked supersession (m1 and m2_fork both supersede m0) is refused.
        let mut m2_fork = m2_unmatch;
        m2_fork.supersedes_match_id = Some(m0_oid);
        assert_eq!(
            fold_reconciliation_register(
                VId(1000),
                "2026-03",
                usd,
                Amount::zero(usd),
                Amount::new(usd, 20_000),
                Amount::zero(usd),
                Amount::new(usd, 10_000),
                std::slice::from_ref(&b1),
                &[e1.clone(), e2.clone()],
                &[m0.clone(), m1, m2_fork],
                epoch,
                CommitSeq(10),
            ),
            Err(ReconciliationError::InvalidField(
                "reconciliation match superseded more than once"
            ))
        );

        // Negative 3: contradictory active matched + unmatched records for the same bank line
        // without supersession are refused.
        let contradictory_unmatch =
            match_bank_lines(std::slice::from_ref(&b1), &[], &config, VId(7))
                .unwrap()
                .pop()
                .unwrap();
        assert_eq!(
            fold_reconciliation_register(
                VId(1000),
                "2026-03",
                usd,
                Amount::zero(usd),
                Amount::new(usd, 20_000),
                Amount::zero(usd),
                Amount::new(usd, 10_000),
                std::slice::from_ref(&b1),
                &[e1, e2],
                &[m0, contradictory_unmatch],
                epoch,
                CommitSeq(10),
            ),
            Err(ReconciliationError::InvalidField(
                "bank statement line matched more than once"
            ))
        );
    }
}
