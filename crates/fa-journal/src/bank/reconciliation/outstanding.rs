//! Explicit cash-leg selections for outstanding-adjusted statement closes.
//! No monetary assertion from the caller reaches the retained claim.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::{EntryRef, Oid};
use fgdb::Database;
use fgdb_types::CommitSeq;
use fgdb_types::context::PurposeContexts;

use super::super::{BankMatchRecorded, lifecycle, verify};
use super::{checkpoint, invalid};
use crate::genesis::BookContext;
use crate::import::BankImportManifest;
use crate::refusal::Outcome;

/// Bound on an explicit outstanding selection; native payload bounds also apply.
pub const MAX_BANK_OUTSTANDING_ITEMS: usize = fa_model::limits::MAX_BANK_OUTSTANDING_ITEMS;

/// The immutable source and actual leg ordinal, with no caller-entered amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BankOutstandingLeg {
    pub entry_ref: EntryRef,
    pub leg_ordinal: u16,
}

/// One original-prefix cash contribution removed by the reconciliation bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BankOutstandingItem {
    pub entry_ref: EntryRef,
    pub leg_ordinal: u16,
    /// What the bank had not shown of the leg by the closing date: all of it,
    /// or the rest when a person matched part of it to statements up to then.
    /// Positive for a debit deposit, negative for a credit payment/check.
    pub signed_amount: i128,
}

impl BankOutstandingItem {
    #[must_use]
    pub fn reference(&self) -> BankOutstandingLeg {
        BankOutstandingLeg {
            entry_ref: self.entry_ref,
            leg_ordinal: self.leg_ordinal,
        }
    }
}

pub(super) fn canonicalize(
    mut references: Vec<BankOutstandingLeg>,
) -> Result<Vec<BankOutstandingLeg>, crate::refusal::Refusal> {
    if references.len() > MAX_BANK_OUTSTANDING_ITEMS {
        return Err(invalid(format!(
            "an outstanding selection exceeds {MAX_BANK_OUTSTANDING_ITEMS} cash legs; no item may be omitted from the reviewed bridge"
        )));
    }
    references.sort_by_key(|reference| (reference.entry_ref.vid, reference.leg_ordinal));
    if references.windows(2).any(|pair| {
        (pair[0].entry_ref.vid, pair[0].leg_ordinal) == (pair[1].entry_ref.vid, pair[1].leg_ordinal)
    }) {
        return Err(invalid(
            "the outstanding selection repeats a cash Entry and leg ordinal",
        ));
    }
    Ok(references)
}

/// The statements whose lines `matches` confirm, by manifest. A manifest that
/// is kept outside the book is not among them.
pub fn matched_statements<'a, V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    matches: impl IntoIterator<Item = &'a BankMatchRecorded>,
    at: CommitSeq,
) -> Outcome<BTreeMap<Oid, BankImportManifest>> {
    let policy = verify::policy()?;
    let mut read = BTreeSet::new();
    let mut statements = BTreeMap::new();
    for recorded in matches {
        let manifest_oid = recorded.confirmation.manifest_oid;
        if !read.insert(manifest_oid) {
            continue;
        }
        checkpoint(cx)?;
        match verify::statement_of(db, book, &recorded.confirmation, at, &policy)? {
            Ok(Some(manifest)) => {
                statements.insert(manifest_oid, manifest);
            }
            Ok(None) => {}
            Err(refusal) => return Ok(Err(refusal)),
        }
    }
    Ok(Ok(statements))
}

pub(super) fn derive<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    manifest: &BankImportManifest,
    at: CommitSeq,
    references: &[BankOutstandingLeg],
) -> Outcome<Vec<BankOutstandingItem>> {
    if references.is_empty() {
        return Ok(Ok(Vec::new()));
    }
    // All retained interpretations count: a match under another statement must
    // not be hidden by filtering this close's manifest or candidate window.
    let history = match lifecycle::history_at(db, cx, book, at)? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Err(refusal) = verify::verify_active_entries(db, cx, book, &history)? {
        return Ok(Err(refusal));
    }
    let claims = match lifecycle::ClaimState::of(&history) {
        Ok(claims) => claims,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // A month may be closed, or closed again, after a later statement has shown
    // its deposits in transit and unpaid checks. They were outstanding then,
    // also where the later statement dates a line back into the month: this
    // one closed without it. A statement with no known date counts as earlier.
    let named: BTreeSet<_> = references
        .iter()
        .map(|reference| (reference.entry_ref.vid, reference.leg_ordinal))
        .collect();
    let holders: Vec<_> = history
        .active
        .iter()
        .filter(|recorded| {
            recorded
                .confirmation
                .legs()
                .iter()
                .any(|leg| named.contains(&(leg.entry_ref.vid, leg.leg_ordinal)))
        })
        .collect();
    let statements = match matched_statements(db, cx, book, holders.iter().copied(), at)? {
        Ok(statements) => statements,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let later: BTreeSet<_> = holders
        .iter()
        .filter(|recorded| {
            statements
                .get(&recorded.confirmation.manifest_oid)
                .is_some_and(|holder| holder.statement_date > manifest.statement_date)
        })
        .map(|recorded| recorded.match_vid)
        .collect();
    let mut selected = Vec::with_capacity(references.len());
    for reference in references {
        checkpoint(cx)?;
        let source = match verify::source_entry(db, cx, book, reference.entry_ref, at)? {
            Ok(source) => source,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(leg) = source
            .entry
            .proposal
            .legs
            .get(usize::from(reference.leg_ordinal))
        else {
            return Ok(Err(invalid(
                "an outstanding reference has no such original cash-leg ordinal",
            )));
        };
        if source.entry.proposal.effective_date > manifest.statement_date
            || leg.account_ref != manifest.account
            || leg.amount.unit != manifest.unit
            || leg.amount.mantissa <= 0
        {
            return Ok(Err(invalid(
                "an outstanding item must be a positive posted leg of the statement's exact cash account and currency, effective through its closing date",
            )));
        }
        let Some(whole) = verify::posted_cash_effect(leg) else {
            return Ok(Err(invalid(
                "an outstanding cash contribution is outside the exact signed amount range",
            )));
        };
        let key = (reference.entry_ref.vid, reference.leg_ordinal);
        let signed_amount = claims.left_of_leg_before(key, whole, &later);
        if signed_amount == 0 {
            return Ok(Err(invalid(
                "an outstanding cash leg already has an active native bank confirmation to a line of this statement or of one that closed no later",
            )));
        }
        selected.push(BankOutstandingItem {
            entry_ref: reference.entry_ref,
            leg_ordinal: reference.leg_ordinal,
            signed_amount,
        });
    }
    Ok(Ok(selected))
}
