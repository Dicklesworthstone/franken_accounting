//! Bank lines and the recorded cash that explains them, as a person selected
//! them.
//!
//! The matcher pairs a line with a leg only where amount, date and words
//! agree, and a bank's words seldom do. Here a person names the legs, or
//! parts of legs, that add up to the line and says why. The proposal is a
//! retained document, `PersonSelectedMatch` in its canonical bytes, which an
//! import run brings into the book; its proposer is the run's principal. A
//! second person confirms it. Every sum is exact: a fee the bank kept is
//! posted first and named like any other leg.
//!
//! An agent, which may not write to trunk, proposes the same selection in its
//! own draft ([`crate::draft::bank_match`]). It is confirmed in the same way.
//!
//! What the proposal states is reviewed twice against the book: when it is
//! recorded, and at that same prefix again when it is confirmed, with the
//! entries, their reversals and all earlier claims read at the head.
//!
//! A match says what the bank did. A deposit that the bank took back later is
//! two movements, and in the book an entry and its reversal, each with cash
//! legs of its own. So a reversal neither undoes a match nor keeps the entry
//! from one; but a proposal made before the reversal did not know of it, and
//! has to be made again.

use std::collections::BTreeSet;

use asupersync::fs::Vfs;
use fa_model::symbols::label;
use fa_model::{EntryClass, EntryRef, Erasable, IntakeSource, Oid, entry_vid};
use fa_money::{Amount, Side, UnitId};
use fa_policy::bank_matching::{
    BankStatementLine, BookCandidateEntry, PERSON_SELECTED_LAW_VERSION, PersonSelectedBankLine,
    PersonSelectedLedgerLeg, PersonSelectedMatch, ReconciliationError,
};
use fa_policy::{Capability, Denial};
use fgdb::{Database, WriteTxn};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::lifecycle::{ClaimState, history_at, witness_releases};
use super::wire::{BankLine, Decided};
use super::{
    BankLegPart, BankMatchConfirmation, BankMatchDecision, BankMatchRecorded, CONFIRMER_RULE,
    MAX_SELECTED_BANK_ITEMS, SelectedBankLeg, SelectedBankMatch, admit_bank_match,
    admit_confirmation, checkpoint, conflict, drift, invalid, publish, retained_line,
    retained_sources, reversed_at, self_confirmation, stage, verify,
};
use crate::draft::{DraftRequest, DraftView, bank_match};
use crate::evidence::{Document, Storage, hex, inline_document_bound};
use crate::genesis::BookContext;
use crate::import::{BankImportWitness, ImportRequest, oids_root, receipt_of};
use crate::refusal::{KernelError, Outcome, Refusal};
use crate::rows::reversal_vid;

/// The media type of a proposal's document.
pub const BANK_PROPOSAL_MIME: &str = "application/vnd.frankenaccounting.bank-match-proposal";

/// An import run names neither its documents nor an edge to them, so a
/// proposal's key does: this, the document, and the latest change to what it
/// selects. The same selection is then one proposal until a match that holds
/// any of it is undone or an entry of it is reversed, and a new one after
/// that.
const PROPOSAL_KEY: &[u8; 16] = b"FA-BANK-PROPOSAL";

/// A cash leg, or as much of it as `part` says in the leg's own amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BankProposalLeg {
    pub entry: VId,
    pub leg_ordinal: u16,
    pub part: Option<Amount>,
}

#[derive(Clone, Debug)]
pub struct BankProposalRequest {
    pub import: BankImportWitness,
    /// Every statement before `import`, latest first, as in
    /// [`super::BankMatchRequest`].
    pub predecessors: Vec<BankImportWitness>,
    /// The selected lines as `import` retained them, in any order: a proposal
    /// lists them as the statement does. Each leg's distance in days counts
    /// from the booking date of the first.
    pub lines: Vec<Document>,
    pub legs: Vec<BankProposalLeg>,
    pub reason: String,
    /// What the recording entry says about itself: in a draft, the reason.
    pub description: Erasable<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankProposalRecorded {
    pub proposal: BankProposal,
    pub already_recorded: bool,
}

#[derive(Clone, Debug)]
pub struct BankSelectionRequest {
    pub import: BankImportWitness,
    pub predecessors: Vec<BankImportWitness>,
    /// The proposal's lines as `import` retained them.
    pub lines: Vec<Document>,
    pub proposal: VId,
}

/// A cash leg of a proposal, by its entry and ordinal, and what it takes of it.
type ProposedLeg = (EntryRef, u16, BankLegPart);

/// A proposal as the book recorded it, for whoever is to confirm it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankProposal {
    /// The entry that recorded it, which its confirmation names.
    pub entry: VId,
    pub recorded_at: CommitSeq,
    pub proposer: VId,
    pub digest: [u8; 32],
    /// The document that states it, which a draft does not publish.
    pub document: Option<Oid>,
    /// The name of the draft that holds it.
    pub draft: Option<String>,
    /// The retained import whose lines it selects.
    pub bank_import: Oid,
    pub reason: String,
    /// The statement's unit, in which every amount here is stated.
    pub unit: UnitId,
    /// Each line's id and what the line did to the bank account.
    pub lines: Vec<(Oid, i128)>,
    pub legs: Vec<ProposedLeg>,
    /// The selected entries that the book had reversed by then. Whoever
    /// confirms it should know that the reason has to account for them.
    pub reversed: BTreeSet<VId>,
}

/// What a proposal selects, without the words of the bank and of the ledger,
/// which only its digest covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProposedTerms {
    pub(crate) digest: [u8; 32],
    pub(crate) bank_import: Oid,
    pub(crate) unit: UnitId,
    pub(crate) lines: Vec<(Oid, i128)>,
    pub(crate) legs: Vec<ProposedLeg>,
}

impl ProposedTerms {
    /// `None` where `selection` breaks its own law.
    fn of(selection: &PersonSelectedMatch) -> Option<Self> {
        let digest = selection.validate().ok()?.0;
        let legs = selection.ledger_legs.iter();
        let legs = legs
            .map(|leg| Some((leg.entry_ref, leg.leg_ordinal, part_of(leg)?)))
            .collect::<Option<Vec<_>>>()?;
        let lines = selection.bank_lines.iter();
        Some(Self {
            digest,
            bank_import: selection.bank_import,
            unit: selection.bank_lines[0].amount.unit,
            lines: lines
                .map(|line| (line.line_id, line.signed_cash_delta()))
                .collect(),
            legs,
        })
    }

    /// Whether these are the amounts of a lawful selection: one line and its
    /// legs or one leg and its lines, each named once, equal in sum, and no
    /// leg taken beyond its amount.
    pub(crate) fn adds_up(&self) -> bool {
        let lines: BTreeSet<_> = self.lines.iter().map(|(line, _)| *line).collect();
        let legs = self.legs.iter();
        let legs: BTreeSet<_> = legs.map(|(entry, leg, _)| (entry.vid, *leg)).collect();
        if lines.len() != self.lines.len()
            || legs.len() != self.legs.len()
            || lines.len().min(legs.len()) != 1
            || lines.len().max(legs.len()) > MAX_SELECTED_BANK_ITEMS
        {
            return false;
        }
        let whole = self.legs.iter().all(|(_, _, part)| {
            part.taken != 0
                && part.taken.signum() == part.leg.signum()
                && part.taken.unsigned_abs() <= part.leg.unsigned_abs()
        });
        let shared = self.lines.len() > 1;
        let direction = self.legs[0].2.leg.signum();
        let runs = self
            .lines
            .iter()
            .all(|(_, amount)| *amount != 0 && (!shared || amount.signum() == direction));
        let mut bank = self.lines.iter().map(|(_, amount)| *amount);
        let mut book = self.legs.iter().map(|(_, _, part)| part.taken);
        let bank = bank.try_fold(0_i128, i128::checked_add);
        let book = book.try_fold(0_i128, i128::checked_add);
        whole && runs && bank.is_some() && bank == book
    }
}

/// Those of the entries of `legs` that the book had reversed at `at`.
fn reversed_entries<V: Vfs + Clone>(
    db: &Database<V>,
    legs: &[ProposedLeg],
    at: CommitSeq,
) -> Result<BTreeSet<VId>, KernelError> {
    let mut reversed = BTreeSet::new();
    for (entry, _, _) in legs {
        if db.vertex_at(reversal_vid(entry.vid), at)?.is_some() {
            reversed.insert(entry.vid);
        }
    }
    Ok(reversed)
}

impl BankProposal {
    /// What `entry` recorded; its caller names the document or the draft.
    fn recorded<V: Vfs + Clone>(
        db: &Database<V>,
        terms: ProposedTerms,
        reason: String,
        proposer: VId,
        entry: VId,
        recorded_at: CommitSeq,
    ) -> Result<Self, KernelError> {
        let reversed = reversed_entries(db, &terms.legs, recorded_at)?;
        Ok(Self {
            entry,
            recorded_at,
            proposer,
            digest: terms.digest,
            document: None,
            draft: None,
            bank_import: terms.bank_import,
            reason,
            unit: terms.unit,
            lines: terms.lines,
            legs: terms.legs,
            reversed,
        })
    }

    /// What one line of the proposal comes to, and the legs that explain it.
    /// Lines that share one leg each take their own amount of it.
    fn share(&self, line: Oid) -> Option<(Amount, Vec<ProposedLeg>)> {
        let (_, amount) = *self.lines.iter().find(|(oid, _)| *oid == line)?;
        let mut legs = self.legs.clone();
        if self.lines.len() > 1 {
            let [(_, _, part)] = legs.as_mut_slice() else {
                return None;
            };
            part.taken = amount;
        }
        Some((Amount::new(self.unit, amount), legs))
    }
}

/// What a selection names, before the book has been asked about it.
struct Named<'a> {
    import: &'a BankImportWitness,
    predecessors: &'a [BankImportWitness],
    lines: &'a [Document],
    legs: Vec<(EntryRef, u16, Option<Amount>)>,
    proposer: VId,
    reason: String,
}

/// The selection with the book's own amounts, dates and words in it.
struct Reviewed {
    selection: PersonSelectedMatch,
    /// Each selected line with the id of its document, in statement order.
    lines: Vec<(Oid, BankLine)>,
    /// Of any selected entry.
    last_reversal: Option<CommitSeq>,
}

fn proposal_key(document: Oid, latest_change: CommitSeq) -> Vec<u8> {
    let mut key = PROPOSAL_KEY.to_vec();
    key.extend_from_slice(&document.0);
    key.extend_from_slice(&latest_change.0.to_le_bytes());
    key
}

fn proposed_document(key: &[u8]) -> Option<Oid> {
    let (document, change) = key.strip_prefix(PROPOSAL_KEY)?.split_first_chunk::<32>()?;
    (change.len() == size_of::<u64>()).then_some(Oid(*document))
}

/// A leg's effect on the bank account: all of it, and what is taken of it.
fn part_of(leg: &PersonSelectedLedgerLeg) -> Option<BankLegPart> {
    let effect = |amount: Amount| match leg.side {
        Side::Debit => Some(amount.mantissa),
        Side::Credit => amount.mantissa.checked_neg(),
    };
    Some(BankLegPart {
        leg: effect(leg.leg_amount)?,
        taken: effect(leg.matched_amount)?,
    })
}

fn unsound(book: &BookContext, unit: UnitId, error: &ReconciliationError) -> Refusal {
    let ReconciliationError::UnexplainedResidual {
        bank_net_mantissa,
        book_net_mantissa,
        unexplained_delta,
    } = error
    else {
        return invalid(format!("this selection is not a bank match: {error}"));
    };
    let unexplained = book.shown(unit, *unexplained_delta);
    let refusal = Refusal {
        fix: format!(
            "select the cash legs that make up the bank's amount; where the bank moved {unexplained} more than the book, as for a fee or interest, post that amount to the statement account from its own evidence first, then select that leg too"
        ),
        ..invalid(format!(
            "the bank lines come to {} and the selected cash legs to {}; a match has no tolerance, and {unexplained} is unexplained",
            book.shown(unit, *bank_net_mantissa),
            book.shown(unit, *book_net_mantissa),
        ))
    };
    refusal.at("unexplained", unexplained)
}

/// Current authority to observe the retained statement and to record a
/// document on trunk. An agent has the second only in its own draft.
fn admit_proposal<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(denial) = fa_policy::admit_direct_write(capability) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    if let Err(refusal) = crate::import::admit_run(db, book, capability, capability.holder())? {
        return Ok(Err(refusal));
    }
    admit_bank_match(db, book, capability)
}

/// Read what `named` selects at `at`, and that nothing of it was reversed
/// since.
fn review<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    txn: &WriteTxn,
    book: &BookContext,
    named: Named<'_>,
    at: CommitSeq,
) -> Outcome<Reviewed> {
    let manifest = named.import.manifest();
    if manifest.book_id != book.book_id || at < named.import.receipt().recorded_at {
        return Ok(Err(invalid(
            "the selection names another book, or a statement imported after it",
        )));
    }
    let named_items = [
        ("bank lines", named.lines.len()),
        ("cash legs", named.legs.len()),
    ];
    for (what, count) in named_items {
        if count == 0 || count > MAX_SELECTED_BANK_ITEMS {
            return Ok(Err(invalid(format!(
                "a selection names 1 to {MAX_SELECTED_BANK_ITEMS} {what}, not {count}"
            ))));
        }
    }
    if let Err(refusal) = retained_sources(db, cx, book, txn, named.import, named.predecessors)? {
        return Ok(Err(refusal));
    }
    let mut selected = Vec::with_capacity(named.lines.len());
    for document in named.lines {
        checkpoint(cx)?;
        if let Err(refusal) = verify::line_document(db, txn, book, document)? {
            return Ok(Err(refusal));
        }
        let line = match retained_line(manifest, document) {
            Ok(line) => line,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let stated = BankStatementLine::decode(&document.bytes)
            .and_then(|line| PersonSelectedBankLine::from_line(&line));
        match stated {
            Ok(stated) => selected.push(((document.oid(), line), stated)),
            Err(error) => return Ok(Err(unsound(book, manifest.unit, &error))),
        }
    }
    // Whoever names the lines in another order selects the same, and lines
    // that share a leg claim it in this order (`lifecycle::events`).
    selected.sort_by_key(|((_, line), _)| line.line_ordinal);
    let (lines, bank_lines): (Vec<_>, Vec<_>) = selected.into_iter().unzip();
    let booking_date = lines[0].1.booking_date;
    let head = db.frontier()?;
    let mut ledger_legs = Vec::with_capacity(named.legs.len());
    let mut last_reversal = None;
    for (position, &(entry_ref, leg_ordinal, part)) in (0_u64..).zip(&named.legs) {
        checkpoint(cx)?;
        let source = match verify::source_entry(db, cx, book, entry_ref, at)? {
            Ok(source) => source,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let account = manifest.account;
        if let Err(refusal) = verify::current_entry(db, txn, book, &source, account, leg_ordinal)? {
            return Ok(Err(refusal));
        }
        match reversed_at(db, cx, txn, entry_ref.vid, head)? {
            Ok(Some(reversed)) if reversed > at => {
                return Ok(Err(Refusal {
                    fix: "select the cash again: the entry that replaced it, or this one with the reason why the bank moved money that the book has since taken back".into(),
                    ..invalid(format!(
                        "cash entry {:032x} was reversed after this match was proposed",
                        entry_ref.vid.0,
                    ))
                }));
            }
            Ok(reversed) => last_reversal = last_reversal.max(reversed),
            Err(refusal) => return Ok(Err(refusal)),
        }
        let leg = source
            .entry
            .proposal
            .legs
            .get(usize::from(leg_ordinal))
            .filter(|leg| leg.account_ref == account && leg.amount.unit == manifest.unit);
        let Some(leg) = leg else {
            return Ok(Err(invalid(format!(
                "leg {leg_ordinal} of entry {:032x} does not move this statement's account in {}",
                entry_ref.vid.0,
                book.unit_code(manifest.unit),
            ))));
        };
        if let Some(part) = part.filter(|part| part.unit != manifest.unit) {
            return Ok(Err(invalid(format!(
                "the part of cash leg {:032x}:{leg_ordinal} is stated in {}, and the statement is in {}",
                entry_ref.vid.0,
                book.unit_code(part.unit),
                book.unit_code(manifest.unit),
            ))));
        }
        let candidate = BookCandidateEntry {
            entry_ref,
            entry_ordinal: position,
            effective_date: source.entry.proposal.effective_date,
            side: leg.side,
            amount: leg.amount,
            counterparty: String::new(),
            reference: verify::leg_reference(book, leg)?,
        };
        ledger_legs.push(PersonSelectedLedgerLeg::from_candidate(
            &candidate,
            leg_ordinal,
            booking_date,
            part.map(|part| part.mantissa),
        ));
    }
    let selection = PersonSelectedMatch {
        law_version: PERSON_SELECTED_LAW_VERSION,
        bank_import: named.import.manifest_oid(),
        bank_lines,
        ledger_legs,
        proposer: named.proposer,
        reason: named.reason,
    };
    if let Err(error) = selection.validate() {
        return Ok(Err(unsound(book, manifest.unit, &error)));
    }
    Ok(Ok(Reviewed {
        selection,
        lines,
        last_reversal,
    }))
}

/// Refuse now what a confirmation would refuse later: a line, a leg, or more
/// of a leg than is left, that an active match holds.
fn unclaimed(
    book: &BookContext,
    claims: &ClaimState<'_>,
    reviewed: &Reviewed,
    at: CommitSeq,
) -> Result<(), Refusal> {
    for (_, line) in &reviewed.lines {
        claims.next_line(line.statement_oid, line.line_ordinal, at)?;
    }
    for leg in &reviewed.selection.ledger_legs {
        let entry = leg.entry_ref.vid;
        let Some(part) = part_of(leg) else {
            return Err(invalid("a selected cash leg has no positive amount"));
        };
        let left = claims.left_of_leg(entry, leg.leg_ordinal, part.leg);
        if part.taken.unsigned_abs() > left.unsigned_abs() {
            return Err(conflict(format!(
                "cash leg {:032x}:{} moved {} and active matches leave {} of it, not the selected {}",
                entry.0,
                leg.leg_ordinal,
                book.shown(leg.leg_amount.unit, part.leg),
                book.shown(leg.leg_amount.unit, left),
                book.shown(leg.leg_amount.unit, part.taken),
            )));
        }
        claims.next_leg(entry, leg.leg_ordinal, Some(part), at)?;
    }
    Ok(())
}

/// Record a selection for someone else to confirm. The same selection
/// returns the proposal already recorded.
pub async fn propose_bank_match<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: BankProposalRequest,
) -> Outcome<BankProposalRecorded> {
    if let Err(refusal) = admit_proposal(db, book, capability)? {
        return Ok(Err(refusal));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = admit_proposal(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let (selection, document, run) = match compose(db, cx, book, capability, request)? {
        Ok(composed) => composed,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let recorded = match crate::import::import_run(db, cx, book, capability, run).await? {
        Ok(recorded) => recorded,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let run = recorded.receipt;
    let terms = ProposedTerms::of(&selection).ok_or_else(unlawful)?;
    let (reason, holder) = (selection.reason, capability.holder());
    Ok(Ok(BankProposalRecorded {
        proposal: BankProposal {
            document: Some(document),
            ..BankProposal::recorded(db, terms, reason, holder, run.run, run.recorded_at)?
        },
        already_recorded: recorded.already_recorded,
    }))
}

/// Record a selection in the holder's own open draft, for someone else to
/// confirm on trunk. This is how an agent proposes. It needs what planning in
/// that draft needs and the whole book's reads, which include the parsed
/// lines; the statement behind them is replayed when they are confirmed.
pub async fn propose_bank_match_in_draft<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    draft: &str,
    request: BankProposalRequest,
) -> Outcome<BankProposalRecorded> {
    let view = match bank_match::open_for(db, cx, book, capability, draft).await? {
        Ok(view) => view,
        Err(refusal) => return Ok(Err(refusal)),
    };
    checkpoint(cx)?;
    let holder = capability.holder();
    let selected = match select(db, cx, book, holder, &request)? {
        Ok(selected) => selected,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let reason = selected.selection.reason.clone();
    let sealed = request
        .description
        .open(&book.seal_key, fa_model::limits::MAX_DESCRIPTION_BYTES);
    if request.description.subject_ref().is_some() || sealed.ok().as_ref() != Some(&reason) {
        return Err(KernelError::Corrupt(
            "a bank match proposal seals another text than its reason".into(),
        ));
    }
    let terms = ProposedTerms::of(&selected.selection).ok_or_else(unlawful)?;
    let record = DraftRequest {
        capability: capability.clone(),
        effective_date: request.import.manifest().statement_date,
        description: request.description,
    };
    let recorded = bank_match::append(
        db,
        cx,
        book,
        &view,
        record,
        terms.clone(),
        selected.latest_change,
        selected.taken,
    )
    .await?;
    let recorded = match recorded {
        Ok(recorded) => recorded,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let (entry, at) = (recorded.control_entry, recorded.recorded_at);
    Ok(Ok(BankProposalRecorded {
        proposal: BankProposal {
            draft: Some(view.body.name),
            ..BankProposal::recorded(db, terms, reason, holder, entry, at)?
        },
        already_recorded: recorded.already_recorded,
    }))
}

fn corrupt(error: ReconciliationError) -> KernelError {
    KernelError::Corrupt(format!("bank match proposal: {error}"))
}

fn unlawful() -> KernelError {
    KernelError::Corrupt("a reviewed bank match proposal is unsound".into())
}

/// A request as the book's head reads it.
struct Selected {
    selection: PersonSelectedMatch,
    /// The last release of a claim on what it selects, or reversal of an entry
    /// it selects.
    latest_change: CommitSeq,
    /// Why nobody could confirm it now. A repeated proposal is the recorded
    /// one all the same, also once it is confirmed.
    taken: Option<Refusal>,
}

fn select<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposer: VId,
    request: &BankProposalRequest,
) -> Outcome<Selected> {
    let head = db.frontier()?;
    let mut legs = Vec::with_capacity(request.legs.len());
    for leg in &request.legs {
        let row = db.vertex(leg.entry)?;
        let Some(row) = row.filter(|row| row.labels.as_slice() == [label::ENTRY]) else {
            return Ok(Err(invalid(format!(
                "{:032x} is not an entry of this book",
                leg.entry.0
            ))));
        };
        let entry = crate::entry_storage::decode_at(db, &row, head)?;
        legs.push((entry.entry_ref(leg.entry), leg.leg_ordinal, leg.part));
    }
    let named = Named {
        import: &request.import,
        predecessors: &request.predecessors,
        lines: &request.lines,
        legs,
        proposer,
        reason: request.reason.clone(),
    };
    let txn = db.begin(&cx.txn())?;
    let reviewed = review(db, cx, &txn, book, named, head)?;
    txn.abort();
    let reviewed = match reviewed {
        Ok(reviewed) => reviewed,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let history = match history_at(db, cx, book, head)? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let claims = match ClaimState::of(&history) {
        Ok(claims) => claims,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let lines: Vec<_> = reviewed
        .lines
        .iter()
        .map(|(_, line)| (line.statement_oid, line.line_ordinal))
        .collect();
    let legs: Vec<_> = reviewed
        .selection
        .ledger_legs
        .iter()
        .map(|leg| (leg.entry_ref.vid, leg.leg_ordinal))
        .collect();
    let released = claims.latest_release(&lines, &legs);
    Ok(Ok(Selected {
        latest_change: reviewed.last_reversal.unwrap_or(released).max(released),
        taken: unclaimed(book, &claims, &reviewed, head).err(),
        selection: reviewed.selection,
    }))
}

fn compose<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: BankProposalRequest,
) -> Outcome<(PersonSelectedMatch, Oid, ImportRequest)> {
    let holder = capability.holder();
    let selected = match select(db, cx, book, holder, &request)? {
        Ok(selected) => selected,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let policy = verify::policy()?;
    let bytes = selected.selection.canonical_bytes().map_err(corrupt)?;
    let bound = usize::try_from(inline_document_bound(&policy)).unwrap_or(usize::MAX);
    if bytes.len() > bound {
        let refusal = Refusal {
            fix: "shorten the reason, or collect the receipts in an account for undeposited funds and move them to the bank in one entry, which is then the only leg to select".into(),
            ..invalid(format!(
                "this selection takes {} bytes with its bank and ledger words, and one proposal holds {bound}",
                bytes.len()
            ))
        };
        return Ok(Err(refusal));
    }
    let proposal = Document {
        book_id: book.book_id,
        kind: verify::kind(&policy, "Workpaper")?,
        mime: BANK_PROPOSAL_MIME.into(),
        grade: crate::upload::upload_grade(&policy, capability.sod_profile())?,
        retrieved_by: holder,
        bytes,
    };
    let document = proposal.oid();
    let idempotency_key = proposal_key(document, selected.latest_change);
    let run = entry_vid(book.book_id, &holder.0.to_le_bytes(), &idempotency_key);
    if let Some(refusal) = selected.taken
        && db.vertex(run)?.is_none()
    {
        return Ok(Err(refusal));
    }
    let run = ImportRequest {
        principal: holder,
        source: IntakeSource::Upload { principal: holder },
        idempotency_key,
        effective_date: request.import.manifest().statement_date,
        description: request.description,
        documents: vec![proposal],
    };
    Ok(Ok((selected.selection, document, run)))
}

fn admit_reader<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Outcome<CommitSeq> {
    if let Err(refusal) = admit_bank_match(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let head = db.frontier()?;
    let at = known_at.unwrap_or(head);
    if at > head {
        return Ok(Err(invalid(
            "a bank match proposal cannot be read beyond the book's last commit",
        )));
    }
    Ok(Ok(at))
}

/// The proposal that `entry` recorded, confirmed or not.
pub async fn read_bank_proposal<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    entry: VId,
) -> Outcome<BankProposal> {
    if let Err(refusal) = admit_reader(db, book, capability, None)? {
        return Ok(Err(refusal));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    let at = match admit_reader(db, book, capability, None)? {
        Ok(at) => at,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let proposal = recorded_proposal(db, cx, book, entry, at)?;
    Ok(proposal.and_then(|proposal| proposal.ok_or_else(|| no_proposal(entry))))
}

/// The draft's own rules say who sees it; amounts and reasons are for those
/// who read the whole book.
fn admit_draft_reader<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    name: &str,
) -> Outcome<DraftView> {
    let whole = fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
        .and_then(|()| fa_policy::require_class(capability, None));
    if let Err(denial) = whole {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    let view = crate::draft::read_draft_admitted(db, &cx.query(), book, capability, name)?;
    Ok(view.and_then(|view| {
        view.ok_or_else(|| {
            crate::draft::unknown_draft_refusal(book.book_id, name, Some(capability))
        })
    }))
}

/// Every selection that the draft `name` proposes, confirmed or not, oldest
/// first.
pub async fn draft_bank_proposals<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    name: &str,
) -> Outcome<Vec<BankProposal>> {
    if let Err(refusal) = admit_draft_reader(db, cx, book, capability, name)? {
        return Ok(Err(refusal));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    let view = match admit_draft_reader(db, cx, book, capability, name)? {
        Ok(view) => view,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let head = db.frontier()?;
    let mut proposals = Vec::with_capacity(view.bank_proposals.len());
    for record in &view.bank_proposals {
        checkpoint(cx)?;
        match recorded_proposal(db, cx, book, record.entry_ref.vid, head)? {
            Ok(Some(proposal)) => proposals.push(proposal),
            Ok(None) => return Ok(Err(no_proposal(record.entry_ref.vid))),
            Err(refusal) => return Ok(Err(refusal)),
        }
    }
    Ok(Ok(proposals))
}

/// The proposals for one bank import that wait for a second person, oldest
/// first: nobody has confirmed them, no other match holds a line of them, and
/// a draft that holds one was not discarded.
pub async fn open_bank_proposals<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    bank_import: Oid,
    known_at: Option<CommitSeq>,
) -> Outcome<Vec<BankProposal>> {
    if let Err(refusal) = admit_reader(db, book, capability, known_at)? {
        return Ok(Err(refusal));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    let at = match admit_reader(db, book, capability, known_at)? {
        Ok(at) => at,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let history = match history_at(db, cx, book, at)? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let confirmed: BTreeSet<_> = history
        .confirmations
        .iter()
        .filter_map(|recorded| recorded.confirmation.selected())
        .map(|selected| selected.proposal_entry)
        .collect();
    let held: BTreeSet<_> = history
        .active
        .iter()
        .map(|recorded| recorded.confirmation.bank_line_oid)
        .collect();
    let mut open = Vec::new();
    for row in crate::op_witness::vertices_at(db, at)? {
        checkpoint(cx)?;
        let records = [EntryClass::IMPORT_CONTROL, EntryClass::DRAFT_CONTROL];
        if row.labels.as_slice() != [label::ENTRY]
            || confirmed.contains(&row.vid)
            || !records
                .into_iter()
                .any(|class| crate::entry_storage::has_class_mirror(&row, class))
        {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        if proposed_document(&entry.proposal.idempotency_key).is_none()
            && !bank_match::holds(&entry)
        {
            continue;
        }
        let proposal = match recorded_proposal(db, cx, book, row.vid, at)? {
            Ok(proposal) => proposal,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(proposal) = proposal.filter(|proposal| {
            proposal.bank_import == bank_import
                && !proposal.lines.iter().any(|(line, _)| held.contains(line))
        }) else {
            continue;
        };
        if let Some(draft) = &proposal.draft
            && bank_match::withdrawn(book, draft, |vid| Ok(db.vertex_at(vid, at)?))?
        {
            continue;
        }
        // Nobody can confirm it once an entry was reversed that then stood.
        if reversed_entries(db, &proposal.legs, at)? != proposal.reversed {
            continue;
        }
        open.push(proposal);
    }
    open.sort_by_key(|proposal| (proposal.recorded_at, proposal.entry));
    Ok(Ok(open))
}

fn no_proposal(entry: VId) -> Refusal {
    Refusal {
        fix: "take the proposal's id from `fa bank match --import <manifest-oid>`, which lists the proposals that wait for a second person".into(),
        ..invalid(format!(
            "{:032x} did not record a bank match proposal",
            entry.0
        ))
    }
}

/// The proposal that `vid` recorded, as of `at`; `None` where it recorded
/// something else.
fn recorded_proposal<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    vid: VId,
    at: CommitSeq,
) -> Outcome<Option<BankProposal>> {
    let row = db.vertex_at(vid, at)?.map(|row| row.seen_at(at));
    let Some(row) = row.filter(|row| row.labels.as_slice() == [label::ENTRY]) else {
        return Ok(Ok(None));
    };
    if let Err(refusal) = verify::native_birth(db, cx, &row, label::ENTRY)? {
        return Ok(Err(refusal));
    }
    let entry = crate::entry_storage::decode_at(db, &row, at)?;
    if let Some((terms, reason, draft)) = bank_match::recorded(db, book, &row, &entry, at)? {
        return Ok(Ok(Some(BankProposal {
            draft: Some(draft.name),
            ..BankProposal::recorded(db, terms, reason, draft.owner, vid, row.created_at)?
        })));
    }
    let Some(document) = proposed_document(&entry.proposal.idempotency_key) else {
        return Ok(Ok(None));
    };
    // Any importer can write such a key; only the run that brought this one
    // document in is its proposal.
    let receipt = receipt_of(&entry, vid, row.created_at)
        .filter(|run| run.document_count == 1 && run.oids_root == oids_root(&[document]));
    let Some(receipt) = receipt else {
        return Ok(Ok(None));
    };
    if entry.proposal.book_id != book.book_id
        || !crate::import::is_import_control(&entry, vid)
        || !crate::entry_storage::mirrors_match(&row, &entry)?
        || !crate::outcome::verify_control_recorded_at(db, &row, &entry, at)?
    {
        return Ok(Err(drift(
            "a bank match proposal's import run differs from its original publication",
        )));
    }
    let policy = verify::policy()?;
    let record = match verify::document_at(db, book, document, at, &policy)? {
        Ok(record) => record,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let Storage::Inline(bytes) = &record.storage else {
        return Ok(Ok(None));
    };
    if record.kind != verify::kind(&policy, "Workpaper")? || receipt.byte_count != record.size {
        return Ok(Ok(None));
    }
    let Ok(selection) = PersonSelectedMatch::decode(bytes) else {
        return Ok(Ok(None));
    };
    let Some(terms) = ProposedTerms::of(&selection) else {
        return Ok(Ok(None));
    };
    // The claim is the run's; the bytes only repeat it.
    let proposer = entry.proposal.principal_ref;
    if selection.proposer != proposer || selection.canonical_bytes().map_err(corrupt)? != *bytes {
        return Ok(Ok(None));
    }
    Ok(Ok(Some(BankProposal {
        document: Some(document),
        ..BankProposal::recorded(db, terms, selection.reason, proposer, vid, row.created_at)?
    })))
}

/// Whether the holder may confirm what `proposer` selected: as someone else,
/// or alone under the book's setting, which is then named in the record.
fn second_person<V: Vfs + Clone>(
    db: &Database<V>,
    txn: &WriteTxn,
    book: &BookContext,
    confirmer: VId,
    proposer: VId,
) -> Outcome<Option<VId>> {
    let refusal = if confirmer == proposer {
        crate::policy::refusal(&Denial::SelfApproval {
            rule: CONFIRMER_RULE.into(),
            approver: confirmer,
        })
    } else {
        // Two names that ever registered one key are one signer.
        let held =
            crate::principal_key::chain(db, book, confirmer, |vid| Ok(txn.vertex(db, vid)?))?
                .iter()
                .map(|generation| generation.key.key_id())
                .collect();
        match crate::policy::authorize_signing_keys(
            crate::policy::ApprovalReads::Txn(txn),
            db,
            book,
            &[(confirmer, held)],
            CONFIRMER_RULE,
            std::iter::once(proposer),
        )? {
            Ok(()) => return Ok(Ok(None)),
            Err(refusal) => refusal,
        }
    };
    let read = |vid| Ok(txn.vertex(db, vid)?);
    if let Some(setting) = self_confirmation::in_force(db, book, txn.basis(), confirmer, read)? {
        return Ok(Ok(Some(setting)));
    }
    Ok(Err(Refusal {
        message: format!(
            "a selected bank match needs a second person: {}",
            refusal.message
        ),
        fix: "have another person confirm it with their own `--as` and key; a book that one person keeps can allow this for itself once, with `fa bank self-confirmation --allow true --reason <why nobody else can>`, and its reconciliations then count such matches apart".into(),
        ..refusal
    }))
}

enum Prepared {
    AlreadyRecorded(Vec<BankMatchRecorded>),
    Ready(Box<WriteTxn>, Vec<BankMatchConfirmation>),
}

/// Confirm a recorded proposal: one record per bank line, all in one commit.
/// An exact retry returns the original records, whoever asks.
pub async fn confirm_bank_proposal<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: BankSelectionRequest,
) -> Outcome<Vec<BankMatchRecorded>> {
    if let Err(refusal) = admit_confirmation(db, book, capability)? {
        return Ok(Err(refusal));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = admit_confirmation(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let (txn, confirmations) = match prepare(db, cx, book, capability, &request)? {
        Ok(Prepared::Ready(txn, confirmations)) => (*txn, confirmations),
        Ok(Prepared::AlreadyRecorded(recorded)) => return Ok(Ok(recorded)),
        Err(refusal) => return Ok(Err(refusal)),
    };
    let recorded_at = match publish(db, cx, txn, capability).await? {
        Ok(recorded_at) => recorded_at,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let recorded: Result<Vec<_>, KernelError> = confirmations
        .iter()
        .map(|confirmation| confirmation.recorded(recorded_at, false))
        .collect();
    Ok(Ok(recorded?))
}

fn prepare<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &BankSelectionRequest,
) -> Outcome<Prepared> {
    let head = db.frontier()?;
    let mut txn = db.begin(&cx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, capability)? {
        return Ok(Err(refusal));
    }
    let epoch = crate::policy::epoch_witness(&txn, db)?;
    let proposal = match recorded_proposal(db, cx, book, request.proposal, head)? {
        Ok(Some(proposal)) => proposal,
        Ok(None) => return Ok(Err(no_proposal(request.proposal))),
        Err(refusal) => return Ok(Err(refusal)),
    };
    if request.import.manifest_oid() != proposal.bank_import {
        return Ok(Err(invalid(format!(
            "this proposal selects lines of bank import {}, not {}",
            hex(&proposal.bank_import.0),
            hex(&request.import.manifest_oid().0),
        ))));
    }
    let history = match history_at(db, cx, book, head)? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let prior: Vec<_> = history
        .confirmations
        .iter()
        .filter(|recorded| {
            let selected = recorded.confirmation.selected();
            selected.is_some_and(|selected| selected.proposal_entry == request.proposal)
        })
        .collect();
    if !prior.is_empty() {
        return already_recorded(db, cx, book, request, &prior, head);
    }
    if let Some(draft) = &proposal.draft
        && bank_match::withdrawn(book, draft, |vid| Ok(txn.vertex(db, vid)?))?
    {
        return Ok(Err(Refusal {
            fix: "leave the line open, or have its proposer select the cash again in a new draft"
                .into(),
            ..invalid(format!(
                "draft `{draft}` was discarded, which withdrew the bank match it proposed"
            ))
        }));
    }
    let named = Named {
        import: &request.import,
        predecessors: &request.predecessors,
        lines: &request.lines,
        legs: proposal
            .legs
            .iter()
            .map(|(entry, ordinal, part)| {
                let taken = part.taken.checked_abs();
                let taken = taken.map(|taken| Amount::new(proposal.unit, taken));
                (*entry, *ordinal, taken)
            })
            .collect(),
        proposer: proposal.proposer,
        reason: proposal.reason.clone(),
    };
    let reviewed = match review(db, cx, &txn, book, named, proposal.recorded_at)? {
        Ok(reviewed) => reviewed,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let given: BTreeSet<_> = reviewed.lines.iter().map(|(_, line)| line.oid).collect();
    let selected: BTreeSet<_> = proposal.lines.iter().map(|(line, _)| *line).collect();
    if given != selected {
        return Ok(Err(invalid(
            "the given bank lines are not the ones this proposal selects",
        )));
    }
    if reviewed.selection.oid().map_err(corrupt)?.0 != proposal.digest {
        return Ok(Err(drift(
            "the lines and cash legs of this proposal no longer read as they did when it was recorded",
        )));
    }
    let confirmer = capability.holder();
    let self_confirmed_under = match second_person(db, &txn, book, confirmer, proposal.proposer)? {
        Ok(setting) => setting,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut claims = match ClaimState::of(&history) {
        Ok(claims) => claims,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Err(refusal) = unclaimed(book, &claims, &reviewed, proposal.recorded_at) {
        return Ok(Err(refusal));
    }
    let at = proposal.recorded_at;
    let mut releases = BTreeSet::new();
    let mut confirmations = Vec::with_capacity(reviewed.lines.len());
    for (document, line) in &reviewed.lines {
        let Some((line_amount, parts)) = proposal.share(line.oid) else {
            return Ok(Err(drift("a proposal does not give a share to its line")));
        };
        let (line_generation, previous_line_unmatch) =
            match claims.next_line(line.statement_oid, line.line_ordinal, at) {
                Ok(next) => next,
                Err(refusal) => return Ok(Err(refusal)),
            };
        releases.extend(previous_line_unmatch);
        let mut legs = Vec::with_capacity(parts.len());
        for (entry_ref, leg_ordinal, part) in parts {
            let entry = entry_ref.vid;
            let (generation, previous_unmatch) =
                match claims.next_leg(entry, leg_ordinal, Some(part), at) {
                    Ok(next) => next,
                    Err(refusal) => return Ok(Err(refusal)),
                };
            for release in claims.unrecorded_releases(book.book_id, entry, leg_ordinal) {
                if txn.vertex(db, release)?.is_some() {
                    return Ok(Err(drift(
                        "an active claim on a selected cash leg was released",
                    )));
                }
            }
            releases.extend(previous_unmatch);
            legs.push(SelectedBankLeg {
                entry_ref,
                leg_ordinal,
                part,
                generation,
                previous_unmatch,
            });
        }
        let decided = Decided {
            source_known_at: at,
            proposer: proposal.proposer,
            proposal_digest: proposal.digest,
            decision: BankMatchDecision::Selected(Box::new(SelectedBankMatch {
                proposal_entry: request.proposal,
                proposal_document: proposal.document,
                line_amount,
                legs,
                line_generation,
                previous_line_unmatch,
                self_confirmed_under,
            })),
        };
        let confirmation = BankMatchConfirmation::new(
            book,
            capability,
            epoch,
            &request.import,
            *document,
            line,
            decided,
        )?;
        if let Err(refusal) = claims.claim(&confirmation) {
            return Ok(Err(refusal));
        }
        confirmations.push(confirmation);
    }
    if let Err(refusal) = witness_releases(db, &txn, &releases)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = stage(db, &mut txn, &confirmations)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    Ok(Ok(Prepared::Ready(Box::new(txn), confirmations)))
}

fn already_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    request: &BankSelectionRequest,
    prior: &[&BankMatchRecorded],
    head: CommitSeq,
) -> Outcome<Prepared> {
    let mut found = Vec::with_capacity(prior.len());
    for prior in prior {
        let import = prior.confirmation.manifest_oid;
        if import != request.import.manifest_oid() {
            return Ok(Err(invalid(format!(
                "this proposal was confirmed against bank import {}",
                hex(&import.0)
            ))));
        }
        let Some(row) = db.vertex_at(prior.match_vid, head)? else {
            return Ok(Err(drift(
                "an immutable confirmation disappeared during retry",
            )));
        };
        let manifest = request.import.manifest();
        let mut recorded = match verify::read_record(db, cx, book, &row, head, Some(manifest))? {
            Ok(recorded) => recorded,
            Err(refusal) => return Ok(Err(refusal)),
        };
        recorded.already_recorded = true;
        found.push(recorded);
    }
    Ok(Ok(Prepared::AlreadyRecorded(found)))
}

/// Compare a confirmed line with the proposal it rests on: the same recorded
/// entry, its proposer and digest, this line's exact share, and, where one
/// person did both, the setting that was in force when they confirmed.
pub(super) fn verify_share<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    value: &BankMatchConfirmation,
    selected: &SelectedBankMatch,
    confirmed_at: CommitSeq,
    at: CommitSeq,
) -> Outcome<()> {
    let proposal = match recorded_proposal(db, cx, book, selected.proposal_entry, at)? {
        Ok(Some(proposal)) => proposal,
        Ok(None) => {
            return Ok(Err(drift(
                "a confirmed bank match rests on an entry that recorded no proposal",
            )));
        }
        Err(refusal) => return Ok(Err(refusal)),
    };
    let legs: Vec<_> = selected
        .legs
        .iter()
        .map(|leg| (leg.entry_ref, leg.leg_ordinal, leg.part))
        .collect();
    if proposal.recorded_at != value.source_known_at
        || proposal.proposer != value.proposer
        || proposal.digest != value.proposal_digest
        || proposal.document != selected.proposal_document
        || proposal.bank_import != value.manifest_oid
        || proposal.share(value.bank_line_oid) != Some((selected.line_amount, legs))
    {
        return Ok(Err(drift(
            "a confirmed bank match differs from the proposal it names",
        )));
    }
    if let Some(setting) = selected.self_confirmed_under {
        let read = |vid| Ok(db.vertex_at(vid, confirmed_at)?);
        let in_force =
            self_confirmation::in_force(db, book, confirmed_at, value.confirmed_by, read)?;
        if in_force != Some(setting) {
            return Ok(Err(drift(
                "one person selected and confirmed a bank match while the book did not allow it",
            )));
        }
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIT: UnitId = UnitId(840);

    fn leg(entry: u128, leg: i128, taken: i128) -> (EntryRef, u16, BankLegPart) {
        let entry_ref = EntryRef {
            vid: VId(entry),
            entry_digest: [7; 32],
        };
        (entry_ref, 1, BankLegPart { leg, taken })
    }

    fn proposal(lines: &[(u8, i128)], legs: Vec<(EntryRef, u16, BankLegPart)>) -> BankProposal {
        BankProposal {
            entry: VId(4),
            recorded_at: CommitSeq(9),
            proposer: VId(3),
            digest: [1; 32],
            document: None,
            draft: None,
            bank_import: Oid([2; 32]),
            reason: "the bank abbreviates the customer".into(),
            unit: UNIT,
            lines: lines
                .iter()
                .map(|(id, sum)| (Oid([*id; 32]), *sum))
                .collect(),
            legs,
            reversed: BTreeSet::new(),
        }
    }

    #[test]
    fn a_line_takes_every_leg_and_a_shared_leg_gives_each_line_its_own_amount() {
        let deposit = proposal(&[(1, 475)], vec![leg(10, 480, 480), leg(11, -5, -5)]);
        let share = deposit.share(Oid([1; 32]));
        let amount = |mantissa| Amount::new(UNIT, mantissa);
        assert_eq!(share, Some((amount(475), deposit.legs.clone())));
        assert_eq!(deposit.share(Oid([2; 32])), None);

        let split = proposal(&[(1, -300), (2, -200)], vec![leg(10, -600, -500)]);
        let taken = |line| split.share(Oid([line; 32])).unwrap();
        assert_eq!(taken(1), (amount(-300), vec![leg(10, -600, -300)]));
        assert_eq!(taken(2), (amount(-200), vec![leg(10, -600, -200)]));

        let several = proposal(&[(1, 5), (2, 5)], vec![leg(10, 5, 5), leg(11, 5, 5)]);
        assert_eq!(several.share(Oid([1; 32])), None);
    }

    #[test]
    fn a_proposals_key_leads_to_its_document_and_changes_with_what_it_selects() {
        let document = Oid([0xab; 32]);
        let key = proposal_key(document, CommitSeq(41));
        assert!(key.len() <= fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES);
        assert_eq!(proposed_document(&key), Some(document));
        assert_ne!(key, proposal_key(document, CommitSeq(42)));
        assert_eq!(proposed_document(&key[..key.len() - 1]), None);
        assert_eq!(proposed_document(b"march-statement"), None);
    }
}
