//! Bank statement intake and reproducible reconciliation proposals (§5.7 / §9.5).
//!
//! An intake is one ordinary, atomic Docket import: the original statement,
//! canonical BankLine documents, and a versioned manifest binding the parser
//! and the selected bank or credit-card account. Signed statement balances
//! and journal balances both use debits minus credits, including negative
//! liability balances; no normal-balance sign conversion is applied.
//! Matching reopens that retained closure and
//! verifies it against a fresh parse before reading the immutable journal.
//! Teller's pinned deterministic fallback produces reproducible proposals.
//! Exact confirmations retain the original source and actual cash-leg identity
//! under current authority. They do not post money or establish a period lock.
//! Where the bank's words and the ledger's differ, a person selects the cash
//! that explains a line and a second person confirms it (`selection`).

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_formats::bank::BankStatementExtract;
use fa_journal::custody::CustodyBody;
use fa_journal::evidence::Document;
use fa_journal::refusal::{Refusal, code, exit};
use fa_journal::rows::{replacement_vid, reversal_vid};
use fa_journal::{DocumentRead, ImportRecorded, KernelError, RunReceipt, UnitPolicy};
#[cfg(test)]
use fa_model::AccountType;
use fa_model::{EntryClass, IntakeSource, Oid, domain_digest};
use fa_money::{Side, UnitId};
use fa_policy::{Capability, Op, Profile, Reach};
use fa_registers::reconciliation::{
    BankStatementLine, BookCandidateEntry, MatcherConfig, ReconciliationMatch,
    check_reconciled_through_lock, fold_reconciliation_register, match_bank_lines,
    verify_reconciliation_register,
};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, BookError, IntakeAction, Outcome};

use fa_journal::import::BankImportWitness;
use fa_journal::import::bank::{BANK_LINE_MIME as LINE_MIME, BANK_MANIFEST_MIME as MANIFEST_MIME};
pub use fa_journal::import::{BankFormat, BankImportManifest, BankImportPredecessor};
pub use fa_model::bank_csv::{BankCsvAmounts, BankCsvDateFormat, BankCsvLayout};

mod confirmation;
mod draft;
mod kiting;
mod reconciliation;
mod selection;
pub use confirmation::{
    BankConfirmationRequest, BankConfirmationStatus, BankLineEligibility, BankStatusRequest,
};
pub use fa_journal::bank::{
    BankDecisionRef, BankLegPart, BankMatchConfirmation, BankMatchDecision, BankMatchHistory,
    BankMatchLineage, BankMatchRecorded, BankMatchedLeg, BankOutstandingItem, BankOutstandingLeg,
    BankProposal, BankProposalLeg, BankProposalRecorded, BankReconciliationRecorded,
    BankReconciliationState, BankReconciliationStatus, BankSelfConfirmation,
    BankSelfConfirmationRecorded, BankUnmatchRecorded, BankUnmatchRequest, ExactBankMatch,
    MAX_SELECTED_BANK_ITEMS, SelectedBankLeg, SelectedBankMatch, SelectedMatchCounts,
};
pub use fa_policy::bank_matching::{
    BankLineSuggestions, CombinationSearchOutcome, NearMissCandidate,
};
pub use fa_registers::reconciliation::{ReconciliationRegister, UnpostedResidualFinding};
pub(crate) use kiting::PreparedBankTransfers;
pub use reconciliation::{BankReconciliationRequest, BankStatementClose, BankUnseenCash};
pub use selection::BankProposalRequest;

/// A statement and its manifest occupy the two remaining slots of the
/// registered atomic Docket import bound. No partial statement is admitted.
pub const MAX_BANK_LINES: usize = fa_model::limits::MAX_IMPORT_DOCUMENTS - 2;

/// Bytes are the exact original upload. No source grade or party identity
/// supplied by the caller can override the authenticated import session.
#[derive(Clone, Debug)]
pub struct BankImportRequest {
    pub account: VId,
    pub format: BankFormat,
    pub bytes: Vec<u8>,
    /// Explicit prior retained import. None preserves the original unlinked
    /// v1 interpretation; it does not claim a complete statement history.
    pub previous_manifest: Option<Oid>,
    /// Require the actual interpretation to match a reviewed manifest,
    /// including on a retry. Independent of authority and predecessor choice.
    pub expected_manifest: Option<Oid>,
}

/// Recompute an unretained interpretation at a selected native prefix.
/// Neither value proves the supplied bytes were in the book at that time.
#[derive(Clone, Copy, Debug)]
pub struct BankPreviewReplay {
    pub known_at: CommitSeq,
    pub manifest_oid: Oid,
}

/// The supplied statement stays outside Docket. A selected predecessor
/// must already have its original receipt at the review prefix.
#[derive(Clone, Debug)]
pub struct BankPreviewRequest {
    pub format: BankFormat,
    pub bytes: Vec<u8>,
    pub csv_layout: Option<BankCsvLayout>,
    pub date_window_days: u32,
    pub previous_manifest: Option<Oid>,
    /// None selects the current book. Historical input must be pinned.
    pub replay: Option<BankPreviewReplay>,
}

/// The ledger destination selected by a registered BankAccount. A statement's
/// external identifier is separate from this local mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankImportTarget {
    pub account: VId,
    pub account_code: String,
    pub unit: UnitId,
}

#[derive(Clone, Debug)]
pub struct BankImportRecorded {
    pub manifest_oid: Oid,
    pub manifest: BankImportManifest,
    pub receipt: ImportRecorded,
    /// Replayed predecessor links, ending at an explicitly unlinked manifest.
    pub verified_predecessors: usize,
}

#[derive(Clone, Debug)]
pub struct BankMatchRequest {
    pub manifest_oid: Oid,
    pub known_at: Option<CommitSeq>,
    pub date_window_days: u32,
}

/// The original leg ordinal accompanies the matcher's stable candidate
/// ordinal, so multiple cash legs of one entry stay distinguishable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankMatchCandidate {
    pub candidate: BookCandidateEntry,
    pub leg_ordinal: u16,
    pub recorded_at: CommitSeq,
    /// The entry that had reversed this one. The bank may have moved the
    /// money all the same, so only a person can match it now.
    pub reversed_by: Option<VId>,
    /// Another entry took its place, which is then what explains a bank line.
    pub replaced: bool,
}

impl BankMatchCandidate {
    fn key(&self) -> (VId, u16) {
        (self.candidate.entry_ref.vid, self.leg_ordinal)
    }
}

/// How much of each cash leg that `claims` hold is still free, in the leg's
/// own positive amount: nothing, unless a person split it over bank lines.
fn claimed_cash_legs<'a>(
    claims: impl IntoIterator<Item = &'a BankMatchRecorded>,
) -> Result<BTreeMap<(VId, u16), i128>, BookError> {
    let mut claimed = BTreeMap::<(VId, u16), i128>::new();
    for leg in claims
        .into_iter()
        .flat_map(|recorded| recorded.confirmation.legs())
    {
        let key = (leg.entry_ref.vid, leg.leg_ordinal);
        let left = match leg.part {
            None => 0,
            Some(part) => claimed
                .get(&key)
                .copied()
                .or_else(|| part.leg.checked_abs())
                .zip(part.taken.checked_abs())
                .and_then(|(left, taken)| left.checked_sub(taken))
                .filter(|left| *left >= 0)
                .ok_or_else(|| corrupt("active bank matches take more of a cash leg than it is"))?,
        };
        claimed.insert(key, left);
    }
    Ok(claimed)
}

fn left_of(claimed: &BTreeMap<(VId, u16), i128>, leg: &BankMatchCandidate) -> i128 {
    claimed
        .get(&leg.key())
        .copied()
        .unwrap_or(leg.candidate.amount.mantissa)
}

/// Gross cash movements in the retained statement's unit. Inflows and
/// outflows stay separate so offsetting unresolved lines cannot disappear.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BankCashAmounts {
    pub inflow: i128,
    pub outflow: i128,
}

impl BankCashAmounts {
    fn add(&mut self, mantissa: i128, inflow: bool) -> Result<(), BookError> {
        let total = if inflow {
            &mut self.inflow
        } else {
            &mut self.outflow
        };
        *total = total
            .checked_add(mantissa)
            .ok_or_else(|| corrupt("cash direction total exceeds the exact integer range"))?;
        Ok(())
    }

    fn add_line(&mut self, line: &BankStatementLine) -> Result<(), BookError> {
        self.add(line.amount.mantissa, line.side == Side::Credit)
    }
}

/// Active reconciliation progress at one fixed prefix. `remaining` includes
/// occupied lines under other interpretations as well as proposed and
/// unmatched lines. `outstanding` covers only the candidate search window.
/// Matching every line and equal closing balances are separate observations;
/// neither observation publishes an attestation or creates a posting lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankReconciliationProgress {
    pub confirmed: BankCashAmounts,
    pub occupied: BankCashAmounts,
    pub remaining: BankCashAmounts,
    pub proposed: BankCashAmounts,
    pub unmatched: BankCashAmounts,
    pub outstanding: BankCashAmounts,
    pub all_statement_lines_confirmed: bool,
    pub closing_balances_equal: bool,
}

#[derive(Clone, Debug)]
pub struct BankMatchReport {
    pub manifest_oid: Oid,
    pub manifest: BankImportManifest,
    pub known_at: CommitSeq,
    pub account_code: String,
    pub date_window_days: u32,
    /// Inclusive candidate search bounds, clipped to the representable civil
    /// day domain. Both are absent when the statement contains no lines.
    /// The source adapters do not establish a complete statement start date.
    pub candidate_from: Option<DateDay>,
    pub candidate_through: Option<DateDay>,
    /// Unmatched book legs describe only the candidate search, not a complete
    /// inventory of outstanding items across this account's history.
    pub outstanding_scope: &'static str,
    pub outstanding_complete: bool,
    pub decision_epoch: [u8; 32],
    pub lines: Vec<BankStatementLine>,
    pub candidates: Vec<BankMatchCandidate>,
    /// Legs before the candidate search with the exact amount of some line, for
    /// `suggestions` only: a cheque can take weeks to clear. Their ordinals go
    /// on where those of `candidates` end.
    pub distant: Vec<BankMatchCandidate>,
    /// Active immutable confirmations for this exact retained interpretation.
    /// Their original proposal and attribution remain in the native record.
    pub confirmed_matches: Vec<BankMatchRecorded>,
    /// Every cash leg that an active match in the book holds at `known_at`,
    /// including matches of other statements, and how much of it is still
    /// free: zero, unless a person split the leg over several bank lines.
    /// Candidate ordinals still index the full vector.
    pub claimed_cash_legs: BTreeMap<(VId, u16), i128>,
    /// Every active source-line claim at `known_at`, independent of parser or
    /// account remapping. Keys are original statement identities and ordinals.
    pub occupied_bank_lines: Vec<(Oid, u32)>,
    pub proposals: Vec<ReconciliationMatch>,
    /// What people selected for lines of this import and nobody has confirmed
    /// yet, oldest first. A statement outside the book has none.
    pub open_proposals: Vec<BankProposal>,
    pub unposted_residuals: Vec<UnpostedResidualFinding>,
    pub book_closing_balance: i128,
    /// Statement closing less posted book closing, in the bound unit.
    pub closing_difference: i128,
    pub progress: BankReconciliationProgress,
    /// What the close of a retained statement has to name, once every line is
    /// confirmed and while no close of it stands.
    pub statement_close: Option<BankStatementClose>,
    pub verified_predecessors: usize,
}

/// An advisory choice among several eligible cash legs. It never replaces
/// the pinned proposal and cannot be used as a confirmation.
#[derive(Clone, Debug)]
pub struct BankDraftSuggestion {
    pub line_ordinal: u32,
    pub entry_ref: fa_model::EntryRef,
    pub leg_ordinal: u16,
    pub candidate_ordinal: u64,
    pub date_delta_days: u32,
    pub decision_card: fa_policy::DecisionCard,
    pub suggestion_digest: [u8; 32],
}

/// An opening comparison has no monetary Plan records. Its identity cannot be used
/// as the source of a reviewed promotion, even after a first plan is added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BankDraftSource {
    Opening {
        known_at: CommitSeq,
        body: fa_journal::DraftBody,
        open: fa_journal::DraftSourceRecord,
    },
    Planned(fa_journal::DraftRehearsalSource),
}

impl BankDraftSource {
    pub fn body(&self) -> &fa_journal::DraftBody {
        match self {
            Self::Opening { body, .. } => body,
            Self::Planned(source) => &source.body,
        }
    }

    pub fn digest(&self) -> Result<[u8; 32], BookError> {
        match self {
            Self::Opening {
                known_at,
                body,
                open,
            } => Ok(domain_digest(
                b"fa:bank-draft-opening:v1",
                &[
                    &known_at.0.to_le_bytes(),
                    &body.digest()?,
                    &open.entry_ref.vid.0.to_le_bytes(),
                    &open.entry_ref.entry_digest,
                    &open.recorded_at.0.to_le_bytes(),
                ],
            )),
            Self::Planned(source) => Ok(source.digest()?),
        }
    }
}

/// Changes to unique, unconfirmed matches under the pinned law. The lists
/// use original statement ordinals, in source order. A greedy winner among
/// competing candidates is never counted as a unique match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankDraftComparison {
    pub unchanged_exact_lines: Vec<u32>,
    pub added_exact_lines: Vec<u32>,
    pub lost_exact_lines: Vec<u32>,
    /// Eligibility in the rehearsed view, aligned with its statement lines.
    pub eligibility: Vec<BankLineEligibility>,
}

impl BankDraftComparison {
    fn compare(
        trunk: &BankMatchReport,
        rehearsal: Option<&BankMatchReport>,
    ) -> Result<Self, BookError> {
        let before = trunk.pinned_eligibility()?;
        let mut unchanged_exact_lines = Vec::new();
        let mut added_exact_lines = Vec::new();
        let mut lost_exact_lines = Vec::new();
        let eligibility = if let Some(after) = rehearsal {
            let eligibility = after.pinned_eligibility()?;
            // The caller checked identical statement lines and active claims.
            // Candidate positions can change on replay. Compare the actual
            // entry and leg, including when one entry carries several legs.
            for (index, line) in trunk.lines.iter().enumerate() {
                let ordinal = line.line_ordinal;
                let old = trunk.unique_cash_leg(index, before[index])?;
                let new = after.unique_cash_leg(index, eligibility[index])?;
                match (old, new) {
                    (Some(a), Some(b)) if a != b => {
                        return Err(corrupt("an append replaced a unique bank cash leg"));
                    }
                    (Some(_), Some(_)) => unchanged_exact_lines.push(ordinal),
                    (None, Some(_)) => added_exact_lines.push(ordinal),
                    (Some(_), None) => lost_exact_lines.push(ordinal),
                    (None, None) => {}
                }
            }
            eligibility
        } else {
            for (line, eligible) in trunk.lines.iter().zip(&before) {
                if eligible.is_unique() {
                    unchanged_exact_lines.push(line.line_ordinal);
                }
            }
            before
        };
        Ok(Self {
            unchanged_exact_lines,
            added_exact_lines,
            lost_exact_lines,
            eligibility,
        })
    }
}

impl BankMatchReport {
    fn unique_cash_leg(
        &self,
        index: usize,
        eligibility: BankLineEligibility,
    ) -> Result<Option<(fa_model::EntryRef, u16)>, BookError> {
        if !eligibility.is_unique() {
            return Ok(None);
        }
        let leg = self
            .proposals
            .get(index)
            .and_then(|proposal| proposal.matched_entry_ordinal)
            .and_then(|ordinal| usize::try_from(ordinal).ok())
            .and_then(|position| self.candidates.get(position))
            .ok_or_else(|| corrupt("a unique bank match has no selected cash leg"))?;
        Ok(Some((leg.candidate.entry_ref, leg.leg_ordinal)))
    }
}

/// A statement against two views of the same prefix. With no plans the
/// original report is also the draft result. Otherwise the additional
/// entries and second matching result belong to the owned rehearsal.
#[derive(Clone, Debug)]
pub struct BankDraftMatchReview {
    /// True for caller-supplied bytes. The document identifiers then
    /// describe the interpretation only, never a receipt or publication.
    pub supplied: bool,
    /// Whether the book itself held this interpretation of the statement at
    /// the reviewed prefix. Only then can a selection name its lines.
    pub retained: bool,
    /// Set only when a sealed draft source was authenticated and reparsed.
    pub draft_source: Option<fa_journal::DraftSourceRecord>,
    pub source: BankDraftSource,
    pub source_digest: [u8; 32],
    /// Explicit bank selector, when supplied. This proves the unique ledger
    /// mapping at the selected prefix, not ownership of an external account.
    pub instrument: Option<fa_journal::InstrumentRow>,
    pub draft_entries: Vec<fa_model::EntryRef>,
    pub comparison: BankDraftComparison,
    pub trunk: BankMatchReport,
    pub rehearsed: BankMatchReport,
}

impl BankDraftMatchReview {
    /// Even a proposal for an unchanged trunk leg belongs to this exact
    /// review. Never give it the identity accepted by native confirmation.
    pub fn proposal_digest(&self, index: usize) -> Result<[u8; 32], BookError> {
        let proposal = self
            .rehearsed
            .proposals
            .get(index)
            .ok_or_else(|| corrupt("missing rehearsed bank proposal"))?;
        let oid = proposal.oid().map_err(|e| corrupt(e.to_string()))?;
        let instrument = self.instrument.as_ref().map(|i| i.vid.0.to_le_bytes());
        let digest = domain_digest(
            if self.supplied {
                b"fa:supplied-draft-bank-proposal:v1"
            } else {
                b"fa:draft-bank-proposal:v1"
            },
            &[
                &self.source_digest,
                instrument.as_ref().map_or(&[][..], |vid| vid.as_slice()),
                &self.rehearsed.manifest_oid.0,
                &self.rehearsed.decision_epoch,
                &self.rehearsed.date_window_days.to_le_bytes(),
                &oid.0,
            ],
        );
        Ok(match &self.draft_source {
            None => digest,
            Some(record) => domain_digest(
                b"fa:sealed-draft-bank-proposal:v1",
                &[
                    &digest,
                    &record.entry_ref.vid.0.to_le_bytes(),
                    &record.entry_ref.entry_digest,
                    &record.recorded_at.0.to_le_bytes(),
                ],
            ),
        })
    }
}

fn unique_bank<'a>(
    inventory: &'a fa_journal::ReaSnapshot,
    code: &str,
) -> Result<&'a fa_journal::InstrumentRow, Refusal> {
    let banks = || {
        inventory
            .instruments
            .values()
            .filter(|i| i.kind == fa_model::InstrumentKind::BankAccount)
    };
    let selected = banks().find(|i| i.code == code).ok_or_else(|| {
        instrument_refusal("no such BankAccount instrument at the selected prefix")
    })?;
    if banks().any(|i| {
        i.vid != selected.vid
            && (i.code == code
                || (i.mirrors_account, i.unit) == (selected.mirrors_account, selected.unit))
    }) {
        return Err(instrument_refusal(
            "the bank instrument does not identify a unique account and unit",
        ));
    }
    Ok(selected)
}

impl crate::Book {
    /// Compare caller-supplied bytes with an open draft at one prefix.
    /// The expected manifest is a comparison value, never a document lookup.
    /// Active claims still require their original, governed evidence.
    pub fn review_draft_bank_input(
        &mut self,
        capability: &Capability,
        name: &str,
        instrument_code: &str,
        request: BankPreviewRequest,
    ) -> Outcome<BankDraftMatchReview> {
        let BankPreviewRequest {
            format,
            bytes,
            csv_layout,
            date_window_days,
            previous_manifest,
            replay,
        } = request;
        let (at, instrument) = match self.bank_preview_target(
            capability,
            instrument_code,
            replay.map(|basis| basis.known_at),
        )? {
            Ok(target) => target,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // Release the raw statement and derived document buffers before
        // replaying the journal into the scratch book.
        let preview = {
            let policy = EvidencePolicy::embedded()?;
            let source = match statement_document(
                self.context().book_id,
                capability,
                format,
                bytes,
                &policy,
            )? {
                Ok(source) => source,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let history =
                match self.bank_input_history(capability, previous_manifest, source.oid(), at)? {
                    Ok(history) => history,
                    Err(refusal) => return Ok(Err(refusal)),
                };
            let input = match BankInterpretation::parse(
                self.context(),
                &source,
                format,
                instrument.mirrors_account,
                csv_layout.as_ref(),
                history.predecessors.first(),
                &policy,
            )? {
                Ok(input) => input,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if instrument.unit != input.manifest.unit {
                return Ok(Err(instrument_currency_refusal()));
            }
            if let Err(refusal) = history.verify_successor(&input.extract, &input.manifest) {
                return Ok(Err(refusal));
            }
            let manifest_oid = input.manifest_document.oid();
            if replay.is_some_and(|basis| basis.manifest_oid != manifest_oid) {
                return Ok(Err(manifest_conflict()));
            }
            BankPreview {
                manifest_oid,
                verified_predecessors: history.predecessors.len(),
                lines: bank_lines(&input.extract, input.manifest.statement_oid),
                manifest: input.manifest,
            }
        };
        let trunk = match self.match_bank_preview(capability, &preview, at, date_window_days)? {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.compare_draft_bank_matches(capability, name, Some(instrument), trunk, Some(&preview))
    }

    /// Compare the original statement match with the effect of every
    /// retained plan in an open draft. Neither view publishes a claim.
    pub fn review_draft_bank_matches(
        &mut self,
        capability: &Capability,
        name: &str,
        instrument_code: Option<&str>,
        mut request: BankMatchRequest,
    ) -> Outcome<BankDraftMatchReview> {
        let instrument = if let Some(code) = instrument_code {
            let (at, inventory) =
                match self.bank_review_instruments(capability, request.known_at)? {
                    Ok(snapshot) => snapshot,
                    Err(refusal) => return Ok(Err(refusal)),
                };
            request.known_at = Some(at);
            match unique_bank(&inventory, code) {
                Ok(selected) => Some(selected.clone()),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };
        // Admit the original governed bytes and active claims on the real
        // book before any draft read. A historical scratch policy can
        // never grant the caller access to a source denied today.
        let trunk = match self.match_bank_statement(capability, request)? {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if instrument.as_ref().is_some_and(|i| {
            (i.mirrors_account, i.unit) != (trunk.manifest.account, trunk.manifest.unit)
        }) {
            return Ok(Err(instrument_refusal(
                "the retained statement belongs to a different ledger account or unit",
            )));
        }
        self.compare_draft_bank_matches(capability, name, instrument, trunk, None)
    }

    fn compare_draft_bank_matches(
        &mut self,
        capability: &Capability,
        name: &str,
        instrument: Option<fa_journal::InstrumentRow>,
        trunk: BankMatchReport,
        preview: Option<&BankPreview>,
    ) -> Outcome<BankDraftMatchReview> {
        let retained = match preview {
            Some(input) => self.bank_import_retained(input, trunk.known_at)?,
            None => true,
        };
        // Most first reviews happen before the preparer knows what needs
        // posting. With a verified Open alone the exact effect is identity.
        // Never invent a scratch publication or an empty PostBatch.
        match self.bank_draft_opening(capability, name, trunk.known_at)? {
            Err(refusal) => return Ok(Err(refusal)),
            Ok(Some((body, open))) => {
                if let Err(refusal) = self.read_scope(capability.holder(), capability)? {
                    return Ok(Err(refusal));
                }
                let source = BankDraftSource::Opening {
                    known_at: trunk.known_at,
                    body,
                    open,
                };
                return Ok(Ok(BankDraftMatchReview {
                    supplied: preview.is_some(),
                    retained,
                    draft_source: None,
                    instrument,
                    source_digest: source.digest()?,
                    source,
                    draft_entries: Vec::new(),
                    comparison: BankDraftComparison::compare(&trunk, None)?,
                    rehearsed: trunk.clone(),
                    trunk,
                }));
            }
            Ok(None) => {}
        }
        let (mut scratch, rehearsal) =
            match self.rehearse_draft_at(capability.holder(), capability, name, trunk.known_at)? {
                Ok(rehearsal) => rehearsal,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let at = rehearsal.batch.recorded_at;
        let result = match preview {
            Some(input) => {
                scratch.match_bank_preview(capability, input, at, trunk.date_window_days)?
            }
            None => scratch.match_bank_statement(
                capability,
                BankMatchRequest {
                    manifest_oid: trunk.manifest_oid,
                    known_at: Some(at),
                    date_window_days: trunk.date_window_days,
                },
            )?,
        };
        let rehearsed = match result {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.read_scope(capability.holder(), capability)? {
            return Ok(Err(refusal));
        }
        if rehearsed.manifest != trunk.manifest
            || rehearsed.lines != trunk.lines
            || rehearsed.decision_epoch != trunk.decision_epoch
            || rehearsed.confirmed_matches != trunk.confirmed_matches
            || rehearsed.occupied_bank_lines != trunk.occupied_bank_lines
            || rehearsed.claimed_cash_legs != trunk.claimed_cash_legs
        {
            return Ok(Err(closure_drift(
                "draft rehearsal changed the statement, matching policy or active claims",
            )));
        }
        Ok(Ok(BankDraftMatchReview {
            supplied: preview.is_some(),
            retained,
            draft_source: None,
            instrument,
            source_digest: rehearsal.source.digest()?,
            source: BankDraftSource::Planned(rehearsal.source),
            draft_entries: rehearsal.batch.entries,
            comparison: BankDraftComparison::compare(&trunk, Some(&rehearsed))?,
            trunk,
            rehearsed,
        }))
    }
}

fn manifest_conflict() -> Refusal {
    Refusal::new(
        code::IDEMPOTENCY_CONFLICT,
        exit::CONFLICT,
        "the bank statement interpretation differs from the reviewed manifest",
        "plan §4.9 and §9.5 (immutable statement interpretation)",
        "check the exact bytes, account, parser, layout and predecessor against the review. Repeat the review if any changed, then supply its manifest_oid as --expect-manifest",
    )
}

fn instrument_currency_refusal() -> Refusal {
    Refusal::new(
        code::UNIT_POLICY,
        exit::REFUSAL,
        "the statement currency differs from the registered bank instrument's unit",
        "plan §5.2 and §9.5 (explicit bank mapping without implicit conversion)",
        "select a BankAccount instrument in the statement currency",
    )
}

fn instrument_refusal(message: &str) -> Refusal {
    Refusal::new(
        code::UNKNOWN_ACCOUNT,
        exit::REFUSAL,
        message,
        "plan §9.5 (explicit bank-to-GL account mapping)",
        "check fa instrument list --json and select a unique BankAccount code matching the statement's account and unit at this prefix",
    )
}

fn reconciliation_progress(
    lines: &[BankStatementLine],
    proposals: &[ReconciliationMatch],
    candidates: &[BankMatchCandidate],
    confirmed_matches: &[BankMatchRecorded],
    occupied_bank_lines: &BTreeSet<(Oid, u32)>,
    claimed_cash_legs: &BTreeMap<(VId, u16), i128>,
    closing_difference: i128,
) -> Result<BankReconciliationProgress, BookError> {
    if lines.len() != proposals.len() {
        return Err(corrupt(
            "reconciliation progress needs one proposal per source line",
        ));
    }
    let confirmed_lines: BTreeSet<_> = confirmed_matches
        .iter()
        .map(|recorded| {
            (
                recorded.confirmation.statement_oid,
                recorded.confirmation.line_ordinal,
            )
        })
        .collect();
    let source_lines: BTreeSet<_> = lines
        .iter()
        .map(|line| (line.statement_oid, line.line_ordinal))
        .collect();
    if confirmed_lines.len() != confirmed_matches.len()
        || source_lines.len() != lines.len()
        || !confirmed_lines.is_subset(&source_lines)
        || !confirmed_lines.is_subset(occupied_bank_lines)
    {
        return Err(corrupt(
            "reconciliation progress has inconsistent source-line claims",
        ));
    }
    let mut progress = BankReconciliationProgress {
        confirmed: BankCashAmounts::default(),
        occupied: BankCashAmounts::default(),
        remaining: BankCashAmounts::default(),
        proposed: BankCashAmounts::default(),
        unmatched: BankCashAmounts::default(),
        outstanding: BankCashAmounts::default(),
        all_statement_lines_confirmed: confirmed_lines.len() == lines.len(),
        closing_balances_equal: closing_difference == 0,
    };
    let mut selected_ordinals = BTreeSet::new();
    for (line, proposal) in lines.iter().zip(proposals) {
        let line_oid = line.oid().map_err(|e| corrupt(e.to_string()))?;
        if proposal.bank_line_ids.as_slice() != [line_oid] {
            return Err(corrupt(
                "a progress proposal does not identify its source line",
            ));
        }
        let key = (line.statement_oid, line.line_ordinal);
        if confirmed_lines.contains(&key) {
            progress.confirmed.add_line(line)?;
            continue;
        }
        progress.remaining.add_line(line)?;
        if occupied_bank_lines.contains(&key) {
            progress.occupied.add_line(line)?;
        } else if let Some(ordinal) = proposal.matched_entry_ordinal {
            let candidate = candidates
                .get(
                    usize::try_from(ordinal)
                        .map_err(|_| corrupt("invalid progress candidate ordinal"))?,
                )
                .ok_or_else(|| corrupt("missing progress candidate"))?;
            if candidate.candidate.entry_ordinal != ordinal
                || claimed_cash_legs.contains_key(&candidate.key())
                || !selected_ordinals.insert(ordinal)
            {
                return Err(corrupt(
                    "a progress proposal reuses or misidentifies a cash leg",
                ));
            }
            progress.proposed.add_line(line)?;
        } else {
            progress.unmatched.add_line(line)?;
        }
    }
    for candidate in candidates {
        if selected_ordinals.contains(&candidate.candidate.entry_ordinal) {
            continue;
        }
        progress.outstanding.add(
            left_of(claimed_cash_legs, candidate),
            candidate.candidate.side == Side::Debit,
        )?;
    }
    Ok(progress)
}

/// One complete CSV layout. It reads a file with these four columns as it
/// stands; `fa help bank` and [`csv_layout_fix`] show it.
pub const CSV_LAYOUT_EXAMPLE: &str = r#"{"version":1,"name":"my-bank","headers":["Date","Description","Amount","Balance"],"booking_date":"Date","reference":"Description","amount":{"column":"Amount","positive":"credit"},"statement":{"instrument_id":"BANK-123","sequence_number":1,"currency":"USD","statement_date":"2026-01-31","opening_balance":"0.00","closing_balance":"1250.00"}}"#;

/// How to read a bank's own CSV download: a command with a complete layout,
/// and what each part of the layout says.
#[must_use]
pub fn csv_layout_fix() -> String {
    format!(
        "run the same command with the file's own layout in --layout, for example `fa bank import statement.csv --bank-format csv --account 1000 --layout '{CSV_LAYOUT_EXAMPLE}' --json` (fa bank import on the host also takes a file that holds the JSON). {}",
        concat!(
            "headers repeats the file's first line, with the columns you do not use. ",
            r#"amount names one signed column, whose positive amounts are "credit" (money coming in) or "debit" (money going out), or two columns: {"debit":"<column of money going out>","credit":"<column of money coming in>"}. "#,
            "statement repeats the bank's statement: instrument_id is its account number, sequence_number its statement number (count your imports 1, 2, 3 when the bank prints none), and both balances are strings. ",
            r#"Optional: value_date and counterparty (column names), date_format "YYYY-MM-DD", "MM/DD/YYYY" or "DD/MM/YYYY", delimiter "," ";" or a tab, decimal_separator "." or ",""#,
        )
    )
}

fn intake_error(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::DOCUMENT_INTAKE,
        exit::USAGE,
        message,
        "plan §9.5; exact bank statement parsing and opening + activity = closing",
        "provide one internally balanced statement in the declared --bank-format; use exact fixed-scale decimal amounts, never scientific notation",
    )
}

fn corrupt(message: impl Into<String>) -> BookError {
    KernelError::Corrupt(format!("bank import closure: {}", message.into())).into()
}

fn closure_drift(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::DOCUMENT_DRIFT,
        exit::VERIFICATION,
        format!("bank import closure: {}", message.into()),
        "FA-INV-04; FA-INV-05; plan §9.5 (the retained source and interpretation verify)",
        "preserve the store and investigate the retained bank statement, manifest and import receipt before relying on a match",
    )
}

fn policy_kind(policy: &EvidencePolicy, name: &str) -> Result<u8, BookError> {
    policy
        .kind_by_name(name)
        .map(|row| row.tag)
        .ok_or_else(|| corrupt(format!("missing registered document kind {name}")))
}

/// A saved `fwc` Plaid `transactions_sync` payload as a statement. The
/// payload's own checks (robot schema version, connector, operation,
/// receipt hash, exact amounts, balance continuity) run here; the retained
/// statement document is the payload itself.
fn parse_plaid_sync(
    text: &str,
    units: &fa_formats::UnitCatalog,
) -> Result<BankStatementExtract, fa_formats::FormatError> {
    fa_formats::fwc::parse_fwc_plaid_transactions_sync(text, units).map(|feed| feed.extract)
}

fn parsed(
    format: BankFormat,
    bytes: &[u8],
    layout: Option<&BankCsvLayout>,
) -> Result<BankStatementExtract, Refusal> {
    let text = core::str::from_utf8(bytes)
        .map_err(|_| intake_error("the bank statement must be valid UTF-8"))?;
    let units = fa_formats::UnitCatalog::embedded().map_err(|e| intake_error(e.to_string()))?;
    let parse = match format {
        BankFormat::Camt053 => fa_formats::bank::parse_camt053,
        BankFormat::Camt052 => fa_formats::bank::parse_camt052,
        BankFormat::Bai2 => fa_formats::bank::parse_bai2,
        BankFormat::Ofx => fa_formats::bank::parse_ofx_qbo,
        BankFormat::OfxRevisionOne => fa_formats::bank::replay_ofx_qbo_revision_one,
        BankFormat::Mt940 => fa_formats::bank::parse_mt940,
        BankFormat::Csv => fa_formats::bank::parse_bank_csv,
        BankFormat::PlaidSync => parse_plaid_sync,
    };
    let extract = if let Some(layout) = layout {
        if format != BankFormat::Csv {
            return Err(intake_error(
                "a declared CSV layout applies only to the csv bank format",
            ));
        }
        layout.validate().map_err(intake_error)?;
        let bytes = layout
            .canonical_bytes()
            .map_err(|error| intake_error(error.to_string()))?;
        if !matches!(BankCsvLayout::decode(&bytes), Ok(decoded) if decoded == *layout) {
            return Err(intake_error(
                "the declared CSV layout violates its bounded canonical contract",
            ));
        }
        fa_formats::bank::parse_bank_csv_with_layout(text, &units, layout)
    } else {
        parse(text, &units)
    }
    .map_err(|e| {
        let mut refusal = intake_error(e.to_string());
        if format == BankFormat::Csv
            && layout.is_none()
            && fa_formats::bank::bank_csv_needs_layout(text)
        {
            refusal.fix = csv_layout_fix();
        }
        refusal
    })?;
    if extract.lines.len() > MAX_BANK_LINES {
        return Err(intake_error(format!(
            "this statement has {} lines; max_import_documents={} permits at most {MAX_BANK_LINES} lines plus the source and manifest in one atomic import; request a smaller statement from the source",
            extract.lines.len(),
            fa_model::limits::MAX_IMPORT_DOCUMENTS,
        )));
    }
    for line in &extract.lines {
        if line.amount.mantissa <= 0
            || line.counterparty.len() > fa_model::limits::MAX_MEMO_BYTES
            || line.reference.len() > fa_model::limits::MAX_MEMO_BYTES
        {
            return Err(intake_error(format!(
                "bank line {} needs a positive exact amount and counterparty/reference of at most {} UTF-8 bytes",
                line.line_ordinal,
                fa_model::limits::MAX_MEMO_BYTES,
            )));
        }
        if line.booking_date > extract.statement_date {
            return Err(intake_error(format!(
                "bank line {} books after the statement closing date",
                line.line_ordinal,
            )));
        }
    }
    extract
        .verify_internal_balance()
        .map_err(|e| intake_error(e.to_string()))?;
    Ok(extract)
}

fn bank_lines(extract: &BankStatementExtract, statement_oid: Oid) -> Vec<BankStatementLine> {
    extract
        .lines
        .iter()
        .map(|line| BankStatementLine {
            statement_oid,
            statement_seq: extract.sequence_number,
            line_ordinal: line.line_ordinal,
            booking_date: line.booking_date,
            value_date: line.value_date,
            side: line.side,
            amount: line.amount,
            counterparty: line.counterparty.clone(),
            reference: line.reference.clone(),
        })
        .collect()
}

/// Constructible only from the canonical parser in this module. Never
/// accepted by the native confirmation or retained evidence paths.
pub(crate) struct BankPreview {
    manifest_oid: Oid,
    manifest: BankImportManifest,
    lines: Vec<BankStatementLine>,
    // Checked on the original book. Scratch commit positions are not
    // the recorded coordinates of retained evidence.
    verified_predecessors: usize,
}

struct VerifiedBankImport {
    manifest: BankImportManifest,
    extract: BankStatementExtract,
    lines: Vec<BankStatementLine>,
    witness: BankImportWitness,
}

/// Canonical output of one interpretation before any ledger effects.
struct BankInterpretation {
    extract: BankStatementExtract,
    documents: Vec<Document>,
    manifest: BankImportManifest,
    manifest_document: Document,
}

#[derive(Default)]
pub(crate) struct BankInputHistory {
    predecessors: Vec<BankImportWitness>,
    previous_source: Option<(String, String)>,
}

impl BankInputHistory {
    fn verify_successor(
        &self,
        extract: &BankStatementExtract,
        manifest: &BankImportManifest,
    ) -> Result<(), Refusal> {
        if let Some((instrument, currency)) = &self.previous_source {
            same_bank_source(extract, instrument, currency)?;
        }
        if let Some(previous) = self.predecessors.first() {
            manifest.verify_predecessor(previous)?;
        }
        Ok(())
    }
}

fn predecessor_error(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::BANK_CONTINUITY,
        exit::REFUSAL,
        message,
        "plan §9.5 (explicit predecessor continuity is checked against the retained source)",
        "select the immediately preceding --previous-import for this bank account; correct source gaps or import without a predecessor as explicitly unlinked evidence",
    )
}

fn same_bank_source(
    current: &BankStatementExtract,
    previous_instrument: &str,
    previous_currency: &str,
) -> Result<(), Refusal> {
    if current.instrument_account_id.trim().is_empty()
        || previous_instrument.trim().is_empty()
        || current.instrument_account_id != previous_instrument
        || current.currency != previous_currency
    {
        return Err(predecessor_error(
            "the retained predecessor identifies a different bank account or currency, or its bank identity is absent",
        ));
    }
    Ok(())
}

fn chain_bound() -> Refusal {
    predecessor_error(format!(
        "bank predecessor history exceeds max_bank_predecessor_depth={}; no prefix was accepted as the complete checked chain",
        fa_model::limits::MAX_BANK_PREDECESSOR_DEPTH,
    ))
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    fn authorize_bank(&self, cx: &PurposeContexts, cap: &Capability) -> Outcome<()> {
        if let Err(denial) = fa_policy::admit_read(cap, cap.holder(), self.context().book_id)
            .and_then(|()| fa_policy::require(cap, Op::Reconcile, "working with bank statements"))
            .and_then(|()| fa_policy::reach(cap, &Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, cap)?.map(|_| ()))
        })
    }

    pub(crate) async fn bank_review_instruments(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, fa_journal::ReaSnapshot)> {
        let at = match self.admit_bank_match_history(cx, capability, known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // A cold directory open can retire the delta from genesis even at
        // HEAD. Hydrate after admission and verify the original prefix.
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.admit_bank_match_history(cx, capability, Some(at))? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            fa_journal::entry_history::verify_entry_history(db, cx, book, Some(at))?;
            Ok(Ok((at, fa_journal::read_rea_at(db, book, at)?)))
        })
    }

    fn bank_account(
        &self,
        cx: &PurposeContexts,
        account: VId,
        unit: UnitId,
        known_at: CommitSeq,
    ) -> Outcome<fa_journal::rows::AccountRow> {
        self.query(cx, |db, book| {
            let Some(row) = db.vertex_at(account, known_at).map_err(KernelError::from)? else {
                return Ok(Err(Refusal::unknown_account(account, known_at)));
            };
            if !row.labels.contains(&fa_model::symbols::label::ACCOUNT) {
                return Ok(Err(intake_error("the bank mapping does not name an Account")));
            }
            let account = fa_journal::rows::AccountRow::decode(&row)?;
            if !fa_journal::bank::admits_statement_account(&account) {
                return Ok(Err(intake_error("bank matching requires a debit-normal Asset or credit-normal Liability leaf; statement balances stay signed as debits minus credits")));
            }
            if !book.units.get(unit).is_some_and(|unit| matches!(unit.kind, fa_money::UnitKind::Currency { .. })) {
                return Ok(Err(intake_error("the statement must use a registered currency unit")));
            }
            match account.unit_policy {
                UnitPolicy::Single(fixed) if fixed != unit => {
                    return Ok(Err(Refusal::new(code::UNIT_POLICY, exit::REFUSAL,
                        "the bank statement currency differs from the mapped account's fixed unit",
                        "plan §5.2; §9.5 (no implicit bank-statement FX conversion)",
                        "select the bank or credit-card account for this statement's currency")));
                }
                _ => {}
            }
            Ok(Ok(account))
        })
    }

    pub(crate) async fn bank_target(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, fa_journal::InstrumentRow, BankImportTarget)> {
        let (at, inventory) = match self
            .bank_review_instruments(cx, capability, known_at)
            .await?
        {
            Ok(snapshot) => snapshot,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let bank = match unique_bank(&inventory, code) {
            Ok(bank) => bank,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(self
            .bank_account(cx, bank.mirrors_account, bank.unit, at)?
            .map(|account| {
                (
                    at,
                    bank.clone(),
                    BankImportTarget {
                        account: account.vid,
                        account_code: account.code,
                        unit: bank.unit,
                    },
                )
            }))
    }

    /// Check current intake authority and the complete bank mapping before a
    /// caller opens a statement, a custom layout or a connector.
    pub async fn bank_import_target(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        code: &str,
    ) -> Outcome<BankImportTarget> {
        if let Err(refusal) = self.preflight_intake(cx, capability, IntakeAction::BankImport)? {
            return Ok(Err(refusal));
        }
        Ok(self
            .bank_target(cx, capability, code, None)
            .await?
            .map(|(_, _, target)| target))
    }

    /// Revalidate the mapping on the writer. A previously selected account
    /// cannot authorize an import after its instrument has become ambiguous.
    pub async fn import_bank_statement_for_instrument(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        code: &str,
        request: BankImportRequest,
        layout: Option<BankCsvLayout>,
    ) -> Outcome<BankImportRecorded> {
        let target = match self.bank_import_target(cx, capability, code).await? {
            Ok(target) => target,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if request.account != target.account {
            return Ok(Err(instrument_refusal(
                "the selected bank instrument mirrors a different ledger account",
            )));
        }
        self.import_bank_statement_inner(cx, capability, request, layout, Some(target.unit))
            .await
    }

    /// One atomic intake. Linked v2 imports replay their explicit predecessor
    /// chain and publish one native, immutable choice for this account/source.
    /// Exact re-imports return the original receipt across authorized uploaders.
    pub async fn import_bank_statement(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: BankImportRequest,
    ) -> Outcome<BankImportRecorded> {
        self.import_bank_statement_inner(cx, capability, request, None, None)
            .await
    }

    /// Import original CSV bytes under an explicit retained layout. The source
    /// and account acquire one immutable interpretation at atomic publication.
    pub async fn import_bank_statement_with_layout(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: BankImportRequest,
        layout: BankCsvLayout,
    ) -> Outcome<BankImportRecorded> {
        self.import_bank_statement_inner(cx, capability, request, Some(layout), None)
            .await
    }
}

fn statement_document(
    book_id: fa_model::Id128,
    capability: &Capability,
    format: BankFormat,
    bytes: Vec<u8>,
    policy: &EvidencePolicy,
) -> Outcome<Document> {
    if u64::try_from(bytes.len()).map_or(true, |size| size > policy.max_document_bytes) {
        return Ok(Err(intake_error(format!(
            "bank statement exceeds max_document_bytes={}",
            policy.max_document_bytes,
        ))));
    }
    if format == BankFormat::OfxRevisionOne {
        return Ok(Err(intake_error(
            "OFX revision 1 is available only to replay retained evidence",
        )));
    }
    Ok(Ok(Document {
        book_id,
        kind: policy_kind(policy, "BankStatement")?,
        mime: format.mime().into(),
        grade: fa_journal::upload::upload_grade(policy, capability.sod_profile())?,
        retrieved_by: capability.holder(),
        bytes,
    }))
}

/// Bank statement parsers (`fa_formats::UnitCatalog::embedded()`) decode ISO-4217
/// currencies at their standard v0 scale (`USD@v0`). Look up `<code>@v0` first so
/// precision evolution (`fa unit version USD --scale 4`) never breaks verification
/// of retained pre-cutover bank imports or mismatches ISO-4217 statement lines.
fn bank_statement_unit(units: &fa_money::UnitRegistry, currency: &str) -> Option<UnitId> {
    units
        .lookup(&format!("{currency}@v0"))
        .or_else(|| units.lookup(currency))
}

impl BankInterpretation {
    fn parse(
        book: &fa_journal::BookContext,
        source: &Document,
        format: BankFormat,
        account: VId,
        csv_layout: Option<&BankCsvLayout>,
        previous: Option<&BankImportWitness>,
        policy: &EvidencePolicy,
    ) -> Outcome<BankInterpretation> {
        let extract = match parsed(format, &source.bytes, csv_layout) {
            Ok(extract) => extract,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(unit) = bank_statement_unit(&book.units, &extract.currency) else {
            return Ok(Err(intake_error(
                "the statement currency is not registered in this book",
            )));
        };
        if extract.lines.iter().any(|line| line.amount.unit != unit) {
            return Ok(Err(intake_error(
                "parsed line units differ from the statement's registered book currency",
            )));
        }
        let lines = bank_lines(&extract, source.oid());
        let mut documents = Vec::with_capacity(lines.len() + 2);
        let derived_grade = fa_journal::upload::upload_grade(policy, Profile::Agent)?;
        let line_kind = policy_kind(policy, "Other")?;
        let mut line_oids = Vec::with_capacity(lines.len());
        for line in lines {
            let bytes = line.canonical_bytes().map_err(|e| corrupt(e.to_string()))?;
            BankStatementLine::decode(&bytes).map_err(|e| corrupt(e.to_string()))?;
            let document = Document {
                book_id: book.book_id,
                kind: line_kind,
                mime: LINE_MIME.into(),
                grade: derived_grade,
                retrieved_by: source.retrieved_by,
                bytes,
            };
            line_oids.push(document.oid());
            documents.push(document);
        }
        let manifest = BankImportManifest {
            book_id: book.book_id,
            account,
            format,
            statement_oid: source.oid(),
            statement_commit: source.doc_commit(),
            unit,
            sequence_number: extract.sequence_number,
            statement_date: extract.statement_date,
            opening_balance: extract.opening_balance,
            closing_balance: extract.closing_balance,
            line_oids,
            csv_layout: csv_layout.cloned(),
            predecessor: previous.map(BankImportWitness::predecessor),
        };
        let manifest_document = Document {
            book_id: manifest.book_id,
            kind: policy_kind(policy, "Workpaper")?,
            mime: MANIFEST_MIME.into(),
            grade: derived_grade,
            retrieved_by: source.retrieved_by,
            bytes: manifest
                .canonical_bytes()
                .map_err(|e| corrupt(e.to_string()))?,
        };
        Ok(Ok(BankInterpretation {
            extract,
            documents,
            manifest,
            manifest_document,
        }))
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    async fn import_bank_statement_inner(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: BankImportRequest,
        csv_layout: Option<BankCsvLayout>,
        instrument_unit: Option<UnitId>,
    ) -> Outcome<BankImportRecorded> {
        if let Err(refusal) = self.preflight_intake(cx, capability, IntakeAction::BankImport)? {
            return Ok(Err(refusal));
        }
        let policy = EvidencePolicy::embedded()?;
        let source = match statement_document(
            self.context().book_id,
            capability,
            request.format,
            request.bytes,
            &policy,
        )? {
            Ok(source) => source,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let known_at = self.head(cx)?;
        let history = match self
            .bank_input_history(
                cx,
                capability,
                request.previous_manifest,
                source.oid(),
                known_at,
            )
            .await?
        {
            Ok(history) => history,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let interpret = |format| {
            BankInterpretation::parse(
                self.context(),
                &source,
                format,
                request.account,
                csv_layout.as_ref(),
                history.predecessors.first(),
                &policy,
            )
        };
        let mut candidate = interpret(request.format)?;
        let mut previous_receipt = if let Ok(current) = &candidate {
            match self.bank_import_receipt(
                cx,
                &current.manifest,
                current.manifest_document.oid(),
            )? {
                Ok(receipt) => receipt,
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };
        // Only a verified, exact old receipt selects revision 1. In particular,
        // holding the source XML (or an unrelated import) cannot admit new
        // evidence under the retired interpretation. Current exact retries have
        // already resolved above and do not consult the retired reader.
        if request.format == BankFormat::Ofx
            && previous_receipt.is_none()
            && self.query(cx, |db, _| {
                Ok(fa_journal::evidence::document_record(db, &source.oid())?.is_some())
            })?
            && let Ok(old) = interpret(BankFormat::OfxRevisionOne)?
        {
            match self.bank_import_receipt(cx, &old.manifest, old.manifest_document.oid())? {
                Ok(Some(receipt)) => {
                    candidate = Ok(old);
                    previous_receipt = Some(receipt);
                }
                Ok(None) => {}
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        let BankInterpretation {
            extract,
            mut documents,
            manifest,
            manifest_document,
        } = match candidate {
            Ok(candidate) => candidate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // A multi-currency account can admit more than this instrument.
        // Check before returning even a previously retained import receipt.
        if instrument_unit.is_some_and(|unit| unit != manifest.unit) {
            return Ok(Err(instrument_currency_refusal()));
        }
        let account = match self.bank_account(cx, request.account, manifest.unit, known_at)? {
            Ok(account) => account,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = history.verify_successor(&extract, &manifest) {
            return Ok(Err(refusal));
        }
        let predecessors = history.predecessors;
        let manifest_oid = manifest_document.oid();
        // Check the interpretation selected by the native parser, including
        // legacy OFX receipts, before either retry path or any publication.
        if request
            .expected_manifest
            .is_some_and(|expected| expected != manifest_oid)
        {
            return Ok(Err(manifest_conflict()));
        }
        let mut derivations = documents.clone();
        documents.push(source);
        derivations.push(manifest_document.clone());
        documents.push(manifest_document);
        // An unlinked import recorded before this statement gained predecessor
        // linkage stays an exact repeat: it returns its original receipt. Only
        // a new unlinked manifest meets the recorded link below.
        let linked_receipt_recorded = match previous_receipt {
            Some(receipt) if manifest.predecessor.is_none() && manifest.csv_layout.is_none() => {
                return Ok(Ok(BankImportRecorded {
                    manifest_oid,
                    manifest: manifest.clone(),
                    receipt: ImportRecorded {
                        receipt,
                        recorded: Vec::new(),
                        already_held: manifest.closure(manifest_oid),
                        already_recorded: true,
                    },
                    verified_predecessors: 0,
                }));
            }
            other => other.is_some(),
        };
        let existing_link = match self.query(cx, |db, book| {
            Ok(fa_journal::import::read_bank_statement_link_with_manifest(
                db,
                book.book_id,
                &manifest,
            )?)
        })? {
            Ok(link) => link,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Some(existing) = existing_link {
            if existing.manifest != manifest || existing.manifest_oid != manifest_oid {
                return Ok(Err(Refusal::new(
                    code::IDEMPOTENCY_CONFLICT,
                    exit::CONFLICT,
                    format!(
                        "this account's statement already has an immutable interpretation in manifest {}",
                        fa_journal::evidence::hex(&existing.manifest_oid.0),
                    ),
                    "plan §4.9; §9.5 (one immutable declared interpretation per account/source statement)",
                    "repeat the original statement, parser, account, layout and --previous-import; another uploader or import key cannot replace the recorded interpretation",
                )));
            }
            // The caller supplied and parsed these exact bytes and layout.
            // An unlinked retry verifies the immutable native receipt without
            // requesting disclosure of a governed stored BankStatement.
            if manifest.predecessor.is_none() {
                return Ok(Ok(BankImportRecorded {
                    manifest_oid,
                    receipt: ImportRecorded {
                        receipt: existing.receipt,
                        recorded: Vec::new(),
                        already_held: manifest.closure(manifest_oid),
                        already_recorded: true,
                    },
                    manifest,
                    verified_predecessors: 0,
                }));
            }
            let retry_at = self.head(cx)?;
            let verified = match self
                .load_bank_import(cx, capability, manifest_oid, retry_at)
                .await?
            {
                Ok(verified) => verified,
                Err(refusal) => return Ok(Err(refusal)),
            };
            return Ok(Ok(BankImportRecorded {
                manifest_oid,
                receipt: ImportRecorded {
                    receipt: verified.witness.receipt().clone(),
                    recorded: Vec::new(),
                    already_held: manifest.closure(manifest_oid),
                    already_recorded: true,
                },
                manifest,
                verified_predecessors: predecessors.len(),
            }));
        }
        if linked_receipt_recorded {
            return Ok(Err(closure_drift(
                "a bound manifest was imported without its atomic native interpretation record",
            )));
        }
        let key = fa_journal::evidence::hex(&manifest_oid.0);
        let import_request = fa_journal::ImportRequest {
            principal: capability.holder(),
            source: IntakeSource::Upload {
                principal: capability.holder(),
            },
            idempotency_key: key.into_bytes(),
            effective_date: extract.statement_date,
            description: self.seal_text(cx, "Bank statement and canonical parsed lines")?,
            documents,
        };
        let context = self.context().clone();
        let preparation = match fa_journal::import::prepare_import_in_store(
            &mut self.db,
            cx,
            &context,
            capability,
            &self.blobs,
            import_request,
        )
        .await?
        {
            Ok(preparation) => preparation,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let receipt = match preparation {
            fa_journal::import::ImportPreparation::AlreadyRecorded(receipt) => receipt,
            fa_journal::import::ImportPreparation::Ready(mut prepared) => {
                if let Err(refusal) = prepared.witness_account(&self.db, &account)? {
                    prepared.abort();
                    return Ok(Err(refusal));
                }
                for previous in &predecessors {
                    if let Err(refusal) = prepared.witness_bank_import(&self.db, previous)? {
                        prepared.abort();
                        return Ok(Err(refusal));
                    }
                }
                match prepared.bind_bank_statement(&mut self.db, &manifest, predecessors.first())? {
                    Err(refusal) => {
                        prepared.abort();
                        return Ok(Err(refusal));
                    }
                    Ok(Some(recorded)) => {
                        prepared.abort();
                        return Ok(Ok(BankImportRecorded {
                            manifest_oid,
                            manifest,
                            receipt: recorded,
                            verified_predecessors: predecessors.len(),
                        }));
                    }
                    Ok(None) => {}
                }
                let prepared =
                    match prepared.with_document_derivations(&mut self.db, cx, &derivations)? {
                        Ok(prepared) => prepared,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                match prepared.commit(&mut self.db, cx).await? {
                    Ok(receipt) => receipt,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
        };
        if receipt.already_recorded && manifest.predecessor.is_some() {
            let retry_at = self.head(cx)?;
            if let Err(refusal) = self
                .load_bank_import(cx, capability, manifest_oid, retry_at)
                .await?
            {
                return Ok(Err(refusal));
            }
        }
        if receipt.already_recorded
            && manifest.csv_layout.is_some()
            && manifest.predecessor.is_none()
        {
            let link = match self.query(cx, |db, book| {
                Ok(fa_journal::import::read_bank_statement_link_with_manifest(
                    db,
                    book.book_id,
                    &manifest,
                )?)
            })? {
                Ok(link) => link,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if !link.is_some_and(|link| {
                link.manifest == manifest
                    && link.manifest_oid == manifest_oid
                    && link.receipt == receipt.receipt
            }) {
                return Ok(Err(closure_drift(
                    "the repeated CSV import lacks its exact native interpretation binding",
                )));
            }
        }
        Ok(Ok(BankImportRecorded {
            manifest_oid,
            manifest,
            receipt,
            verified_predecessors: predecessors.len(),
        }))
    }

    fn bank_import_receipt(
        &self,
        cx: &PurposeContexts,
        manifest: &BankImportManifest,
        manifest_oid: Oid,
    ) -> Outcome<Option<RunReceipt>> {
        self.query(cx, |db, book| {
            let Some(_) = fa_journal::evidence::document_record(db, &manifest_oid)? else {
                return Ok(Ok(None));
            };
            let chain = fa_journal::custody::custody_chain(db, &manifest_oid)?;
            let Some((event, _)) = chain.first() else {
                return Ok(Err(closure_drift("manifest has no import receipt")));
            };
            let CustodyBody::Receipt {
                run_ref: Some(run), ..
            } = &event.body
            else {
                return Ok(Err(closure_drift(
                    "manifest was not recorded in an atomic bank import",
                )));
            };
            let Some(receipt) = fa_journal::import::read_run(db, *run)? else {
                return Ok(Err(closure_drift("manifest import run is missing")));
            };
            Ok(fa_journal::import::verify_receipt_in(
                db,
                book.book_id,
                &receipt,
                &manifest.closure(manifest_oid),
            )?
            .map(|()| Some(receipt)))
        })
    }

    async fn full_bank_document(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        oid: Oid,
    ) -> Outcome<Document> {
        const FULL_SOURCE_AUTHORITY: &str = "bank continuity and matching must replay the complete original BankStatement; a redacted view cannot supply those bytes. Use an authorized capability allowing full source disclosure. On the embedded-owner CLI, pass --grant privileged explicitly; launch-bound MCP templates cannot add or hold that operation";
        Ok(match self.read_document_for(cx, capability, &oid).await? {
            Err(mut refusal) if refusal.code == code::REDACTED_VIEW_ABSENT => {
                refusal.fix = FULL_SOURCE_AUTHORITY.into();
                Err(refusal)
            }
            Err(refusal) => Err(refusal),
            Ok(DocumentRead::Full(document)) => Ok(document),
            Ok(DocumentRead::Redacted(_)) => Err(Refusal::new(
                code::CAPABILITY,
                exit::SAFETY,
                "the bank import's retained evidence is redacted under this capability",
                "plan §9.5–§9.6 (bank continuity and matching require the exact statement and parsed closure)",
                FULL_SOURCE_AUTHORITY,
            )),
        })
    }

    /// A retained manifest and the native witnesses of its publication. The
    /// governed statement behind it is not read.
    async fn witnessed_bank_import(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        manifest_oid: Oid,
        seq: CommitSeq,
    ) -> Outcome<(BankImportManifest, BankImportWitness)> {
        let document = match self
            .full_bank_document(cx, capability, manifest_oid)
            .await?
        {
            Ok(doc) => doc,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let policy = EvidencePolicy::embedded()?;
        if document.kind != policy_kind(&policy, "Workpaper")? || document.mime != MANIFEST_MIME {
            return Ok(Err(Refusal::new(
                code::DOCUMENT_INTAKE,
                exit::USAGE,
                "the oid names a document that is not a bank import manifest",
                "plan §9.5 (a bank import is identified by the manifest_oid its import returned)",
                "pass the manifest_oid that `fa bank import` printed: --import for `fa bank match`, --previous-import for `fa bank import`",
            )));
        }
        let manifest = match BankImportManifest::decode(&document.bytes) {
            Ok(manifest) => manifest,
            Err(error) => return Ok(Err(closure_drift(error.to_string()))),
        };
        if manifest.book_id != self.context().book_id {
            return Ok(Err(closure_drift("manifest belongs to another book")));
        }
        let receipt = match self.bank_import_receipt(cx, &manifest, manifest_oid)? {
            Ok(Some(receipt)) => receipt,
            Ok(None) => return Ok(Err(closure_drift("manifest has no retained receipt"))),
            Err(refusal) => return Ok(Err(refusal)),
        };
        if receipt.recorded_at > seq {
            return Ok(Err(Refusal::new(
                code::COORDINATE,
                exit::USAGE,
                "the bank import did not yet exist at the selected known-at sequence",
                "plan §7.1 (evidence cannot contribute before its recorded sequence)",
                format!("select --as-known-at {} or later", receipt.recorded_at.0),
            )));
        }
        let witness = self.query(cx, |db, book| {
            Ok(BankImportWitness::capture(
                db,
                book.book_id,
                &document,
                &receipt,
            )?)
        })?;
        Ok(witness.map(|witness| (manifest, witness)))
    }

    /// Capture native publication witnesses before replaying the complete
    /// governed source and every canonical line. This is shared by matching
    /// and explicit continuity; no caller-supplied prior balance is accepted.
    async fn load_bank_import(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        manifest_oid: Oid,
        seq: CommitSeq,
    ) -> Outcome<VerifiedBankImport> {
        let (manifest, witness) = match self
            .witnessed_bank_import(cx, capability, manifest_oid, seq)
            .await?
        {
            Ok(import) => import,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let policy = EvidencePolicy::embedded()?;
        let source = match self
            .full_bank_document(cx, capability, manifest.statement_oid)
            .await?
        {
            Ok(doc) => doc,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if source.kind != policy_kind(&policy, "BankStatement")?
            || source.doc_commit() != manifest.statement_commit
        {
            return Ok(Err(closure_drift(
                "manifest source commitment or document kind differs",
            )));
        }
        let extract = match parsed(manifest.format, &source.bytes, manifest.csv_layout.as_ref()) {
            Ok(extract) => extract,
            Err(error) => return Ok(Err(closure_drift(error.to_string()))),
        };
        let Some(unit) = bank_statement_unit(&self.context().units, &extract.currency) else {
            return Ok(Err(closure_drift(
                "source currency is not registered in this book",
            )));
        };
        if manifest.unit != unit
            || manifest.sequence_number != extract.sequence_number
            || manifest.statement_date != extract.statement_date
            || manifest.opening_balance != extract.opening_balance
            || manifest.closing_balance != extract.closing_balance
            || manifest.line_oids.len() != extract.lines.len()
        {
            return Ok(Err(closure_drift(
                "manifest interpretation differs from the retained source",
            )));
        }
        let lines = bank_lines(&extract, manifest.statement_oid);
        for (oid, line) in manifest.line_oids.iter().zip(&lines) {
            let doc = match self.full_bank_document(cx, capability, *oid).await? {
                Ok(doc) => doc,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if doc.kind != policy_kind(&policy, "Other")?
                || doc.mime != LINE_MIME
                || doc.bytes != line.canonical_bytes().map_err(|e| corrupt(e.to_string()))?
            {
                return Ok(Err(closure_drift(
                    "a retained BankLine differs from its source parse",
                )));
            }
        }
        Ok(Ok(VerifiedBankImport {
            manifest,
            extract,
            lines,
            witness,
        }))
    }

    /// A preview and its eventual intake must build the very same manifest.
    /// Obtain the binding only from the governed, replayed native chain.
    pub(crate) async fn bank_input_history(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        previous_manifest: Option<Oid>,
        statement_oid: Oid,
        known_at: CommitSeq,
    ) -> Outcome<BankInputHistory> {
        let Some(previous_oid) = previous_manifest else {
            return Ok(Ok(BankInputHistory::default()));
        };
        let previous = match self
            .load_bank_import(cx, capability, previous_oid, known_at)
            .await?
        {
            Ok(previous) => previous,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let predecessors = match self
            .verify_bank_predecessors(cx, capability, &previous, known_at)
            .await?
        {
            Ok(witnesses) => witnesses,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if predecessors.len() > fa_model::limits::MAX_BANK_PREDECESSOR_DEPTH {
            return Ok(Err(chain_bound()));
        }
        if predecessors
            .iter()
            .any(|prior| prior.manifest().statement_oid == statement_oid)
        {
            return Ok(Err(predecessor_error(
                "the selected predecessor history already contains this source statement",
            )));
        }
        Ok(Ok(BankInputHistory {
            predecessors,
            previous_source: Some((
                previous.extract.instrument_account_id,
                previous.extract.currency,
            )),
        }))
    }

    async fn verify_bank_predecessors(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        first: &VerifiedBankImport,
        known_at: CommitSeq,
    ) -> Outcome<Vec<BankImportWitness>> {
        let mut witnesses = vec![first.witness.clone()];
        let mut seen_manifests = BTreeSet::from([first.witness.manifest_oid()]);
        let mut seen_sources = BTreeSet::from([first.manifest.statement_oid]);
        let mut current = first.manifest.clone();
        let mut bank_identity = first.extract.instrument_account_id.clone();
        let mut currency = first.extract.currency.clone();
        while let Some(binding) = current.predecessor.clone() {
            if witnesses.len() > fa_model::limits::MAX_BANK_PREDECESSOR_DEPTH {
                return Ok(Err(chain_bound()));
            }
            if !seen_manifests.insert(binding.manifest_oid)
                || !seen_sources.insert(binding.statement_oid)
            {
                return Ok(Err(closure_drift(
                    "the predecessor history repeats a manifest or source statement",
                )));
            }
            let previous = match self
                .load_bank_import(cx, capability, binding.manifest_oid, known_at)
                .await?
            {
                Ok(previous) => previous,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if let Err(refusal) = current.verify_predecessor(&previous.witness) {
                return Ok(Err(refusal));
            }
            if bank_identity.trim().is_empty()
                || previous.extract.instrument_account_id.trim().is_empty()
                || bank_identity != previous.extract.instrument_account_id
                || currency != previous.extract.currency
            {
                return Ok(Err(closure_drift(
                    "the predecessor chain changes its bank account identity or currency",
                )));
            }
            bank_identity = previous.extract.instrument_account_id;
            currency = previous.extract.currency;
            current = previous.manifest;
            witnesses.push(previous.witness);
        }
        Ok(Ok(witnesses))
    }

    /// Recreate deterministic exact-amount/date/reference proposals from a
    /// verified intake and one journal prefix. The source and every parsed
    /// line remain evidence; neither candidate scores nor proposals confirm a
    /// match, change an amount, or lock a reconciled period.
    pub async fn match_bank_statement(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: BankMatchRequest,
    ) -> Outcome<BankMatchReport> {
        self.match_bank_statement_for(cx, capability, request, capability.holder())
            .await
    }

    /// Replaying a proposal preserves its selected principal while admission
    /// and every source read remain bound to the current caller.
    async fn match_bank_statement_for(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: BankMatchRequest,
        proposer: VId,
    ) -> Outcome<BankMatchReport> {
        self.match_bank_source(cx, capability, request, proposer, None)
            .await
    }

    pub(crate) async fn match_bank_preview(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        input: &BankPreview,
        at: CommitSeq,
        date_window_days: u32,
    ) -> Outcome<BankMatchReport> {
        let request = BankMatchRequest {
            manifest_oid: input.manifest_oid,
            known_at: Some(at),
            date_window_days,
        };
        self.match_bank_source(cx, capability, request, capability.holder(), Some(input))
            .await
    }

    async fn match_bank_source(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: BankMatchRequest,
        proposer: VId,
        preview: Option<&BankPreview>,
    ) -> Outcome<BankMatchReport> {
        if let Err(refusal) = self.authorize_bank(cx, capability)? {
            return Ok(Err(refusal));
        }
        let Ok(window) = i32::try_from(request.date_window_days) else {
            return Ok(Err(intake_error(
                "the matching date window exceeds the civil-date domain",
            )));
        };
        let seq = self.query(cx, |db, _| {
            Ok(fa_registers::resolve_known_at(db, request.known_at)?)
        })?;
        let mut oldest_import = None;
        let (manifest, lines, verified_predecessors) = if let Some(input) = preview {
            (
                input.manifest.clone(),
                input.lines.clone(),
                input.verified_predecessors,
            )
        } else {
            let verified = match self
                .load_bank_import(cx, capability, request.manifest_oid, seq)
                .await?
            {
                Ok(verified) => verified,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let predecessors = match self
                .verify_bank_predecessors(cx, capability, &verified, seq)
                .await?
            {
                Ok(witnesses) => witnesses,
                Err(refusal) => return Ok(Err(refusal)),
            };
            oldest_import = predecessors.last().map(BankImportWitness::manifest_oid);
            (
                verified.manifest,
                verified.lines,
                predecessors.len().saturating_sub(1),
            )
        };
        let context = self.context().clone();
        let occupancy = if preview.is_some() {
            fa_journal::bank::bank_preview_occupancy(&mut self.db, cx, &context, capability, seq)
                .await?
        } else {
            fa_journal::bank::read_bank_match_claims(
                &mut self.db,
                cx,
                &context,
                capability,
                Some(seq),
            )
            .await?
        };
        let active_claims = match occupancy {
            Ok(claims) => claims,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let claimed_cash_legs = claimed_cash_legs(&active_claims)?;
        let occupied_bank_lines: BTreeSet<_> = active_claims
            .iter()
            .map(|recorded| {
                (
                    recorded.confirmation.statement_oid,
                    recorded.confirmation.line_ordinal,
                )
            })
            .collect();
        let mut confirmed_matches = Vec::new();
        for recorded in &active_claims {
            let confirmation = &recorded.confirmation;
            if confirmation.statement_oid != manifest.statement_oid
                || confirmation.manifest_oid != request.manifest_oid
            {
                continue;
            }
            // Source ordinals are one-based positions in the retained manifest.
            let index = confirmation
                .line_ordinal
                .checked_sub(1)
                .and_then(|ordinal| usize::try_from(ordinal).ok())
                .filter(|&index| {
                    lines
                        .get(index)
                        .is_some_and(|line| line.line_ordinal == confirmation.line_ordinal)
                });
            let Some(index) = index else {
                return Ok(Err(closure_drift(
                    "an active confirmation names a line absent from its retained statement",
                )));
            };
            if confirmation.account != manifest.account
                || confirmation.line_document_oid != manifest.line_oids[index]
            {
                return Ok(Err(closure_drift(
                    "an active confirmation disagrees with its retained manifest's account or line document",
                )));
            }
            confirmed_matches.push(recorded.clone());
        }
        let unit = manifest.unit;
        let account = match self.bank_account(cx, manifest.account, unit, seq)? {
            Ok(account) => account,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let first_day = lines.iter().map(|line| line.booking_date.0).min();
        let candidate_from = first_day.map(|first| DateDay(first.saturating_sub(window)));
        let candidate_through =
            first_day.map(|_| DateDay(manifest.statement_date.0.saturating_add(window)));
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.authorize_bank(cx, capability)? {
            return Ok(Err(refusal));
        }
        let line_amounts: BTreeSet<_> = lines
            .iter()
            .map(|line| (line.amount.mantissa, line.side as u8))
            .collect();
        let explained = preview.is_none() && confirmed_matches.len() == lines.len();
        // What only a later statement shows was unseen on the closing date.
        let mut other_statements = BTreeMap::new();
        let mut seen_by_the_close = BTreeMap::new();
        if explained {
            let on_account: Vec<_> = active_claims
                .iter()
                .filter(|recorded| recorded.confirmation.account == manifest.account)
                .collect();
            let others = on_account
                .iter()
                .copied()
                .filter(|recorded| recorded.confirmation.manifest_oid != request.manifest_oid);
            other_statements = match self.query(cx, |db, book| {
                Ok(fa_journal::bank::matched_statements(
                    db, cx, book, others, seq,
                )?)
            })? {
                Ok(statements) => statements,
                Err(refusal) => return Ok(Err(refusal)),
            };
            seen_by_the_close =
                self::claimed_cash_legs(on_account.iter().copied().filter(|recorded| {
                    other_statements
                        .get(&recorded.confirmation.manifest_oid)
                        .is_none_or(|other| other.statement_date <= manifest.statement_date)
                }))?;
        }
        let mut unseen = Vec::new();
        let mut corrections = reconciliation::CashCorrections::default();
        let (candidates, distant, book_closing_balance, epoch) = self.query(cx, |db, book| {
            fa_journal::entry_history::verify_entry_history(db, cx, book, Some(seq))?;
            let entries = fa_registers::entries_at(db, book, seq)?;
            let recorded: BTreeSet<_> = entries.iter().map(|(vid, _, _)| *vid).collect();
            let mut candidates = Vec::new();
            let mut distant = Vec::new();
            let mut balance = 0_i128;
            for (vid, entry, recorded_at) in entries {
                if entry.proposal.class == EntryClass::PENDING {
                    continue;
                }
                let day = entry.proposal.effective_date;
                if explained {
                    let by_the_close = day <= manifest.statement_date;
                    corrections.note(vid, &entry.proposal.supersession, by_the_close);
                }
                for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
                    if leg.account_ref != manifest.account || leg.amount.unit != unit {
                        continue;
                    }
                    let leg_ordinal = u16::try_from(ordinal)
                        .map_err(|_| corrupt("cash leg ordinal exceeds the Entry schema"))?;
                    if day <= manifest.statement_date {
                        balance = match leg.side {
                            Side::Debit => balance.checked_add(leg.amount.mantissa),
                            Side::Credit => balance.checked_sub(leg.amount.mantissa),
                        }
                        .ok_or_else(|| corrupt("cash balance exceeds the exact integer range"))?;
                        let left = seen_by_the_close
                            .get(&(vid, leg_ordinal))
                            .copied()
                            .unwrap_or(leg.amount.mantissa);
                        if explained && left != 0 {
                            let signed_amount = match leg.side {
                                Side::Debit => Some(left),
                                Side::Credit => left.checked_neg(),
                            }
                            .ok_or_else(|| corrupt("a cash leg exceeds the exact integer range"))?;
                            unseen.push(BankUnseenCash {
                                entry_ref: entry.entry_ref(vid),
                                leg_ordinal,
                                effective_date: day,
                                signed_amount,
                            });
                        }
                    }
                    let within_range = candidate_from
                        .zip(candidate_through)
                        .is_some_and(|(from, through)| from <= day && day <= through);
                    // A bank line and the cash leg it shows have opposite sides.
                    let bank_side = match leg.side {
                        Side::Debit => Side::Credit,
                        Side::Credit => Side::Debit,
                    };
                    let group = if within_range {
                        &mut candidates
                    } else if day <= manifest.statement_date
                        && line_amounts.contains(&(leg.amount.mantissa, bank_side as u8))
                    {
                        &mut distant
                    } else {
                        continue;
                    };
                    let reference = match &leg.memo {
                        Some(memo) => memo
                            .open(&book.seal_key, fa_model::limits::MAX_MEMO_BYTES)
                            .map_err(|e| corrupt(format!("cannot open cash-leg reference: {e}")))?,
                        None => String::new(),
                    };
                    let entry_ordinal = u64::try_from(group.len())
                        .map_err(|_| corrupt("too many cash candidates"))?;
                    group.push(BankMatchCandidate {
                        candidate: BookCandidateEntry {
                            entry_ref: entry.entry_ref(vid),
                            entry_ordinal,
                            effective_date: day,
                            side: leg.side,
                            amount: leg.amount,
                            counterparty: String::new(),
                            reference,
                        },
                        leg_ordinal,
                        recorded_at,
                        reversed_by: Some(reversal_vid(vid)).filter(|vid| recorded.contains(vid)),
                        replaced: recorded.contains(&replacement_vid(vid)),
                    });
                }
            }
            // One numbering over both, so that an ordinal names one leg.
            for leg in &mut distant {
                leg.candidate.entry_ordinal = u64::try_from(candidates.len())
                    .ok()
                    .and_then(|before| before.checked_add(leg.candidate.entry_ordinal))
                    .ok_or_else(|| corrupt("too many cash candidates"))?;
            }
            let epoch = fa_journal::policy::security_policy_epoch(db)?;
            Ok((candidates, distant, balance, epoch))
        })?;
        if let Err(refusal) = self
            .verify_bank_match_claim_sources(
                cx,
                capability,
                (preview.is_none().then_some(request.manifest_oid), &manifest),
                &candidates,
                &active_claims,
                seq,
            )
            .await?
        {
            return Ok(Err(refusal));
        }
        let decision_epoch = domain_digest(
            b"fa:bank-match-policy:v1",
            &[
                &manifest.book_id.0,
                &epoch.to_le_bytes(),
                &manifest.format.parser_revision().to_le_bytes(),
            ],
        );
        let native: Vec<_> = candidates
            .iter()
            .filter(|candidate| !claimed_cash_legs.contains_key(&candidate.key()))
            .map(|candidate| candidate.candidate.clone())
            .collect();
        let config = MatcherConfig {
            policy_epoch: None,
            enforced_policy_epoch: decision_epoch,
            max_date_window_days: window,
            pinned_fallback_only: true,
            advisory_learned_scores_bps: BTreeMap::new(),
        };
        let available_lines: Vec<_> = lines
            .iter()
            .filter(|line| !occupied_bank_lines.contains(&(line.statement_oid, line.line_ordinal)))
            .cloned()
            .collect();
        let available_proposal_list =
            match_bank_lines(&available_lines, &native, &config, proposer)
                .map_err(|e| corrupt(e.to_string()))?;
        let mut available_proposals = available_proposal_list.iter().cloned();
        let mut proposals = Vec::with_capacity(lines.len());
        for line in &lines {
            let proposal = if occupied_bank_lines.contains(&(line.statement_oid, line.line_ordinal))
            {
                // Preserve one position per source line. Consumers display
                // the retained fact in `confirmed_matches` for these rows.
                match_bank_lines(core::slice::from_ref(line), &[], &config, proposer)
                    .map_err(|e| corrupt(e.to_string()))?
                    .pop()
                    .ok_or_else(|| corrupt("the matcher omitted an occupied source line"))?
            } else {
                available_proposals
                    .next()
                    .ok_or_else(|| corrupt("the matcher omitted an available source line"))?
            };
            proposals.push(proposal);
        }
        if available_proposals.next().is_some() {
            return Err(corrupt(
                "the matcher produced an extra source-line proposal",
            ));
        }
        let mut bank_by_id = BTreeMap::new();
        for line in &lines {
            let oid = line.oid().map_err(|e| corrupt(e.to_string()))?;
            if bank_by_id.insert(oid, line.clone()).is_some() {
                return Err(corrupt("duplicate bank statement line"));
            }
        }
        for proposal in &proposals {
            let card = proposal
                .decision_card
                .canonical_bytes()
                .map_err(|e| corrupt(e.to_string()))?;
            if fa_policy::DecisionCard::decode(&card).is_err() {
                return Ok(Err(Refusal::new(
                    code::DOCUMENT_INTAKE,
                    exit::USAGE,
                    "the complete candidate decision card exceeds its registered wire bounds",
                    "plan §5.7 (a bank proposal retains a complete, replayable decision card)",
                    "narrow --date-window, or supply specific references on cash-leg memos and statement lines; no candidates were discarded",
                )));
            }
            // Validate against the selected leg, not a map that overwrites
            // earlier cash legs sharing the same EntryRef.
            let mut selected = BTreeMap::new();
            if let Some(ordinal) = proposal.matched_entry_ordinal {
                let [line_id] = proposal.bank_line_ids.as_slice() else {
                    return Err(corrupt(
                        "a one-to-one proposal must name exactly one bank line",
                    ));
                };
                let line = bank_by_id
                    .get(line_id)
                    .ok_or_else(|| corrupt("missing source for the selected bank line"))?;
                let candidate = candidates
                    .get(
                        usize::try_from(ordinal)
                            .map_err(|_| corrupt("invalid candidate ordinal"))?,
                    )
                    .ok_or_else(|| corrupt("missing selected candidate"))?;
                fa_policy::bank_matching::verify_match_preserves_committed_amounts(
                    &candidate.candidate,
                    line.amount,
                    &proposal.decision_card,
                )
                .map_err(|e| corrupt(e.to_string()))?;
                selected.insert(candidate.candidate.entry_ref, candidate.candidate.clone());
            }
            proposal
                .validate(decision_epoch, &bank_by_id, &selected)
                .map_err(|e| corrupt(e.to_string()))?;
        }
        let register = fold_reconciliation_register(
            manifest.account,
            format!("statement-{}", manifest.sequence_number),
            unit,
            fa_money::Amount::new(unit, manifest.opening_balance),
            fa_money::Amount::new(unit, book_closing_balance),
            fa_money::Amount::new(unit, manifest.opening_balance),
            fa_money::Amount::new(unit, manifest.closing_balance),
            &available_lines,
            &native,
            &available_proposal_list,
            decision_epoch,
            seq,
        )
        .map_err(|e| corrupt(e.to_string()))?;
        if register.is_reconciled {
            verify_reconciliation_register(
                &register,
                &available_lines,
                &native,
                &available_proposal_list,
                decision_epoch,
            )
            .map_err(|e| corrupt(e.to_string()))?;
        }
        let closing_difference = manifest
            .closing_balance
            .checked_sub(book_closing_balance)
            .ok_or_else(|| corrupt("closing-balance difference exceeds the exact integer range"))?;
        let progress = reconciliation_progress(
            &lines,
            &proposals,
            &candidates,
            &confirmed_matches,
            &occupied_bank_lines,
            &claimed_cash_legs,
            closing_difference,
        )?;
        let open_proposals = if preview.is_some() {
            Vec::new()
        } else {
            match fa_journal::bank::open_bank_proposals(
                &mut self.db,
                cx,
                &context,
                capability,
                request.manifest_oid,
                Some(seq),
            )
            .await?
            {
                Ok(proposals) => proposals,
                Err(refusal) => return Ok(Err(refusal)),
            }
        };
        let statement_close = if explained {
            other_statements.retain(|_, other| other.unit == unit);
            let statement = reconciliation::ExplainedStatement {
                manifest_oid: request.manifest_oid,
                known_at: seq,
                oldest_import: oldest_import.filter(|oldest| *oldest != request.manifest_oid),
                opening: reconciliation::StatementOpening::of(&manifest, &lines),
                others: other_statements,
                unseen,
                corrections,
                closing_difference,
            };
            match self.open_statement_close(cx, capability, statement).await? {
                Ok(close) => close,
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };
        Ok(Ok(BankMatchReport {
            manifest_oid: request.manifest_oid,
            manifest,
            known_at: seq,
            account_code: account.code,
            date_window_days: request.date_window_days,
            candidate_from,
            candidate_through,
            outstanding_scope: "unmatched_cash_legs_in_candidate_window",
            outstanding_complete: false,
            decision_epoch,
            lines,
            candidates,
            distant,
            confirmed_matches,
            claimed_cash_legs,
            occupied_bank_lines: occupied_bank_lines.into_iter().collect(),
            proposals,
            open_proposals,
            unposted_residuals: register.unposted_residuals,
            book_closing_balance,
            closing_difference,
            progress,
            statement_close,
            verified_predecessors,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_model::Id128;

    fn manifest() -> BankImportManifest {
        BankImportManifest {
            book_id: Id128([3; 16]),
            account: VId(4),
            format: BankFormat::Camt053,
            statement_oid: Oid([5; 32]),
            statement_commit: [6; 32],
            unit: UnitId(1),
            sequence_number: 9,
            statement_date: DateDay(20_000),
            opening_balance: 100,
            closing_balance: 125,
            line_oids: vec![Oid([7; 32])],
            csv_layout: None,
            predecessor: None,
        }
    }

    #[test]
    fn bank_manifest_wire_binds_mapping_parser_source_and_order() {
        let expected = manifest();
        let bytes = expected.canonical_bytes().unwrap();
        assert_eq!(BankImportManifest::decode(&bytes).unwrap(), expected);
        assert!(bytes.starts_with(b"FA-BANK-IMPORT\x01\0\0\0"));
        for count in 0..bytes.len() {
            assert!(BankImportManifest::decode(&bytes[..count]).is_err());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(BankImportManifest::decode(&extra).is_err());
        let mut duplicate = expected.clone();
        duplicate.line_oids.push(duplicate.line_oids[0]);
        assert!(BankImportManifest::decode(&duplicate.canonical_bytes().unwrap()).is_err());
        let mut changed = expected.clone();
        changed.account = VId(10);
        assert_ne!(changed.canonical_bytes().unwrap(), bytes);
        changed = expected;
        changed.format = BankFormat::Csv;
        assert_ne!(changed.canonical_bytes().unwrap(), bytes);
    }

    #[test]
    fn progress_preserves_gross_directions_occupied_sources_and_exact_overflow() {
        let config = MatcherConfig {
            policy_epoch: None,
            enforced_policy_epoch: [11; 32],
            max_date_window_days: 3,
            pinned_fallback_only: true,
            advisory_learned_scores_bps: BTreeMap::new(),
        };
        let line = BankStatementLine {
            statement_oid: Oid([9; 32]),
            statement_seq: 1,
            line_ordinal: 1,
            booking_date: DateDay(20_000),
            value_date: DateDay(20_000),
            side: Side::Credit,
            amount: fa_money::Amount::new(UnitId(1), 1000),
            counterparty: String::new(),
            reference: String::new(),
        };
        let mut debit = line.clone();
        debit.line_ordinal = 2;
        debit.side = Side::Debit;
        let lines = vec![line, debit];
        let proposals = match_bank_lines(&lines, &[], &config, VId(12)).unwrap();
        let empty = BTreeSet::new();
        let progress =
            reconciliation_progress(&lines, &proposals, &[], &[], &empty, &BTreeMap::new(), 0)
                .unwrap();
        assert_eq!(
            progress.remaining,
            BankCashAmounts {
                inflow: 1000,
                outflow: 1000
            }
        );
        assert_eq!(progress.unmatched, progress.remaining);
        assert!(progress.closing_balances_equal);
        assert!(!progress.all_statement_lines_confirmed);

        let occupied = BTreeSet::from([(lines[0].statement_oid, lines[0].line_ordinal)]);
        let remapped =
            reconciliation_progress(&lines, &proposals, &[], &[], &occupied, &BTreeMap::new(), 0)
                .unwrap();
        assert_eq!(
            remapped.occupied,
            BankCashAmounts {
                inflow: 1000,
                outflow: 0
            }
        );
        assert_eq!(
            remapped.unmatched,
            BankCashAmounts {
                inflow: 0,
                outflow: 1000
            }
        );
        assert_eq!(remapped.remaining, progress.remaining);
        assert!(!remapped.all_statement_lines_confirmed);

        let mut overflowing = lines;
        overflowing[0].amount.mantissa = i128::MAX;
        overflowing[1].amount.mantissa = 1;
        overflowing[1].side = Side::Credit;
        let proposals = match_bank_lines(&overflowing, &[], &config, VId(12)).unwrap();
        assert!(
            reconciliation_progress(
                &overflowing,
                &proposals,
                &[],
                &[],
                &empty,
                &BTreeMap::new(),
                0,
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod provenance_tests;
